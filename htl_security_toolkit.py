"""Hassan Tech Labs | Security Toolkit | v1.1.1 (Windows).
Read-only local baseline review. Python 3.10+; Windows PowerShell 5.1.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import deepcopy
from datetime import datetime
import html
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

from report_tools import compare_baselines, export_summary, read_baseline, render_summary_json, share_summary
from windows_process import system_powershell, run_powershell

VERSION = "1.1.1"
SECTIONS = {
    "system": ("System health", r"""
$o = Get-CimInstance Win32_OperatingSystem
$c = Get-CimInstance Win32_ComputerSystem
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    [pscustomobject]@{drive=$_.DeviceID; total_gb=[math]::Round($_.Size/1GB,1); free_gb=[math]::Round($_.FreeSpace/1GB,1)}
})
[pscustomobject]@{os=$o.Caption; build=$o.BuildNumber; architecture=$o.OSArchitecture;
    manufacturer=$c.Manufacturer; model=$c.Model; memory_gb=[math]::Round($c.TotalPhysicalMemory/1GB,1);
    uptime_hours=[math]::Round(((Get-Date)-$o.LastBootUpTime).TotalHours,1); disks=$disks}
"""),
    "network": ("Network adapters", r"""
@(Get-NetIPConfiguration | ForEach-Object {
    [pscustomobject]@{adapter=$_.InterfaceAlias;
        ipv4=@($_.IPv4Address | ForEach-Object {$_.IPAddress});
        gateway=@($_.IPv4DefaultGateway | ForEach-Object {$_.NextHop});
        dns=@($_.DNSServer | ForEach-Object {$_.ServerAddresses} | Where-Object {$_})}
})
"""),
    "connections": ("TCP activity", r"""
@(Get-NetTCPConnection | Group-Object State | Sort-Object Name | ForEach-Object {
    [pscustomobject]@{state=[string]$_.Name; count=$_.Count}
})
"""),
    "firewall": ("Firewall profiles", r"""
@(Get-NetFirewallProfile | Select-Object @{n='profile';e={$_.Name}}, @{n='enabled';e={[string]$_.Enabled}},
 @{n='inbound_default';e={[string]$_.DefaultInboundAction}})
"""),
    "defender": ("Microsoft Defender", r"""
$d = Get-MpComputerStatus
[pscustomobject]@{antivirus_enabled=$d.AntivirusEnabled; realtime_enabled=$d.RealTimeProtectionEnabled;
    behavior_monitor_enabled=$d.BehaviorMonitorEnabled; signatures_age_days=$d.AntivirusSignatureAge;
    engine_version=$d.AMEngineVersion; running_mode=$d.AMRunningMode}
"""),
    "antivirus": ("Registered antivirus", r"""
@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
  Select-Object @{n='product';e={$_.displayName}})
"""),
    "startup": ("Startup inventory", r"""
@(Get-CimInstance Win32_StartupCommand | Sort-Object Name |
  Select-Object @{n='name';e={$_.Name}}, @{n='location';e={$_.Location}})
"""),
    "processes": ("Process inventory", r"""
@(Get-Process | Group-Object ProcessName | Sort-Object Count -Descending | Select-Object -First 35 |
  ForEach-Object {[pscustomobject]@{name=$_.Name; instances=$_.Count}})
"""),
}
DEMO = {
    "system": {"os":"Windows 11 Pro","build":"26100","architecture":"64-bit","manufacturer":"Example","model":"Demo workstation","memory_gb":32,"uptime_hours":5.8,"disks":[{"drive":"C:","total_gb":476.9,"free_gb":181.2}]},
    "network":[{"adapter":"Ethernet","ipv4":["192.0.2.10"],"gateway":["192.0.2.1"],"dns":["192.0.2.53"]}],
    "connections":[{"state":"Established","count":12},{"state":"Listen","count":8},{"state":"TimeWait","count":4}],
    "firewall":[{"profile":"Domain","enabled":"True","inbound_default":"NotConfigured"},{"profile":"Private","enabled":"True","inbound_default":"Block"},{"profile":"Public","enabled":"False","inbound_default":"Block"}],
    "defender":{"antivirus_enabled":True,"realtime_enabled":True,"behavior_monitor_enabled":True,"signatures_age_days":1,"engine_version":"DEMO","running_mode":"Normal"},
    "antivirus":[{"product":"Microsoft Defender Antivirus"}],
    "startup":[{"name":"Example Sync","location":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"}],
    "processes":[{"name":"explorer","instances":1},{"name":"browser","instances":7},{"name":"svchost","instances":22}],
}


def _timestamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def parse_powershell_json(raw: str) -> Any:
    """The collector wraps output in a single JSON object to preserve empty arrays."""
    envelope = json.loads(raw.lstrip("\ufeff").strip())
    if not isinstance(envelope, dict) or "data" not in envelope:
        raise ValueError("Unexpected collector response")
    return envelope["data"]


def check_windows_runtime() -> None:
    """Exercise the real Windows launch boundary using a fixed synthetic value only."""
    if platform.system() != "Windows":
        raise RuntimeError("Windows runtime check requires Windows.")
    ps = system_powershell()
    command = "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); [pscustomobject]@{data='HTL-runtime-ok'} | ConvertTo-Json -Compress"
    result = run_powershell([ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command], timeout=15)
    if result.returncode or parse_powershell_json(result.stdout) != "HTL-runtime-ok":
        raise RuntimeError("Windows runtime check did not return the expected synthetic response.")


def read_section(executable: str, name: str) -> dict:
    title, script = SECTIONS[name]
    wrapper = (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
        "$data = @(& {\n" + script + "\n}); "
        + ("if ($data.Count -ne 1) {throw 'Expected exactly one result'}; $data=$data[0]; " if name in ("system","defender") else "")
        + "[pscustomobject]@{data=$data} | ConvertTo-Json -Depth 8 -Compress"
    )
    try:
        proc = run_powershell(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", wrapper],
            timeout=35,
        )
        if proc.returncode:
            return {"title":title,"status":"unavailable","detail":"Windows query did not complete; access, feature availability, or policy may be responsible."}
        result = parse_powershell_json(proc.stdout)
        if name in ("system","defender") and not isinstance(result, dict):
            raise ValueError("Expected an object")
        if name not in ("system","defender") and not isinstance(result, list):
            raise ValueError("Expected an array")
        return {"title":title,"status":"collected","data":result}
    except subprocess.TimeoutExpired:
        return {"title":title,"status":"unavailable","detail":"Query timed out after 35 seconds."}
    except (OSError, ValueError, TypeError):
        return {"title":title,"status":"unavailable","detail":"The local query could not be started or returned an unreadable result."}


def collect(demo: bool = False) -> dict:
    result = {"version":VERSION,"timestamp":_timestamp(),"mode":"demo" if demo else "local",
              "sections":{}}
    if demo:
        result["sections"] = {name:{"title":title,"status":"collected","data":deepcopy(DEMO[name])}
                              for name,(title,_) in SECTIONS.items()}
    elif platform.system() != "Windows":
        raise RuntimeError("Live collection requires Windows. Use --demo to explore synthetic data.")
    else:
        ps = system_powershell()
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {pool.submit(read_section,ps,name):name for name in SECTIONS}
            for future in as_completed(futures):
                result["sections"][futures[future]] = future.result()
        result["sections"] = {name:result["sections"][name] for name in SECTIONS}
    result["findings"] = findings(result)
    return result


def data(report: dict, key: str, fallback: Any = None) -> Any:
    section = report.get("sections",{}).get(key,{})
    return section.get("data", fallback) if section.get("status") == "collected" else fallback


def findings(report: dict) -> list[dict]:
    out = []
    def add(state, item, description):
        out.append({"status":state,"item":item,"description":description})
    fw = data(report,"firewall")
    if not fw:
        add("Unknown","Firewall profiles","No profile data was available.")
    else:
        for profile in fw:
            enabled = str(profile.get("enabled","")).lower()
            name = str(profile.get("profile","Unknown"))
            if enabled == "true":
                add("OK",f"{name} firewall","Profile is reported enabled.")
            elif enabled == "false":
                add("Review",f"{name} firewall","Profile is reported disabled. Check your approved network policy.")
            else:
                add("Unknown",f"{name} firewall","Profile status could not be determined.")
    defender = data(report,"defender")
    if not defender:
        add("Unknown","Microsoft Defender","Defender status unavailable; another security product may be managing protection.")
    else:
        for key,label in (("antivirus_enabled","Defender antivirus"),("realtime_enabled","Defender real-time protection"),
                          ("behavior_monitor_enabled","Defender behavior monitoring")):
            value = defender.get(key)
            if value is True:
                add("OK",label,"Reported enabled.")
            elif value is False:
                add("Review",label,"Reported disabled. Check whether another antivirus or policy manages this setting.")
            else:
                add("Unknown",label,"Status not reported.")
        age = defender.get("signatures_age_days")
        if isinstance(age,(int,float)) and not isinstance(age,bool) and 0 <= age <= 36500:
            add("Review" if age > 7 else "OK","Defender signatures",f"Reported age: {age} days. Review if older than 7 days.")
        else:
            add("Unknown","Defender signatures","Signature age not available.")
    system = data(report,"system",{}) or {}
    disks = system.get("disks") or []
    if not disks:
        add("Unknown","Disk capacity","No local disk capacity was available.")
    for disk in disks:
        total, free = disk.get("total_gb"), disk.get("free_gb")
        if isinstance(total,(int,float)) and isinstance(free,(int,float)) and total > 0:
            pct = 100*free/total
            add("Review" if pct < 10 else "OK",f"{disk.get('drive','Disk')} free space",
                f"{pct:.1f}% free. Review below 10%.")
        else:
            add("Unknown",str(disk.get("drive","Disk")),"Disk capacity could not be calculated.")
    return out


FINDING_FILTERS = ("All", "OK", "Review", "Unknown")


def filter_findings(report: dict, status: str = "All", query: str = "") -> list[dict]:
    """Filter the displayed findings only; never change the saved baseline."""
    if status not in FINDING_FILTERS:
        raise ValueError("Unknown finding filter.")
    needle = query.strip().casefold()
    return [f for f in report.get("findings", [])
            if (status == "All" or f["status"] == status)
            and (not needle or needle in f["item"].casefold()
                 or needle in f["description"].casefold())]


def detail_rows(report: dict, key: str) -> list[tuple[str,str]]:
    section = report["sections"].get(key,{})
    if section.get("status") != "collected":
        return [("Unavailable",section.get("detail","No data"))]
    obj = section.get("data")
    def val(v):
        if isinstance(v,list):
            return ", ".join(map(str,v)) if v else "None reported"
        if v is None:
            return "Not reported"
        if isinstance(v,bool):
            return "Yes" if v else "No"
        return str(v)
    def label(k):
        return k.replace("_"," ").title()
    if isinstance(obj, dict):
        rows = []
        for k,v in obj.items():
            if k == "disks":
                for disk in v or []:
                    rows.append((f"Disk {disk.get('drive','')}",f"{val(disk.get('free_gb'))} GB free / {val(disk.get('total_gb'))} GB"))
            else:
                rows.append((label(k),val(v)))
        return rows or [("Inventory","None reported")]
    if isinstance(obj,list):
        if not obj:
            return [("Inventory","None reported")]
        rows = []
        for item in obj:
            if isinstance(item,dict):
                first,*rest = item.items()
                rows.append((val(first[1]),"  |  ".join(f"{label(k)}: {val(v)}" for k,v in rest) or "Reported"))
            else:
                rows.append(("Entry",val(item)))
        return rows
    return [("Inventory",val(obj))]


def export_report(report: dict, path: Path, *, redact: bool = False) -> None:
    """Export the full snapshot or only its controlled privacy projection."""
    if redact:
        export_summary(share_summary(report), path)
        return
    if path.suffix.lower() == ".json":
        path.write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
        return
    if path.suffix.lower() != ".html":
        raise ValueError("Choose a .json or .html file.")
    esc = lambda x: html.escape(str(x),quote=True)
    blocks = []
    for key,section in report["sections"].items():
        rows = "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k,v in detail_rows(report,key))
        blocks.append(f"<h2>{esc(section['title'])}</h2><table>{rows}</table>")
    review = "".join(f"<tr><td>{esc(f['status'])}</td><th>{esc(f['item'])}</th><td>{esc(f['description'])}</td></tr>" for f in report["findings"])
    path.write_text(f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>HTL Security Toolkit Report</title><style>
body{{font:16px system-ui;background:#0b1324;color:#e7edf8;max-width:980px;margin:auto;padding:28px}}
h1{{font-size:30px}} h2{{font-size:19px;margin-top:32px}} p{{color:#aab9ce}} table{{border-collapse:collapse;width:100%;background:#14213a}}
td,th{{padding:11px;border-bottom:1px solid #253653;text-align:left;overflow-wrap:anywhere}} th{{font-weight:600}}
strong{{color:#7cd8f4}} .notice{{border-left:4px solid #65c8e8;padding:10px 15px;background:#14213a}}
</style><h1>HTL Security Toolkit <strong>v{esc(report['version'])}</strong></h1>
<p>{esc(report['mode'].upper())} • {esc(report['timestamp'])}</p>
<div class="notice">Local configuration snapshot, not a malware scan or security certification. Review findings in context. Reports contain device and network configuration; share carefully.</div>
<h2>Baseline review</h2><table>{review}</table>{''.join(blocks)}</html>""",encoding="utf-8")


def comparison_baseline_directory() -> Path:
    """Suggest a local location rather than Documents or the app directory."""
    local = os.environ.get("LOCALAPPDATA")
    base = Path(local) if local and Path(local).is_absolute() else Path.home() / "AppData" / "Local"
    return base / "HassanTechLabs" / "SecurityToolkit" / "Baselines"


def save_comparison_baseline(report: dict, target: Path, earlier: Path | None = None) -> None:
    """Write a full JSON snapshot after the caller obtains explicit consent."""
    if target.suffix.lower() != ".json":
        raise ValueError("Choose a .json file for the full comparison baseline.")
    if earlier and (target.resolve() == earlier.resolve() or
                    (target.exists() and earlier.exists() and target.samefile(earlier))):
        raise ValueError("A new baseline must not overwrite the earlier comparison input. Choose a new filename.")
    share_summary(report)  # validate the raw baseline before writing
    # Ensure that the new file fits the same reader limit used for comparison.
    from report_tools import MAX_REPORT_BYTES
    raw = (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("Full baseline exceeds the 8 MiB comparison limit.")
    target.write_bytes(raw)


def ui(demo: bool) -> None:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import threading
    import queue

    BG="#0b1324"; PANEL="#14213a"; LINE="#253653"; TEXT="#e7edf8"; MUTED="#aab9ce"; ACCENT="#69d2ef"
    root=tk.Tk()
    root.title("HTL Security Toolkit | v"+VERSION)
    root.geometry("1100x760"); root.minsize(800,640); root.configure(bg=BG)
    style=ttk.Style(root); style.theme_use("clam")
    style.configure("TNotebook",background=BG,borderwidth=0)
    style.configure("TNotebook.Tab",background=PANEL,foreground=MUTED,padding=(11,8),font=("Segoe UI",10))
    style.map("TNotebook.Tab",background=[("selected","#20385e")],foreground=[("selected",TEXT)])
    style.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=TEXT,rowheight=31,borderwidth=0,font=("Segoe UI",10))
    style.configure("Treeview.Heading",background=LINE,foreground=TEXT,font=("Segoe UI",10,"bold"),padding=7)
    style.map("Treeview",background=[("selected","#284972")],foreground=[("selected","white")])
    def label(parent,value="",size=11,bold=False,color=TEXT,bg=BG):
        return tk.Label(parent,text=value,bg=bg,fg=color,font=("Segoe UI",size,"bold" if bold else "normal"),anchor="w")
    def button(parent,value,cmd,primary=False):
        return tk.Button(parent,text=value,command=cmd,bg=ACCENT if primary else PANEL,
                         fg=BG if primary else TEXT,activebackground="#4385a3",activeforeground=TEXT,
                         relief="flat",borderwidth=0,padx=16,pady=10,font=("Segoe UI",10,"bold"),cursor="hand2")
    shell=tk.Frame(root,bg=BG); shell.pack(fill="both",expand=True,padx=24,pady=20)
    head=tk.Frame(shell,bg=BG); head.pack(fill="x")
    logo=label(head,"HTL",23,True,ACCENT); logo.pack(side="left",padx=(0,12))
    headings=tk.Frame(head,bg=BG); headings.pack(side="left")
    label(headings,"Security Toolkit",20,True).pack(anchor="w")
    label(headings,"LOCAL ENDPOINT BASELINE  /  v"+VERSION+("  /  DEMO" if demo else ""),9,False,MUTED).pack(anchor="w")
    controls=tk.Frame(head,bg=BG); controls.pack(side="right")
    state={"report":None,"running":False,"comparison":None,"comparison_input":None}
    events=queue.Queue()
    def launch():
        if state["running"]:
            return
        state["running"]=True
        scan.config(state="disabled"); save.config(state="disabled"); compare_button.config(state="disabled"); baseline_save.config(state="disabled"); comparison_save.config(state="disabled"); status.config(text="Collecting local diagnostics..." if not demo else "Loading synthetic demo...")
        def worker():
            try: events.put(("ok",collect(demo)))
            except Exception as e: events.put(("error",str(e)))
        threading.Thread(target=worker,daemon=True).start()
    private_export=tk.BooleanVar(value=True)
    def export():
        if state["report"] is None or state["running"]:
            return
        minimized=private_export.get()
        if not minimized and not messagebox.askyesno(
            "Full local report", "This includes raw device and network details. Save privately. Continue?"
        ):
            return
        path=filedialog.asksaveasfilename(title="Save privacy summary" if minimized else "Save full local report",defaultextension=".html",
                                         filetypes=[("HTML report","*.html"),("JSON data","*.json")],
                                         initialfile=("HTL-Share-Summary.html" if minimized else
                                                      "HTL-Report-"+datetime.now().strftime("%Y%m%d-%H%M")+".html"))
        if path:
            try:
                export_report(state["report"],Path(path),redact=minimized)
                status.config(text="Privacy summary saved (not a full baseline)." if minimized else "Full report saved locally.")
            except (OSError,ValueError) as e:
                messagebox.showerror("Unable to save",str(e))
    save=button(controls,"Export privacy summary",export); save.pack(side="left",padx=(0,9)); save.config(state="disabled")
    def update_export_label(*_):
        save.config(text="Export privacy summary" if private_export.get() else "Export full report")
    private_export.trace_add("write",update_export_label)
    scan=button(controls,"Run baseline",launch,True); scan.pack(side="left")
    status=label(shell,"Ready. No system settings will be modified.",10,False,MUTED); status.pack(anchor="w",pady=(15,11))
    options=tk.Frame(shell,bg=BG); options.pack(fill="x",pady=(0,12))
    tk.Checkbutton(options,text="Privacy-minimized export (default)",variable=private_export,
                   bg=BG,fg=TEXT,activebackground=BG,activeforeground=TEXT,
                   selectcolor=PANEL,font=("Segoe UI",10),anchor="w").pack(side="left")
    def save_baseline():
        if state["report"] is None or state["running"]:
            return
        if not messagebox.askyesno(
            "Save full comparison baseline",
            "This saves a FULL JSON baseline, including raw device and network details. "
            "Keep this file private and compare only on the same authorized workstation. "
            "Your privacy-minimized export preference will stay unchanged. Continue?"
        ):
            return
        try:
            folder = comparison_baseline_directory()
            folder.mkdir(parents=True, exist_ok=True)
            path = filedialog.asksaveasfilename(
                title="Save full JSON comparison baseline",
                initialdir=str(folder),
                initialfile="HTL-Full-Baseline-"+datetime.now().strftime("%Y%m%d-%H%M%S")+".json",
                defaultextension=".json",
                filetypes=[("Full JSON baseline", "*.json")])
            if not path:
                return
            save_comparison_baseline(state["report"], Path(path), state["comparison_input"])
            status.config(text="Full comparison baseline saved. Keep private; select it using Compare earlier JSON after your next scan.")
        except (OSError, ValueError) as e:
            messagebox.showerror("Unable to save full baseline", str(e))
    def compare_saved():
        if state["report"] is None or state["running"]:
            return
        folder = comparison_baseline_directory()
        path=filedialog.askopenfilename(title="Select an earlier full JSON baseline from this workstation",
                                         filetypes=[("Full JSON baseline","*.json")],
                                         **({"initialdir": str(folder)} if folder.is_dir() else {}))
        if not path:
            return
        try:
            comparison=compare_baselines(read_baseline(Path(path)),state["report"])
        except (ValueError,OSError) as e:
            messagebox.showerror("Unable to compare",str(e))
            return
        state["comparison"]=comparison
        state["comparison_input"]=Path(path)
        comparison_save.config(state="normal")
        tree=trees["comparison"]
        tree.delete(*tree.get_children())
        for item in comparison["items"]:
            tree.insert("","end",values=(item["item"],item["before"],item["after"],item["change"]))
        notebook.select(frames["comparison"])
        status.config(text="Compared earlier vs current. Same-workstation identity is not verified.")
    def save_comparison():
        if state["comparison"] is None or state["running"]:
            return
        path=filedialog.asksaveasfilename(title="Save baseline comparison",defaultextension=".html",
                                         filetypes=[("HTML report","*.html"),("JSON data","*.json")],
                                         initialfile="HTL-Comparison.html")
        if not path:
            return
        try:
            target=Path(path)
            earlier=state["comparison_input"]
            if earlier and (target.resolve()==earlier.resolve() or
                            (target.exists() and earlier.exists() and target.samefile(earlier))):
                raise ValueError("Comparison output must not overwrite the input baseline.")
            export_summary(state["comparison"],target)
            status.config(text="Comparison saved locally. Security posture may still be sensitive.")
        except (OSError,ValueError) as e:
            messagebox.showerror("Unable to save",str(e))
    compare_button=button(options,"Compare earlier JSON",compare_saved)
    compare_button.pack(side="right")
    compare_button.config(state="disabled")
    baseline_save=button(options,"Save comparison baseline",save_baseline)
    baseline_save.pack(side="right",padx=(0,9))
    baseline_save.config(state="disabled")
    metrics=tk.Frame(shell,bg=BG); metrics.pack(fill="x",pady=(0,18))
    counters={}
    for i,(key,title,color) in enumerate((("sections","Data sections",ACCENT),("OK","OK","#6dd6a2"),("Review","Review","#ffca73"),("Unknown","Unknown","#b7c3d6"))):
        metrics.grid_columnconfigure(i,weight=1,uniform="stats")
        box=tk.Frame(metrics,bg=PANEL,highlightthickness=1,highlightbackground=LINE); box.grid(row=0,column=i,sticky="nsew",padx=(0 if i==0 else 6,0))
        number=label(box,"—",24,True,color,PANEL); number.pack(fill="x",padx=14,pady=(10,0))
        label(box,title,10,False,MUTED,PANEL).pack(fill="x",padx=14,pady=(0,12)); counters[key]=number
    notebook=ttk.Notebook(shell); notebook.pack(fill="both",expand=True)
    trees={}; frames={}
    filter_status=tk.StringVar(value="All")
    filter_query=tk.StringVar(value="")
    finding_selection=tk.StringVar(value="Select a finding to read its full explanation.")
    finding_count=tk.StringVar(value="No baseline yet")
    def render_findings(*_):
        tree=trees["review"]
        tree.delete(*tree.get_children())
        finding_selection.set("Select a finding to read its full explanation.")
        all_findings=state["report"]["findings"] if state["report"] else []
        visible=filter_findings(state["report"],filter_status.get(),filter_query.get()) if state["report"] else []
        for item in visible:
            tree.insert("","end",values=(item["status"],item["item"],item["description"]),tags=(item["status"],))
        finding_count.set(f"Showing {len(visible)} of {len(all_findings)} findings")
    def selected_finding(_event=None):
        tree=trees["review"]
        selected=tree.selection()
        if selected:
            values=tree.item(selected[0],"values")
            finding_selection.set(f"{values[0]} | {values[1]}: {values[2]}")
    def clear_filter():
        filter_status.set("All"); filter_query.set("")
    def table(key,title,cols,widths):
        frame=tk.Frame(notebook,bg=PANEL); notebook.add(frame,text=title); frames[key]=frame
        if key == "review":
            toolbar=tk.Frame(frame,bg=PANEL); toolbar.pack(fill="x",padx=10,pady=8)
            label(toolbar,"Status",10,False,MUTED,PANEL).pack(side="left",padx=(0,5))
            ttk.Combobox(toolbar,textvariable=filter_status,values=FINDING_FILTERS,state="readonly",width=10).pack(side="left",padx=(0,12))
            label(toolbar,"Search",10,False,MUTED,PANEL).pack(side="left",padx=(0,5))
            ttk.Entry(toolbar,textvariable=filter_query,width=22).pack(side="left",fill="x",expand=True)
            ttk.Button(toolbar,text="Clear",command=clear_filter).pack(side="left",padx=(8,8))
            tk.Label(toolbar,textvariable=finding_count,bg=PANEL,fg=MUTED,font=("Segoe UI",9)).pack(side="right")
            explanation=tk.Label(frame,textvariable=finding_selection,bg=PANEL,fg=TEXT,
                                 font=("Segoe UI",10),anchor="w",justify="left",wraplength=650,padx=10,pady=8)
            explanation.pack(side="bottom",fill="x")
            explanation.bind("<Configure>",lambda e: explanation.config(wraplength=max(200,e.width-20)))
        body=tk.Frame(frame,bg=PANEL); body.pack(fill="both",expand=True)
        tree=ttk.Treeview(body,columns=cols,show="headings")
        for col,width in zip(cols,widths):
            tree.heading(col,text=col); tree.column(col,width=width,minwidth=80,stretch=True)
        scroll=ttk.Scrollbar(body,orient="vertical",command=tree.yview)
        hscroll=ttk.Scrollbar(body,orient="horizontal",command=tree.xview)
        tree.configure(yscrollcommand=scroll.set,xscrollcommand=hscroll.set)
        scroll.pack(side="right",fill="y")
        hscroll.pack(side="bottom",fill="x")
        tree.pack(side="left",fill="both",expand=True)
        tree.tag_configure("OK",foreground="#6dd6a2"); tree.tag_configure("Review",foreground="#ffca73"); tree.tag_configure("Unknown",foreground="#b7c3d6")
        trees[key]=tree
        if key == "review": tree.bind("<<TreeviewSelect>>",selected_finding)
    table("review","Overview",("Status","Check","Finding"),(105,250,540))
    table("system","System",("Property","Value"),(250,640))
    table("network","Network",("Adapter / State","Details"),(250,640))
    table("security","Security",("Property","Value"),(250,640))
    table("startup","Startup",("Name","Location"),(250,640))
    table("processes","Processes",("Name","Instances"),(250,640))
    table("comparison","Comparison",("Check / collector","Previous","Current","Change"),(255,180,180,165))
    comparison_toolbar=tk.Frame(frames["comparison"],bg=PANEL); comparison_toolbar.pack(side="bottom",fill="x",padx=8,pady=6,before=trees["comparison"].master)
    comparison_save=button(comparison_toolbar,"Export comparison",save_comparison); comparison_save.pack(side="right"); comparison_save.config(state="disabled")
    label(comparison_toolbar,"Comparison uses controlled security checks and collector availability.",9,False,MUTED,PANEL).pack(side="left")
    filter_status.trace_add("write",render_findings); filter_query.trace_add("write",render_findings)
    label(shell,"Privacy summary is not anonymous. Full reports contain local network details. Compare the same workstation.",9,False,MUTED).pack(anchor="w",pady=(13,0))
    def show(report):
        state["report"]=report
        state["comparison"]=None; state["comparison_input"]=None; comparison_save.config(state="disabled")
        for tree in trees.values(): tree.delete(*tree.get_children())
        count=lambda tag:sum(f["status"]==tag for f in report["findings"])
        counters["sections"].config(text=f"{sum(s['status']=='collected' for s in report['sections'].values())}/{len(SECTIONS)}")
        for tag in ("OK","Review","Unknown"): counters[tag].config(text=str(count(tag)))
        render_findings()
        groups={"system":["system"],"network":["network","connections"],"security":["firewall","defender","antivirus"],"startup":["startup"],"processes":["processes"]}
        for group,keys in groups.items():
            for key in keys:
                if len(keys)>1: trees[group].insert("","end",values=(SECTIONS[key][0],""))
                for row in detail_rows(report,key): trees[group].insert("","end",values=row)
        status.config(text=("DEMO • Synthetic sample, not a real scan" if demo else "Completed • "+report["timestamp"]))
        save.config(state="normal"); compare_button.config(state="normal"); baseline_save.config(state="normal")
    def poll():
        try:
            result,payload=events.get_nowait()
        except queue.Empty:
            pass
        else:
            state["running"]=False; scan.config(state="normal")
            if result=="ok": show(payload)
            else:
                if state["report"] is not None:
                    compare_button.config(state="normal"); save.config(state="normal"); baseline_save.config(state="normal")
                    if state["comparison"] is not None: comparison_save.config(state="normal")
                status.config(text="Collection unavailable. Previous snapshot retained." if state["report"] else "Collection unavailable."); messagebox.showerror("Collection unavailable",payload)
        root.after(100,poll)
    root.after(100,poll); root.after(200,launch); root.mainloop()


def main(argv=None) -> int:
    p=argparse.ArgumentParser(description="HTL Security Toolkit v"+VERSION)
    p.add_argument("--version", action="version", version="HTL Security Toolkit v"+VERSION)
    p.add_argument("--demo",action="store_true",help="Use clearly labeled synthetic sample data.")
    p.add_argument("--check-runtime",action="store_true",help="Test Windows PowerShell launch with a fixed synthetic value; no baseline collection.")
    p.add_argument("--scan",action="store_true",help="Run headless and print JSON unless --output is set.")
    p.add_argument("--output",type=Path,help="Local .html or .json report (headless).")
    p.add_argument("--redact",action="store_true",help="Export the privacy-minimized summary instead of a full raw report; use with --scan or --output.")
    p.add_argument("--redact-from", type=Path, metavar="BASELINE",
                   help="Redact an existing full JSON baseline without collecting endpoint data.")
    p.add_argument("--compare",nargs=2,type=Path,metavar=("PREVIOUS","CURRENT"),
                   help="Compare two full local JSON baselines without collecting endpoint data.")
    args=p.parse_args(argv)
    if args.check_runtime and (args.demo or args.scan or args.output or args.redact or args.redact_from or args.compare):
        p.error("--check-runtime is a separate mode; do not combine it with report or demo options.")
    if args.compare and (args.demo or args.scan or args.redact or args.redact_from):
        p.error("--compare is a separate mode; do not combine it with --demo, --scan, --redact or --redact-from.")
    if args.redact_from and (args.demo or args.scan or args.redact):
        p.error("--redact-from is a separate mode; do not combine it with --demo, --scan or --redact.")
    if args.redact and not (args.scan or args.output):
        p.error("--redact requires --scan or --output.")
    try:
        if args.check_runtime:
            check_windows_runtime()
            print("PASS: Windows PowerShell runtime (synthetic, no endpoint scan).")
        elif args.compare:
            if args.output and any(args.output.resolve()==path.resolve()
                                   or (args.output.exists() and path.exists() and args.output.samefile(path))
                                   for path in args.compare):
                raise ValueError("Comparison output must not overwrite an input baseline.")
            comparison=compare_baselines(*(read_baseline(path) for path in args.compare))
            if args.output:
                export_summary(comparison,args.output); print("Comparison saved:",args.output)
            else:
                print(render_summary_json(comparison), end="")
        elif args.redact_from:
            source = args.redact_from
            if args.output and (args.output.resolve() == source.resolve()
                                or (args.output.exists() and source.exists() and args.output.samefile(source))):
                raise ValueError("Privacy output must not overwrite the input baseline.")
            report = read_baseline(source)
            if args.output:
                export_report(report, args.output, redact=True)
                print("Privacy summary saved:", args.output)
            else:
                print(render_summary_json(share_summary(report)), end="")
        elif args.scan or args.output:
            report=collect(args.demo)
            if args.output:
                export_report(report,args.output,redact=args.redact); print("Report saved:",args.output)
            elif args.redact:
                print(render_summary_json(share_summary(report)), end="")
            else:
                print(json.dumps(report,indent=2,ensure_ascii=False))
        else:
            ui(args.demo)
    except (RuntimeError,OSError,ValueError) as e:
        print("HTL Security Toolkit:",e,file=sys.stderr); return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
