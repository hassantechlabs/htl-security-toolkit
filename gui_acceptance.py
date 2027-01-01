"""Opt-in synthetic GUI acceptance, run on an interactive desktop with Tk.

No live collection or real reports. Dialog choices are simulated so the real
widgets, callback handlers and file writers can be tested repeatably.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from unittest.mock import patch

import htl_security_toolkit as htl
from validate_reports import validate_json, validate_html, validate_privacy_json, validate_privacy_html


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from descendants(child)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    result = {"passed": False, "error": None}
    original_tk = tk.Tk
    original_collect = htl.collect
    with tempfile.TemporaryDirectory(prefix="htl-gui-demo-") as work:
        folder = Path(work)
        baseline = folder / "synthetic-input.json"
        htl.export_report(original_collect(True), baseline)
        before = digest(baseline)
        share = folder / "privacy.json"
        share_html = folder / "privacy.html"
        full_json = folder / "full.json"
        full_html = folder / "full.html"
        comparison = folder / "comparison.json"
        dedicated = folder / "dedicated.json"
        suggested = folder / "private-baselines"

        def safe_collect(demo=False):
            require(demo is True, "Unexpected live collection attempt")
            return original_collect(True)

        def factory(*args, **kwargs):
            root = original_tk(*args, **kwargs)

            def find(cls, predicate=lambda w: True):
                for widget in descendants(root):
                    if isinstance(widget, cls) and predicate(widget):
                        return widget
                raise AssertionError("Expected GUI control was not found")

            def button(text):
                return find(tk.Button, lambda w: w.cget("text") == text)

            def wait_for(predicate, message, seconds=10):
                deadline = time.monotonic() + seconds
                while not predicate():
                    if time.monotonic() >= deadline:
                        raise AssertionError(message)
                    root.update()
                    time.sleep(0.02)

            def checks():
                try:
                    save = button("Export privacy summary")
                    wait_for(lambda: str(save.cget("state")) == "normal", "Initial demo did not complete")
                    notebook = find(ttk.Notebook)
                    require(len(notebook.tabs()) == 7, "Expected seven tabs")
                    review = find(ttk.Treeview, lambda w: tuple(w["columns"]) == ("Status", "Check", "Finding"))
                    comp = find(ttk.Treeview, lambda w: tuple(w["columns"]) == ("Check / collector", "Previous", "Current", "Change"))
                    require(len(review.get_children()) == 8, "Expected eight demo findings")
                    status = find(ttk.Combobox)
                    entry = find(ttk.Entry, lambda w: not isinstance(w, ttk.Combobox))
                    status.set("Review")
                    require(len(review.get_children()) == 1, "Review filter failed")
                    status.set("All")
                    entry.insert(0, "public")
                    require(len(review.get_children()) == 1, "Search filter failed")
                    entry.delete(0, "end")
                    entry.insert(0, "no-such-finding")
                    require(not review.get_children(), "Empty search result failed")
                    find(ttk.Button, lambda w: w.cget("text") == "Clear").invoke()
                    require(len(review.get_children()) == 8, "Clear filter failed")
                    for tab in notebook.tabs()[:-1]:
                        notebook.select(tab)
                        root.update_idletasks()
                    print("PASS: seven tabs, status filtering, search and Clear", flush=True)

                    save.invoke()
                    require(save_dialog.call_args.kwargs["initialfile"] == "HTL-Share-Summary.html", "Privacy filename contains scan metadata")
                    save.invoke()
                    data = json.loads(share.read_text(encoding="utf-8"))
                    validate_privacy_json(data)
                    validate_privacy_html(data, share_html.read_text(encoding="utf-8"))
                    require(data.get("report_type") == "htl-privacy-summary" and data.get("source_mode") == "demo", "Privacy export was not a demo summary")
                    privacy = find(tk.Checkbutton, lambda w: "Privacy-minimized" in w.cget("text"))
                    privacy.invoke()
                    require(save.cget("text") == "Export full report", "Full export label did not update")
                    save.invoke()  # decline warning; must not open save dialog
                    require(save_dialog.call_count == 2 and not full_json.exists(), "Declining full-report warning did not cancel export")
                    save.invoke()  # accept, full JSON
                    save.invoke()  # accept, full HTML, same snapshot
                    raw = json.loads(full_json.read_text(encoding="utf-8"))
                    require(raw.get("mode") == "demo", "Full JSON was not a demo baseline")
                    validate_json(raw)
                    validate_html(raw, full_html.read_text(encoding="utf-8"))
                    privacy.invoke()
                    require(save.cget("text") == "Export privacy summary", "Privacy export label did not restore")
                    print("PASS: privacy export, warning cancel, and matched full GUI HTML/JSON exports", flush=True)

                    dedicated_save = button("Save comparison baseline")
                    require(str(dedicated_save.cget("state")) == "normal", "Dedicated baseline save is disabled")
                    dedicated_save.invoke()  # decline: no file dialog, folder or export
                    require(save_dialog.call_count == 4 and not suggested.exists(),
                            "Declining dedicated save created a directory or opened a dialog")
                    dedicated_save.invoke()  # confirm, cancel file dialog
                    require(not dedicated.exists(), "Canceling the file dialog created a baseline")
                    dedicated_save.invoke()  # confirm, save full JSON
                    require(save_dialog.call_args.kwargs["initialdir"] == str(suggested), "Incorrect default baseline directory")
                    require(save_dialog.call_args.kwargs["initialfile"].startswith("HTL-Full-Baseline-"), "Incorrect suggested baseline filename")
                    require(save_dialog.call_args.kwargs["defaultextension"] == ".json", "Comparison baseline must default to JSON")
                    require(save.cget("text") == "Export privacy summary", "Dedicated baseline changed privacy mode")
                    validate_json(htl.read_baseline(dedicated))
                    compare_button = button("Compare earlier JSON")
                    compare_button.invoke()  # privacy JSON
                    require("privacy summary" in error_dialog.call_args.args[1] and
                            "Save comparison baseline" in error_dialog.call_args.args[1],
                            "Privacy report rejection did not explain recovery")
                    require(not comp.get_children(), "Invalid input unexpectedly populated comparison")
                    compare_button.invoke()  # dedicated full JSON
                    require(len(comp.get_children()) == 16, "Comparison table missing rows")
                    require(all(comp.item(row,"values")[-1] == "Unchanged" for row in comp.get_children()), "Synthetic comparison did not match")
                    comp_save = button("Export comparison")
                    comp_save.invoke()
                    saved = json.loads(comparison.read_text(encoding="utf-8"))
                    validate_privacy_json(saved)
                    require(save_dialog.call_args.kwargs["initialfile"] == "HTL-Comparison.html", "Comparison filename contains scan metadata")
                    require(saved.get("report_type") == "htl-baseline-comparison" and saved.get("source_mode") == "demo", "Comparison export missing")
                    compare_button.invoke()  # comparison JSON is not a baseline
                    require("comparison report" in error_dialog.call_args.args[1] and
                            "Save comparison baseline" in error_dialog.call_args.args[1],
                            "Comparison report rejection did not explain recovery")
                    compare_button.invoke()  # original synthetic comparison input
                    comp_save.invoke()  # attempt to overwrite the disposable comparison input
                    require(error_dialog.call_count == 3 and "must not overwrite" in str(error_dialog.call_args.args[1]), "Comparison overwrite guard did not report rejection")
                    require(digest(baseline) == before, "Comparison input was modified")
                    print("PASS: comparison export and input SHA256 unchanged", flush=True)
                    button("Run baseline").invoke()
                    wait_for(lambda: str(save.cget("state")) == "normal", "Refresh did not complete")
                    require(not comp.get_children() and str(comp_save.cget("state")) == "disabled", "Refresh did not clear stale comparison")
                    require(confirm_dialog.call_count == 6 and save_dialog.call_count == 8 and open_dialog.call_count == 4, "Unexpected file dialog or warning count")
                    print("PASS: refresh cleared previous comparison", flush=True)
                    result["passed"] = True
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
                finally:
                    root.destroy()

            root.after(500, checks)
            return root

        try:
            with patch.object(tk, "Tk", side_effect=factory), \
                 patch.object(htl, "collect", side_effect=safe_collect), \
                 patch.object(htl, "comparison_baseline_directory", return_value=suggested), \
                 patch.object(filedialog, "asksaveasfilename", side_effect=[str(share),str(share_html),str(full_json),str(full_html),"",str(dedicated),str(comparison),str(baseline)]) as save_dialog, \
                 patch.object(filedialog, "askopenfilename", side_effect=[str(share),str(dedicated),str(comparison),str(baseline)]) as open_dialog, \
                 patch.object(messagebox, "askyesno", side_effect=[False,True,True,False,True,True]) as confirm_dialog, \
                 patch.object(messagebox, "showerror") as error_dialog:
                htl.ui(True)
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
    if not result["passed"]:
        print("FAIL: GUI acceptance: " + (result["error"] or "window closed before tests completed"))
        return 1
    print("PASS: synthetic GUI acceptance complete. No live queries or real reports used.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
