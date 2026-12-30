"""Privacy-minimized summaries and local-only comparisons of HTL raw baselines.

Only fixed labels and controlled values are emitted. A summary still describes
security posture: minimization is not anonymity, and it is not a full report.
"""
from __future__ import annotations

import html
import json
import math
from pathlib import Path
from typing import Any

REPORT_VERSIONS = frozenset(("1.0", "1.1-dev", "1.1"))
SECTION_KEYS = ("system", "network", "connections", "firewall", "defender",
                "antivirus", "startup", "processes")
PROFILES = ("Domain", "Private", "Public")
UNKNOWN = "Unknown"
MAX_REPORT_BYTES = 8 * 1024 * 1024
SHARE_NOTICE = ("Privacy-minimized summary. Raw inventory, addresses, device details, "
                "paths, timestamps and free-text collector messages are omitted. "
                "Security posture is still sensitive; review before sharing. "
                "Not a security certification.")
COMPARE_NOTICE = ("Compare only baselines from the same authorized workstation, in "
                  "chronological order. Identity is not verified. Changes and "
                  "availability differences do not prove an improvement or regression.")


def read_baseline(path: Path) -> dict:
    """Read a bounded, local JSON file; never print raw report values."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise ValueError("Report exceeds the 8 MiB comparison limit.")
        report = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Unable to read a valid local JSON baseline.") from exc
    _validated_sections(report)
    return report


def _validated_sections(report: Any) -> dict:
    if (not isinstance(report, dict) or not isinstance(report.get("version"), str)
            or report["version"] not in REPORT_VERSIONS):
        raise ValueError("Expected a raw HTL v1.0, v1.1-dev, or v1.1 baseline.")
    if report.get("mode") not in ("demo", "local"):
        raise ValueError("Invalid baseline mode.")
    sections = report.get("sections")
    if not isinstance(sections, dict) or set(sections) != set(SECTION_KEYS):
        raise ValueError("Expected all eight HTL baseline sections.")
    for key in SECTION_KEYS:
        section = sections[key]
        if not isinstance(section, dict) or section.get("status") not in ("collected", "unavailable"):
            raise ValueError("Invalid baseline section status.")
        if section["status"] == "collected":
            expected = dict if key in ("system", "defender") else list
            if not isinstance(section.get("data"), expected):
                raise ValueError("Invalid baseline data shape.")
            if expected is list and any(not isinstance(x, dict) for x in section["data"]):
                raise ValueError("Invalid baseline inventory entry.")
    return sections


def _data(sections: dict, key: str, default: Any) -> Any:
    s = sections[key]
    return s["data"] if s["status"] == "collected" else default


def _bool(value: Any, *, strings: bool = False) -> str:
    if value is True or (strings and isinstance(value, str) and value.lower() == "true"):
        return "Enabled"
    if value is False or (strings and isinstance(value, str) and value.lower() == "false"):
        return "Disabled"
    return UNKNOWN


def _number(value: Any) -> bool:
    # bool is a subclass of int; accepting it would manufacture a status.
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and (isinstance(value, int) or math.isfinite(value)))


def _disk_check(system: dict) -> str:
    disks = system.get("disks")
    if not isinstance(disks, list) or not disks:
        return UNKNOWN
    all_valid = True
    for disk in disks:
        if not isinstance(disk, dict):
            all_valid = False
            continue
        t, f = disk.get("total_gb"), disk.get("free_gb")
        if not (_number(t) and _number(f) and 0 < t and 0 <= f <= t):
            all_valid = False
            continue
        if f * 10 < t:
            return "Review: below 10%"
    return "No reported disk below 10%" if all_valid else UNKNOWN


def share_summary(report: dict) -> dict:
    """Project untrusted report text into a deliberately narrow allowlist."""
    sections = _validated_sections(report)
    firewall = _data(sections, "firewall", [])
    defender = _data(sections, "defender", {})
    system = _data(sections, "system", {})
    checks = {}
    for profile in PROFILES:
        matches = [x for x in firewall if x.get("profile") == profile]
        # Ambiguous duplicate profiles must not result in a definitive verdict.
        checks[f"{profile} firewall"] = (
            _bool(matches[0].get("enabled"), strings=True) if len(matches) == 1 else UNKNOWN
        )
    for key, label in (("antivirus_enabled", "Defender antivirus"),
                       ("realtime_enabled", "Defender real-time protection"),
                       ("behavior_monitor_enabled", "Defender behavior monitoring")):
        checks[label] = _bool(defender.get(key))
    age = defender.get("signatures_age_days")
    checks["Defender signature age"] = (
        ("Review: older than 7 days" if age > 7 else "Within 7 days")
        if _number(age) and 0 <= age <= 36500 else UNKNOWN
    )
    checks["Disk free space"] = _disk_check(system)
    return {
        "report_type": "htl-privacy-summary",
        "schema_version": 1,
        "source_version": report["version"],
        "source_mode": report["mode"],
        "notice": SHARE_NOTICE,
        "section_availability": {
            key: "Collected" if sections[key]["status"] == "collected" else "Unavailable"
            for key in SECTION_KEYS
        },
        "checks": checks,
    }


def compare_baselines(previous: dict, current: dict) -> dict:
    """Compare controlled checks and collector availability, without raw values."""
    old, new = share_summary(previous), share_summary(current)
    if old["source_mode"] != new["source_mode"]:
        raise ValueError("Demo and local baselines cannot be compared.")
    rows = []
    for group in ("checks", "section_availability"):
        for label, before in old[group].items():
            after = new[group][label]
            if before == after:
                change = "Unknown in both" if before in (UNKNOWN, "Unavailable") else "Unchanged"
            elif before in (UNKNOWN, "Unavailable") or after in (UNKNOWN, "Unavailable"):
                change = "Availability changed"
            else:
                change = "Changed"
            rows.append({"category": "Security check" if group == "checks" else "Collector",
                         "item": label, "before": before, "after": after, "change": change})
    return {"report_type": "htl-baseline-comparison", "schema_version": 1,
            "source_mode": old["source_mode"],
            "notice": COMPARE_NOTICE + " " + SHARE_NOTICE,
            "items": rows}


def export_summary(summary: dict, path: Path) -> None:
    """Write a generated summary or comparison as JSON or escaped, static HTML."""
    if summary.get("report_type") not in ("htl-privacy-summary", "htl-baseline-comparison"):
        raise ValueError("Unsupported summary type.")
    if path.suffix.lower() == ".json":
        path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return
    if path.suffix.lower() != ".html":
        raise ValueError("Choose a .json or .html file.")
    esc = lambda x: html.escape(str(x), quote=True)
    is_compare = summary["report_type"] == "htl-baseline-comparison"
    title = "HTL Baseline Comparison" if is_compare else "HTL Privacy Summary"
    def table(headers, rows):
        return ("<table><thead><tr>" + "".join("<th>" + esc(x) + "</th>" for x in headers)
                + "</tr></thead><tbody>" + "".join("<tr>" + "".join("<td>" + esc(x) + "</td>"
                    for x in row) + "</tr>" for row in rows) + "</tbody></table>")
    if is_compare:
        body = table(("Category", "Item", "Previous", "Current", "Change"),
                     ([row[k] for k in ("category", "item", "before", "after", "change")]
                      for row in summary["items"]))
    else:
        body = ("<h2>Security checks</h2>" + table(("Check", "Status"), summary["checks"].items())
                + "<h2>Collector availability</h2>" + table(("Section", "Status"),
                                                             summary["section_availability"].items()))
    path.write_text(f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title}</title><style>
body{{font:16px system-ui;background:#0b1324;color:#e7edf8;max-width:1020px;margin:auto;padding:24px}}
h1{{color:#69d2ef}} p{{line-height:1.5}} table{{border-collapse:collapse;width:100%;background:#14213a}}
td,th{{padding:10px;text-align:left;border:1px solid #253653;overflow-wrap:anywhere}} .notice{{border-left:4px solid #69d2ef;padding:10px 15px}}
</style><h1>{title}</h1><p>Mode: {esc(summary['source_mode'].upper())}</p>
<p class="notice">{esc(summary['notice'])}</p>{body}</html>""", encoding="utf-8")
