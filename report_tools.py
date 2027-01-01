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

REPORT_VERSIONS = frozenset(("1.0", "1.1-dev", "1.1", "1.1.1", "1.2"))
SECTION_KEYS = ("system", "network", "connections", "firewall", "defender",
                "antivirus", "startup", "processes")
PROFILES = ("Domain", "Private", "Public")
UNKNOWN = "Unknown"
MAX_REPORT_BYTES = 8 * 1024 * 1024
SHARE_NOTICE = ("Privacy-minimized summary. Raw inventory, addresses, device details, "
                "paths, timestamps and free-text collector messages are omitted. "
                "Security posture is still sensitive; review before sharing. "
                "Not a security certification.")
BOOLEAN_CHECKS = (*[f"{profile} firewall" for profile in PROFILES],
                  "Defender antivirus", "Defender real-time protection",
                  "Defender behavior monitoring")
CHECK_VALUES = {
    **{label: ("Enabled", "Disabled", UNKNOWN) for label in BOOLEAN_CHECKS},
    "Defender signature age": ("Review: older than 7 days", "Within 7 days", UNKNOWN),
    "Disk free space": ("Review: below 10%", "No reported disk below 10%", UNKNOWN),
}
AVAILABILITY_VALUES = ("Collected", "Unavailable")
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
        raise ValueError("Unable to read a valid local JSON baseline. Select an accessible full .json baseline, not an HTML report.") from exc
    _validated_sections(report)
    return report


def _validated_sections(report: Any) -> dict:
    # Both minimized export types are deliberately missing raw inventory.
    # Recognize their fixed type markers without echoing untrusted report text.
    if isinstance(report, dict):
        kind = report.get("report_type")
        if kind == "htl-privacy-summary":
            raise ValueError("This file is a privacy summary, not a full baseline. "
                             "Use Save comparison baseline in the toolkit, then select that full JSON file. "
                             "Keep full baselines private.")
        if kind == "htl-baseline-comparison":
            raise ValueError("This file is a comparison report, not a full baseline. "
                             "Use Save comparison baseline in the toolkit, then select that full JSON file. "
                             "Keep full baselines private.")
    if (not isinstance(report, dict) or not isinstance(report.get("version"), str)
            or report["version"] not in REPORT_VERSIONS):
        raise ValueError("Expected a raw HTL v1.0, v1.1-dev, v1.1, v1.1.1, or v1.2 baseline. "
                         "Select a supported full JSON baseline created with Save comparison baseline "
                         "or Export full report (JSON).")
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
        raise ValueError("Demo and local baselines cannot be compared. Select an earlier full baseline from the same mode and authorized workstation.")
    rows = []
    for group in ("checks", "section_availability"):
        for label, before in old[group].items():
            after = new[group][label]
            change = _change(before, after)
            rows.append({"category": "Security check" if group == "checks" else "Collector",
                         "item": label, "before": before, "after": after, "change": change})
    return {"report_type": "htl-baseline-comparison", "schema_version": 1,
            "source_mode": old["source_mode"],
            "notice": COMPARE_NOTICE + " " + SHARE_NOTICE,
            "items": rows}


def _change(before: str, after: str) -> str:
    if before == after:
        return "Unknown in both" if before in (UNKNOWN, "Unavailable") else "Unchanged"
    if before in (UNKNOWN, "Unavailable") or after in (UNKNOWN, "Unavailable"):
        return "Availability changed"
    return "Changed"


def validate_privacy_payload(payload: Any) -> None:
    """Reject anything outside the published, fixed privacy schema.

    Validate keys as well as values: unexpected metadata, free text and
    duplicate comparison rows must never reach either file writer.
    """
    def require(condition):
        if not condition:
            raise ValueError("Privacy payload contains unexpected fields or values.")

    def exact_keys(obj, keys):
        return isinstance(obj, dict) and set(obj) == set(keys)

    def allowed(value, choices):
        return isinstance(value, str) and value in choices

    require(isinstance(payload, dict))
    require(type(payload.get("schema_version")) is int and payload["schema_version"] == 1)
    require(allowed(payload.get("source_mode"), ("demo", "local")))
    kind = payload.get("report_type")
    if kind == "htl-privacy-summary":
        require(exact_keys(payload, ("report_type", "schema_version", "source_version",
                                    "source_mode", "notice", "section_availability", "checks")))
        require(allowed(payload["source_version"], REPORT_VERSIONS))
        require(payload["notice"] == SHARE_NOTICE)
        require(exact_keys(payload["checks"], CHECK_VALUES))
        require(exact_keys(payload["section_availability"], SECTION_KEYS))
        for label, choices in CHECK_VALUES.items():
            require(allowed(payload["checks"][label], choices))
        for value in payload["section_availability"].values():
            require(allowed(value, AVAILABILITY_VALUES))
        # Unavailable collectors cannot claim definitive checks.
        for section, labels in (
            ("firewall", BOOLEAN_CHECKS[:3]),
            ("defender", (*BOOLEAN_CHECKS[3:], "Defender signature age")),
            ("system", ("Disk free space",)),
        ):
            if payload["section_availability"][section] == "Unavailable":
                require(all(payload["checks"][label] == UNKNOWN for label in labels))
    elif kind == "htl-baseline-comparison":
        require(exact_keys(payload, ("report_type", "schema_version", "source_mode",
                                    "notice", "items")))
        require(payload["notice"] == COMPARE_NOTICE + " " + SHARE_NOTICE)
        expected = {("Security check", label): choices for label, choices in CHECK_VALUES.items()}
        expected.update({("Collector", label): AVAILABILITY_VALUES for label in SECTION_KEYS})
        rows = payload["items"]
        require(isinstance(rows, list) and len(rows) == len(expected))
        seen = {}
        for row in rows:
            require(exact_keys(row, ("category", "item", "before", "after", "change")))
            require(isinstance(row["category"], str) and isinstance(row["item"], str))
            key = (row["category"], row["item"])
            require(key in expected and key not in seen)
            require(allowed(row["before"], expected[key]) and allowed(row["after"], expected[key]))
            require(row["change"] == _change(row["before"], row["after"]))
            seen[key] = row
        for section, labels in (
            ("firewall", BOOLEAN_CHECKS[:3]),
            ("defender", (*BOOLEAN_CHECKS[3:], "Defender signature age")),
            ("system", ("Disk free space",)),
        ):
            for side in ("before", "after"):
                if seen[("Collector", section)][side] == "Unavailable":
                    require(all(seen[("Security check", label)][side] == UNKNOWN for label in labels))
    else:
        raise ValueError("Unsupported privacy payload type.")


def render_summary_html(summary: dict) -> str:
    """Produce the canonical static HTML for a validated privacy payload."""
    validate_privacy_payload(summary)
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
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title}</title><style>
body{{font:16px system-ui;background:#0b1324;color:#e7edf8;max-width:1020px;margin:auto;padding:24px}}
h1{{color:#69d2ef}} p{{line-height:1.5}} table{{border-collapse:collapse;width:100%;background:#14213a}}
td,th{{padding:10px;text-align:left;border:1px solid #253653;overflow-wrap:anywhere}} .notice{{border-left:4px solid #69d2ef;padding:10px 15px}}
</style><h1>{title}</h1><p>Mode: {esc(summary['source_mode'].upper())}</p>
<p class="notice">{esc(summary['notice'])}</p>{body}</html>"""


def render_summary_json(summary: dict) -> str:
    """Produce validated JSON for file and stdout exports."""
    validate_privacy_payload(summary)
    return json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def export_summary(summary: dict, path: Path) -> None:
    """Fail closed before writing any privacy summary or comparison."""
    if path.suffix.lower() == ".json":
        content = render_summary_json(summary)
    elif path.suffix.lower() == ".html":
        content = render_summary_html(summary)
    else:
        raise ValueError("Choose a .json or .html file.")
    path.write_text(content, encoding="utf-8")
