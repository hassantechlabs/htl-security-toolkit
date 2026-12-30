"""Validate full HTL baseline pairs or fixed-schema privacy exports without printing endpoint values."""
from __future__ import annotations
import argparse
from collections import Counter
from html.parser import HTMLParser
import json
from pathlib import Path
import sys

from htl_security_toolkit import SECTIONS, detail_rows, findings
from report_tools import MAX_REPORT_BYTES, REPORT_VERSIONS, render_summary_html, validate_privacy_payload


class ValidationError(ValueError):
    """A safe message that never contains endpoint data."""


class ReportHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows = []
        self.headings = []
        self.paragraphs = []
        self._row = None
        self._capture = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self._row = []
        if tag in ("th", "td", "h1", "h2", "p"):
            self._capture = tag
            self._text = []

    def handle_data(self, text):
        if self._capture:
            self._text.append(text)

    def handle_endtag(self, tag):
        if self._capture == tag:
            text = "".join(self._text)
            if tag in ("td", "th") and self._row is not None:
                self._row.append(text)
            elif tag in ("h1", "h2"):
                self.headings.append(text)
            elif tag == "p":
                self.paragraphs.append(text)
            self._capture = None
            self._text = []
        if tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None


def validate_json(report):
    if isinstance(report, dict):
        if report.get("report_type") == "htl-privacy-summary":
            raise ValidationError("This is a privacy summary, not a full baseline. Use --privacy to validate it, or export a full pair from the same snapshot.")
        if report.get("report_type") == "htl-baseline-comparison":
            raise ValidationError("This is a baseline comparison, not a full baseline. Use --privacy to validate it, or select a full JSON baseline instead.")
    if (not isinstance(report, dict) or not isinstance(report.get("version"), str)
            or report["version"] not in REPORT_VERSIONS):
        raise ValidationError("Unsupported or missing report version.")
    if report.get("mode") not in ("local", "demo"):
        raise ValidationError("Invalid or missing report mode.")
    stamp = report.get("timestamp")
    if not isinstance(stamp, str) or not stamp:
        raise ValidationError("Missing report timestamp.")
    sections = report.get("sections")
    if not isinstance(sections, dict) or set(sections) != set(SECTIONS):
        raise ValidationError("Report must contain exactly the eight expected sections.")
    for key, section in sections.items():
        if not isinstance(section, dict) or section.get("title") != SECTIONS[key][0]:
            raise ValidationError(f"Invalid section metadata: {key}.")
        if section.get("status") == "collected":
            expected_type = dict if key in ("system", "defender") else list
            value = section.get("data")
            if not isinstance(value, expected_type):
                raise ValidationError(f"Unexpected data shape: {key}.")
            if expected_type is list and any(not isinstance(x, dict) for x in value):
                raise ValidationError(f"Unexpected inventory item shape: {key}.")
        elif section.get("status") == "unavailable":
            if not isinstance(section.get("detail"), str) or not section["detail"]:
                raise ValidationError(f"Missing unavailable-data reason: {key}.")
        else:
            raise ValidationError(f"Invalid section status: {key}.")
    try:
        expected = findings(report)
        for key in sections:
            detail_rows(report, key)
    except (AttributeError, TypeError, ValueError, KeyError):
        raise ValidationError("Report contains invalid field values.") from None
    actual = report.get("findings")
    if not isinstance(actual, list) or actual != expected:
        raise ValidationError("Findings do not match the toolkit's baseline rules.")
    return {
        "collected": sum(s["status"] == "collected" for s in sections.values()),
        "findings": Counter(f["status"] for f in actual),
        "mode": report["mode"],
    }


def validate_html(report, markup):
    parser = ReportHTML()
    parser.feed(markup)
    parser.close()
    expected_headings = [
        f"HTL Security Toolkit v{report['version']}", "Baseline review",
        *(s["title"] for s in report["sections"].values()),
    ]
    if parser.headings != expected_headings:
        raise ValidationError("HTML headings or section order do not match JSON.")
    if f"{report['mode'].upper()} • {report['timestamp']}" not in parser.paragraphs:
        raise ValidationError("HTML and JSON are not from the same scan.")
    rows = [[f["status"], f["item"], f["description"]] for f in report["findings"]]
    for key in report["sections"]:
        rows.extend(list(row) for row in detail_rows(report, key))
    if parser.rows != rows:
        raise ValidationError("HTML rows differ from JSON rendering.")


def validate_privacy_json(report):
    """Verify the allowlisted shape and controlled values; never echo data."""
    try:
        validate_privacy_payload(report)
    except ValueError:
        raise ValidationError("Privacy report contains unexpected fields or values.") from None


def validate_privacy_html(report, markup):
    """Match canonical HTML in full, including hidden attributes/comments.

    Row comparison alone could miss identifiers in markup or hidden content.
    Older v1.1 summaries use the same canonical rendering. Line-ending
    differences are permitted, but edited HTML is intentionally rejected.
    """
    validate_privacy_json(report)
    if markup.replace("\r\n", "\n") != render_summary_html(report):
        raise ValidationError("Privacy HTML differs from the canonical JSON rendering.")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("Privacy JSON contains duplicate keys.")
        result[key] = value
    return result


def _read_privacy_file(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValidationError("Privacy export exceeds the 8 MiB validation limit.")
    return raw.decode("utf-8-sig")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("json_report", type=Path)
    p.add_argument("--html", type=Path, help="HTML report exported from the same scan.")
    p.add_argument("--privacy", action="store_true", help="Validate a privacy summary or comparison, not a full baseline.")
    args = p.parse_args(argv)
    try:
        if not args.json_report.is_file():
            raise ValidationError("JSON baseline file not found. Check the saved filename and folder.")
        try:
            if args.privacy:
                report = json.loads(_read_privacy_file(args.json_report), object_pairs_hook=_unique_object)
            else:
                report = json.loads(args.json_report.read_text(encoding="utf-8-sig"))
        except ValidationError:
            raise
        except (OSError, ValueError, UnicodeError, RecursionError):
            raise ValidationError("Could not read valid JSON from the baseline file.") from None
        if args.privacy:
            validate_privacy_json(report)
        else:
            result = validate_json(report)
        if args.html:
            if not args.html.is_file():
                raise ValidationError("HTML report file not found. Check the saved filename and folder.")
            try:
                markup = _read_privacy_file(args.html) if args.privacy else args.html.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeError):
                raise ValidationError("Could not read the HTML report file.") from None
            (validate_privacy_html if args.privacy else validate_html)(report, markup)
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, UnicodeError):
        print("FAIL: Could not read or parse the report file.", file=sys.stderr)
        return 1
    if args.privacy:
        print("PASS: Privacy JSON contains only the expected controlled fields and values.")
        if args.html:
            print("PASS: Privacy HTML matches the canonical JSON rendering.")
        print("No endpoint values printed. Security posture remains sensitive; this is not proof of anonymity or endpoint security.")
        return 0
    status = result["findings"]
    print("PASS: JSON structure and findings are consistent.")
    if args.html:
        print("PASS: HTML and JSON match the same scan and all rendered rows.")
    print(f"Mode: {result['mode']} | Sections: {result['collected']}/8 | "
          f"OK: {status['OK']} | Review: {status['Review']} | Unknown: {status['Unknown']}")
    print("No endpoint values printed. This validates export consistency, not endpoint security.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
