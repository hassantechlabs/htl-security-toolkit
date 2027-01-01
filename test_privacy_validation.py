"""Fail-closed privacy export tests using synthetic data only."""
import contextlib
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import htl_security_toolkit as htl
from report_tools import compare_baselines, export_summary, share_summary
from validate_reports import (
    ValidationError, main as validate_main, validate_json,
    validate_privacy_html, validate_privacy_json,
)


class PrivacyValidationTests(unittest.TestCase):
    def setUp(self):
        self.raw = htl.collect(True)
        self.summary = share_summary(self.raw)
        self.comparison = compare_baselines(self.raw, self.raw)

    def test_redacted_export_is_non_mutating_and_full_export_unchanged(self):
        raw = self.raw
        raw["timestamp"] = "PRIVATE_TIMESTAMP"
        raw["sections"]["network"]["data"][0]["adapter"] = "PRIVATE_USER@example.invalid"
        raw["sections"]["network"]["data"][0]["ipv4"] = ["203.0.113.98"]
        raw["sections"]["system"]["data"]["disks"] = [
            {"drive": "PRIVATE_DRIVE", "total_gb": 100, "free_gb": 5}]
        raw["sections"]["defender"]["data"]["signatures_age_days"] = 9
        raw["sections"]["defender"]["data"]["realtime_enabled"] = False
        raw["findings"] = htl.findings(raw)
        before = deepcopy(raw)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            private_json, private_html = root / "summary.json", root / "summary.html"
            full_json = root / "raw.json"
            htl.export_report(raw, private_json, redact=True)
            htl.export_report(raw, private_html, redact=True)
            htl.export_report(raw, full_json)
            result = json.loads(private_json.read_text(encoding="utf-8"))
            validate_privacy_json(result)
            validate_privacy_html(result, private_html.read_text(encoding="utf-8"))
            for path in (private_json, private_html):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("PRIVATE_", text)
                self.assertNotIn("203.0.113.98", text)
                self.assertIn("Review: below 10%", text)
                self.assertIn("Review: older than 7 days", text)
            self.assertEqual(result["checks"]["Defender real-time protection"], "Disabled")
            self.assertEqual(result["checks"]["Public firewall"], "Disabled")
            self.assertEqual(json.loads(full_json.read_text(encoding="utf-8")), before)
            validate_json(before)
        self.assertEqual(raw, before)

    def test_invalid_summary_cannot_create_or_overwrite_files(self):
        def mutations():
            for key, value in (("timestamp", "PRIVATE_TIMESTAMP"),
                               ("report_type", "PRIVATE_TYPE"),
                               ("source_version", "PRIVATE_DEVICE"),
                               ("source_mode", "PRIVATE_USER"),
                               ("notice", "PRIVATE_ERROR"),
                               ("schema_version", True)):
                bad = deepcopy(self.summary)
                bad[key] = value
                yield bad
            for field in ("checks", "section_availability"):
                bad = deepcopy(self.summary)
                bad[field]["PRIVATE_KEY"] = "PRIVATE_VALUE"
                yield bad
                bad = deepcopy(self.summary)
                key = next(iter(bad[field]))
                bad[field][key] = ["PRIVATE_VALUE"]
                yield bad
                bad = deepcopy(self.summary)
                del bad[field][key]
                yield bad
            bad = deepcopy(self.summary)
            bad["section_availability"]["firewall"] = "Unavailable"
            yield bad
        with tempfile.TemporaryDirectory() as folder:
            for bad in mutations():
                with self.subTest(fields=list(bad)):
                    for ext in ("json", "html"):
                        target = Path(folder) / f"existing.{ext}"
                        target.write_bytes(b"unchanged")
                        with self.assertRaises(ValueError):
                            export_summary(bad, target)
                        self.assertEqual(target.read_bytes(), b"unchanged")
                        target = Path(folder) / f"missing.{ext}"
                        with self.assertRaises(ValueError):
                            export_summary(bad, target)
                        self.assertFalse(target.exists())

    def test_invalid_comparison_rows_rejected(self):
        for mutate in (
            lambda r: r["items"][0].update(secret="PRIVATE_VALUE"),
            lambda r: r["items"][0].update(item="PRIVATE_ITEM"),
            lambda r: r["items"][0].update(before="PRIVATE_VALUE"),
            lambda r: r["items"][0].update(change="Changed"),
            lambda r: r["items"].__setitem__(1, deepcopy(r["items"][0])),
            lambda r: r["items"].pop(),
            lambda r: r["items"][-1].update(before="Unavailable", change="Unchanged"),
        ):
            bad = deepcopy(self.comparison)
            mutate(bad)
            with self.assertRaises(ValidationError):
                validate_privacy_json(bad)

    def test_valid_unknown_availability_and_change_survive(self):
        earlier = deepcopy(self.raw)
        self.raw["sections"]["defender"] = {"status": "unavailable", "detail": "PRIVATE_ERROR"}
        self.raw["sections"]["system"]["data"]["disks"] = [{"total_gb": None}]
        summary = share_summary(self.raw)
        self.assertEqual(summary["checks"]["Defender antivirus"], "Unknown")
        self.assertEqual(summary["checks"]["Disk free space"], "Unknown")
        validate_privacy_json(summary)
        result = compare_baselines(earlier, self.raw)
        validate_privacy_json(result)
        self.assertIn("Availability changed", [row["change"] for row in result["items"]])
        self.assertNotIn("PRIVATE_ERROR", json.dumps(result))

    def test_canonical_html_catches_hidden_content_and_mismatched_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            for report in (self.summary, self.comparison):
                target = Path(folder) / "privacy.html"
                export_summary(report, target)
                html = target.read_text(encoding="utf-8")
                validate_privacy_html(report, html)
                validate_privacy_html(report, html.replace("\n", "\r\n"))
                for modified in (
                    html.replace("</html>", "<!-- PRIVATE_COMMENT --></html>"),
                    html.replace("<h1>", '<h1 title="PRIVATE_VALUE">'),
                    html.replace("</html>", '<script>PRIVATE_SCRIPT</script></html>'),
                    html.replace("Disabled", "Enabled"),
                ):
                    with self.assertRaises(ValidationError):
                        validate_privacy_html(report, modified)

    def test_cli_privacy_success_for_summary_and_comparison(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for report in (self.summary, self.comparison):
                j, h = root / "privacy.json", root / "privacy.html"
                export_summary(report, j)
                export_summary(report, h)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(validate_main([str(j), "--privacy", "--html", str(h)]), 0)
                self.assertIn("canonical JSON rendering", out.getvalue())
                self.assertIn("Security posture remains sensitive", out.getvalue())

    def test_cli_privacy_rejects_duplicate_keys_raw_and_hidden_html(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            j, h = root / "privacy.json", root / "privacy.html"
            raw = json.dumps(self.summary)
            for text in (
                raw.replace('"source_mode": "demo"', '"source_mode": "PRIVATE_VALUE", "source_mode": "demo"'),
                json.dumps(self.raw),
                raw.replace('"schema_version": 1', '"schema_version": NaN'),
            ):
                j.write_text(text, encoding="utf-8")
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(validate_main([str(j), "--privacy"]), 1)
                self.assertNotIn("PRIVATE_", err.getvalue())
            export_summary(self.summary, j)
            export_summary(self.summary, h)
            h.write_text(h.read_text(encoding="utf-8") + "<!-- PRIVATE_VALUE -->", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(validate_main([str(j), "--privacy", "--html", str(h)]), 1)
            self.assertNotIn("PRIVATE_", err.getvalue())

    def test_privacy_validation_bounded_input(self):
        with tempfile.TemporaryDirectory() as folder:
            j = Path(folder) / "limit.json"
            j.write_text(" " * 101, encoding="utf-8")
            with patch("validate_reports.MAX_REPORT_BYTES", 100), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(validate_main([str(j), "--privacy"]), 1)
            self.assertIn("validation limit", err.getvalue())

    def test_cli_redacted_stdout_and_failure_never_fall_back_to_raw(self):
        self.raw["timestamp"] = "PRIVATE_TIMESTAMP"
        with patch.object(htl, "collect", return_value=self.raw):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(htl.main(["--demo", "--scan", "--redact"]), 0)
            self.assertNotIn("PRIVATE_", out.getvalue())
            validate_privacy_json(json.loads(out.getvalue()))
            with tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "invalid.json"
                with patch.object(htl, "share_summary", side_effect=ValueError("Invalid baseline")), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(htl.main(["--demo", "--redact", "--output", str(target)]), 1)
                self.assertFalse(target.exists())

    def test_offline_redaction_from_saved_full_report(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for version in ("1.0", "1.1-dev", "1.1", "1.1.1", "1.2"):
                self.raw["version"] = version
                source = root / "full.json"
                htl.export_report(self.raw, source)
                before = source.read_bytes()
                j, h = root / "privacy.json", root / "privacy.html"
                with patch.object(htl, "collect", side_effect=AssertionError("Unexpected collection")):
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        self.assertEqual(htl.main(["--redact-from", str(source)]), 0)
                    expected = share_summary(self.raw)
                    self.assertEqual(json.loads(out.getvalue()), expected)
                    with contextlib.redirect_stdout(io.StringIO()):
                        for target in (j, h):
                            self.assertEqual(htl.main(["--redact-from", str(source), "--output", str(target)]), 0)
                    self.assertEqual(json.loads(j.read_text(encoding="utf-8")), expected)
                    validate_privacy_html(expected, h.read_text(encoding="utf-8"))
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(htl.main(["--redact-from", str(source), "--output", str(source)]), 1)
                        self.assertEqual(htl.main(["--redact-from", str(j)]), 1)
                self.assertEqual(source.read_bytes(), before)

    def test_stdout_rejects_untrusted_payload_without_echo(self):
        bad = deepcopy(self.summary)
        bad["hostname"] = "PRIVATE_HOST"
        with patch.object(htl, "share_summary", return_value=bad), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(htl.main(["--demo", "--scan", "--redact"]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("PRIVATE_", err.getvalue())

    def test_offline_redaction_rejects_hardlink_to_source(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder) / "full.json", Path(folder) / "link.json"
            htl.export_report(self.raw, source)
            before = source.read_bytes()
            try:
                os.link(source, target)
            except OSError:
                self.skipTest("Hard links not supported by filesystem")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(htl.main(["--redact-from", str(source), "--output", str(target)]), 1)
            self.assertEqual(source.read_bytes(), before)
            self.assertEqual(target.read_bytes(), before)

    def test_offline_redaction_rejects_mixed_modes(self):
        for flag in ("--scan", "--demo", "--redact", "--compare"):
            args = ["--redact-from", "full.json", flag]
            if flag == "--compare":
                args += ["a.json", "b.json"]
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                htl.main(args)
            self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
