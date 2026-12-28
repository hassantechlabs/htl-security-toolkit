import copy
from pathlib import Path
import tempfile
import unittest

from htl_security_toolkit import collect, export_report, findings
from validate_reports import validate_json, validate_html, ValidationError


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.report = collect(True)

    def test_pair_matches(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "demo.html"
            export_report(self.report, path)
            self.assertEqual(validate_json(self.report)["collected"], 8)
            validate_html(self.report, path.read_text(encoding="utf-8"))

    def test_unavailable_is_not_a_structural_error(self):
        self.report["sections"]["firewall"] = {
            "title": "Firewall profiles", "status": "unavailable", "detail": "test"
        }
        self.report["findings"] = findings(self.report)
        self.assertEqual(validate_json(self.report)["collected"], 7)

    def test_missing_section_and_invalid_findings(self):
        bad = copy.deepcopy(self.report)
        del bad["sections"]["system"]
        with self.assertRaises(ValidationError):
            validate_json(bad)
        bad = copy.deepcopy(self.report)
        bad["findings"][0]["status"] = "Review"
        with self.assertRaises(ValidationError):
            validate_json(bad)

    def test_mismatched_html_and_changed_rows(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "demo.html"
            export_report(self.report, path)
            markup = path.read_text(encoding="utf-8")
            with self.assertRaises(ValidationError):
                validate_html(self.report, markup.replace(self.report["timestamp"], "other-time"))
            with self.assertRaises(ValidationError):
                validate_html(self.report, markup.replace("Public firewall", "other label"))

if __name__ == "__main__":
    unittest.main()
