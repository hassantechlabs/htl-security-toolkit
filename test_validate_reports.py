import copy
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from htl_security_toolkit import collect, export_report, findings
from validate_reports import validate_json, validate_html, ValidationError, main
from report_tools import share_summary, compare_baselines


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

    def test_summary_and_comparison_explain_report_type(self):
        with self.assertRaisesRegex(ValidationError,"privacy summary, not a full baseline"):
            validate_json(share_summary(self.report))
        with self.assertRaisesRegex(ValidationError,"baseline comparison, not a full baseline"):
            validate_json(compare_baselines(self.report,self.report))

    def test_cli_safe_missing_file_and_invalid_json_messages(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            raw=root/"PRIVATE_RAW.json"; markup=root/"PRIVATE_HTML.html"
            for args, message in [([str(raw)],"JSON baseline file not found"),
                                  ([str(raw),"--html",str(markup)],"HTML report file not found")]:
                if len(args)>1: raw.write_text(json.dumps(self.report),encoding="utf-8")
                with contextlib.redirect_stderr(io.StringIO()) as out:
                    self.assertEqual(main(args),1)
                self.assertIn(message,out.getvalue())
                self.assertNotIn("PRIVATE_",out.getvalue())
            raw.write_text("PRIVATE_INVALID_CONTENT",encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as out:
                self.assertEqual(main([str(raw)]),1)
            self.assertIn("Could not read valid JSON",out.getvalue())
            self.assertNotIn("PRIVATE_",out.getvalue())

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
