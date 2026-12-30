import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
import subprocess
import htl_security_toolkit as h

class ToolkitTests(unittest.TestCase):
    def test_demo_sections_and_findings(self):
        r=h.collect(True)
        self.assertEqual(r["mode"],"demo")
        self.assertEqual(len(r["sections"]),8)
        self.assertTrue(any(f["status"]=="Review" and f["item"]=="Public firewall" for f in r["findings"]))
        self.assertTrue(any(f["status"]=="OK" for f in r["findings"]))

    def test_unknown_does_not_pass(self):
        r={"sections":{k:{"status":"unavailable"} for k in h.SECTIONS}}
        self.assertTrue(h.findings(r))
        self.assertTrue(all(f["status"]=="Unknown" for f in h.findings(r)))

    def test_empty_arrays_and_singletons(self):
        self.assertEqual(h.parse_powershell_json('{"data":[]}'),[])
        self.assertEqual(h.parse_powershell_json('{"data":[{"name":"test"}]}'),[{"name":"test"}])
        with self.assertRaises(ValueError):
            h.parse_powershell_json('{"wrong":0}')

    def test_collector_error_handling(self):
        with patch.object(h.subprocess,"run",side_effect=subprocess.TimeoutExpired("ps",35)):
            self.assertEqual(h.read_section("powershell.exe","firewall")["status"],"unavailable")
        with patch.object(h.subprocess,"run",return_value=Mock(returncode=1)):
            self.assertEqual(h.read_section("powershell.exe","system")["status"],"unavailable")
        with patch.object(h.subprocess,"run",return_value=Mock(returncode=0,stdout='{"data":[]}')):
            self.assertEqual(h.read_section("powershell.exe","network")["data"],[])

    def test_exports_and_html_escape(self):
        r=h.collect(True)
        r["sections"]["startup"]["data"]=[{"name":"<script>","location":"Example"}]
        with tempfile.TemporaryDirectory() as d:
            j=Path(d)/"test.json"; p=Path(d)/"test.html"
            h.export_report(r,j); h.export_report(r,p)
            self.assertEqual(json.loads(j.read_text())["mode"],"demo")
            markup=p.read_text()
            self.assertIn("&lt;script&gt;",markup)
            self.assertNotIn("<script>",markup)
            self.assertIn("DEMO",markup)
            self.assertIn("Public firewall",markup)
            with self.assertRaises(ValueError):
                h.export_report(r,Path(d)/"invalid.txt")

    def test_findings_filter_preserves_complete_report(self):
        from copy import deepcopy
        r=h.collect(True)
        original=deepcopy(r)
        self.assertEqual(h.filter_findings(r),r["findings"])
        self.assertEqual([x["item"] for x in h.filter_findings(r,"Review","PUBLIC")],["Public firewall"])
        self.assertTrue(all(x["status"]=="OK" for x in h.filter_findings(r,"OK")))
        self.assertEqual(h.filter_findings(r,"Review","no such finding"),[])
        self.assertEqual(h.filter_findings(r,"OK","  reported enabled  "),
                         [x for x in r["findings"] if x["status"]=="OK" and "reported enabled" in x["description"].lower()])
        self.assertEqual(r,original)
        with self.assertRaises(ValueError): h.filter_findings(r,"Critical")

    def test_unknown_findings_filter(self):
        r={"sections":{k:{"status":"unavailable"} for k in h.SECTIONS}}
        r["findings"]=h.findings(r)
        self.assertEqual(h.filter_findings(r,"Unknown"),r["findings"])
        self.assertEqual(h.filter_findings(r,"OK"),[])

    def test_threshold(self):
        r=h.collect(True)
        r["sections"]["system"]["data"]={"disks":[{"drive":"X:","total_gb":100,"free_gb":9}]}
        self.assertIn("Review",[f["status"] for f in h.findings(r) if f["item"]=="X: free space"])

if __name__=="__main__":
    unittest.main()
