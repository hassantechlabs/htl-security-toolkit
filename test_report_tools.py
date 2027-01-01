"""Synthetic regression and privacy tests; never runs live Windows queries."""
import copy
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import htl_security_toolkit as htl
from report_tools import compare_baselines, export_summary, read_baseline, share_summary
from validate_reports import validate_html, validate_json


class ReportToolsTests(unittest.TestCase):
    def setUp(self):
        self.report = htl.collect(True)

    def test_privacy_projection_excludes_unknown_fields_and_raw_inventory(self):
        report = self.report
        report['timestamp'] = 'PRIVATE_TIMESTAMP'
        report['secret_top_level'] = 'PRIVATE_TOP_LEVEL'
        report['sections']['system']['data'].update({
            'manufacturer':'PRIVATE_MAKER','model':'PRIVATE_DEVICE','os':'PRIVATE_OS',
            'disks':[{'drive':'PRIVATE_DRIVE','total_gb':100,'free_gb':20}],
        })
        report['sections']['network']['data'] = [
            {'adapter':'PRIVATE_ADAPTER','ipv4':['203.0.113.77'],'gateway':['192.0.2.42'],
             'dns':['PRIVATE_DNS']}
        ]
        report['sections']['startup']['data'] = [{'name':'PRIVATE_STARTUP','location':'PRIVATE_PATH'}]
        report['sections']['processes']['data'] = [{'name':'PRIVATE_PROCESS','instances':17}]
        report['sections']['antivirus']['data'] = [{'product':'PRIVATE_PRODUCT'}]
        report['sections']['connections'] = {'title':'PRIVATE_TITLE','status':'unavailable','detail':'PRIVATE_ERROR'}
        report['sections']['firewall']['data'].append({'profile':'PRIVATE_PROFILE','enabled':'False'})
        report['sections']['defender']['data']['engine_version']='PRIVATE_ENGINE'
        report['findings'] = [{'status':'OK','item':'PRIVATE_FINDING','description':'PRIVATE_DESCRIPTION'}]
        unchanged = copy.deepcopy(report)
        result = share_summary(report)
        self.assertEqual(report, unchanged)
        self.assertEqual(result['checks']['Public firewall'],'Disabled')
        self.assertEqual(result['checks']['Disk free space'],'No reported disk below 10%')
        self.assertEqual(result['section_availability']['connections'],'Unavailable')
        with tempfile.TemporaryDirectory() as directory:
            for ext in ('json','html'):
                output = Path(directory) / ('share.'+ext)
                export_summary(result,output)
                text=output.read_text(encoding='utf-8')
                self.assertNotIn('PRIVATE_',text)
                self.assertNotIn('203.0.113.77',text)
                self.assertNotIn('192.0.2.42',text)
                self.assertIn('Public firewall',text)
                self.assertIn('DEMO' if ext=='html' else 'demo',text)

    def test_unknown_and_malformed_values_do_not_become_definitive(self):
        r=self.report
        r['sections']['firewall']['data'] += [{'profile':'Domain','enabled':'False'}]
        r['sections']['defender']['data'].update({'antivirus_enabled':'True','signatures_age_days':True})
        r['sections']['system']['data']['disks']=[{'drive':'C:','total_gb':100,'free_gb':101}]
        checks=share_summary(r)['checks']
        self.assertEqual(checks['Domain firewall'],'Unknown')
        self.assertEqual(checks['Defender antivirus'],'Unknown')
        self.assertEqual(checks['Defender signature age'],'Unknown')
        self.assertEqual(checks['Disk free space'],'Unknown')

    def test_definite_low_disk_and_signature_threshold(self):
        self.report['sections']['system']['data']['disks']=[{'total_gb':100,'free_gb':9.9}]
        self.report['sections']['defender']['data']['signatures_age_days']=8
        checks=share_summary(self.report)['checks']
        self.assertEqual(checks['Disk free space'],'Review: below 10%')
        self.assertEqual(checks['Defender signature age'],'Review: older than 7 days')

    def test_comparison_reports_changes_not_security_verdicts(self):
        previous=copy.deepcopy(self.report)
        previous['version']='1.0'
        current=copy.deepcopy(self.report)
        current['sections']['firewall']['data'][2]['enabled']='True'
        current['sections']['defender']={'status':'unavailable','detail':'PRIVATE_ERROR'}
        result=compare_baselines(previous,current)
        rows={(r['category'],r['item']):r for r in result['items']}
        public=rows['Security check','Public firewall']
        self.assertEqual((public['before'],public['after'],public['change']),('Disabled','Enabled','Changed'))
        self.assertEqual(rows['Collector','defender']['change'],'Availability changed')
        self.assertEqual(rows['Security check','Defender antivirus']['change'],'Availability changed')
        self.assertNotIn('PRIVATE_ERROR',json.dumps(result))

    def test_cannot_compare_demo_and_real_or_summary(self):
        local=copy.deepcopy(self.report)
        local['mode']='local'
        with self.assertRaises(ValueError):
            compare_baselines(self.report,local)
        with self.assertRaises(ValueError):
            compare_baselines(share_summary(self.report),self.report)
        for badver in (None,[],{},'99.0'):
            invalid=copy.deepcopy(self.report)
            invalid['version']=badver
            with self.assertRaises(ValueError):
                share_summary(invalid)
        bad=copy.deepcopy(self.report)
        del bad['sections']['network']
        with self.assertRaises(ValueError):
            share_summary(bad)

    def test_wrong_comparison_file_types_explain_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            for data, label in ((share_summary(self.report), "privacy summary"),
                                (compare_baselines(self.report, self.report), "comparison report")):
                with self.subTest(label=label):
                    export_summary(data, path)
                    before = path.read_bytes()
                    with self.assertRaisesRegex(ValueError, label + ".*Save comparison baseline"):
                        read_baseline(path)
                    self.assertEqual(path.read_bytes(), before)
            path.write_text("<html>example</html>", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"full \.json baseline"):
                read_baseline(path)
            invalid = copy.deepcopy(self.report)
            invalid["version"] = "PRIVATE_UNSUPPORTED"
            path.write_text(json.dumps(invalid), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "supported full JSON baseline") as failure:
                read_baseline(path)
            self.assertNotIn("PRIVATE_UNSUPPORTED", str(failure.exception))

    def test_dedicated_full_baseline_is_valid_and_comparable(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "full.json"
            htl.save_comparison_baseline(self.report, target)
            loaded = read_baseline(target)
            self.assertEqual(loaded, self.report)
            self.assertEqual(validate_json(loaded)["collected"], 8)
            self.assertTrue(all(row["change"] == "Unchanged"
                                for row in compare_baselines(loaded, self.report)["items"]))
            before = target.read_bytes()
            with self.assertRaisesRegex(ValueError, "must not overwrite"):
                htl.save_comparison_baseline(self.report, target, target)
            self.assertEqual(target.read_bytes(), before)
            wrong = target.with_suffix(".html")
            with self.assertRaisesRegex(ValueError, "Choose a .json"):
                htl.save_comparison_baseline(self.report, wrong)
            self.assertFalse(wrong.exists())

    def test_comparison_baseline_location_and_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            with patch.dict("os.environ", {"LOCALAPPDATA": str(d)}):
                suggested = htl.comparison_baseline_directory()
                self.assertEqual(suggested, d / "HassanTechLabs" / "SecurityToolkit" / "Baselines")
                self.assertFalse(suggested.exists(), "Location lookup must not create a directory")
            with patch("report_tools.MAX_REPORT_BYTES", 10):
                target = d / "oversized.json"
                with self.assertRaisesRegex(ValueError, "comparison limit"):
                    htl.save_comparison_baseline(self.report, target)
                self.assertFalse(target.exists())

    def test_cli_redact_and_compare_do_not_overwrite_inputs_or_collect(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            d=Path(directory)
            raw_a=d/'a.json';raw_b=d/'b.json';summary=d/'summary.json';comparison=d/'compare.html'
            old=copy.deepcopy(self.report);old['version']='1.0'
            raw_a.write_text(json.dumps(old),encoding='utf-8')
            raw_b.write_text(json.dumps(self.report),encoding='utf-8')
            before=raw_a.read_bytes()
            self.assertEqual(htl.main(['--demo','--scan','--redact','--output',str(summary)]),0)
            self.assertEqual(json.loads(summary.read_text())['report_type'],'htl-privacy-summary')
            with patch.object(htl,'collect',side_effect=AssertionError('Unexpected collection')):
                self.assertEqual(htl.main(['--compare',str(raw_a),str(raw_b),'--output',str(comparison)]),0)
                self.assertEqual(htl.main(['--compare',str(raw_a),str(raw_b),'--output',str(raw_a)]),1)
            self.assertEqual(raw_a.read_bytes(),before)
            self.assertIn('HTL Baseline Comparison',comparison.read_text())
            self.assertEqual(read_baseline(raw_a)['version'],'1.0')

    def test_raw_v1_0_reports_remain_valid(self):
        self.report['version']='1.0'
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'old.html'
            htl.export_report(self.report,p)
            self.assertEqual(validate_json(self.report)['collected'],8)
            validate_html(self.report,p.read_text(encoding='utf-8'))

    def test_v1_2_and_older_reports_are_compatible(self):
        self.assertEqual(htl.VERSION, '1.2')
        self.assertEqual(self.report['version'], '1.2')
        self.assertEqual(validate_json(self.report)['collected'], 8)
        self.assertEqual(share_summary(self.report)['source_version'], '1.2')
        for version in ('1.0', '1.1-dev', '1.1', '1.1.1'):
            with self.subTest(version=version):
                older = copy.deepcopy(self.report)
                older['version'] = version
                self.assertEqual(validate_json(older)['collected'], 8)
                self.assertEqual(share_summary(older)['source_version'], version)
                self.assertTrue(all(row['change'] == 'Unchanged'
                                    for row in compare_baselines(older, self.report)['items']))

    def test_demo_copies_are_independent(self):
        self.report['sections']['network']['data'][0]['adapter']='MUTATED'
        self.assertNotEqual(htl.collect(True)['sections']['network']['data'][0]['adapter'],'MUTATED')


if __name__=='__main__':
    unittest.main()
