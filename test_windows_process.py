"""Synthetic tests for the portable Windows subprocess boundary."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch, call

import htl_security_toolkit as htl
import windows_process as wp


class WindowsProcessTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows system directory API")
    def test_windows_resolver_uses_system_powershell(self):
        exe = Path(wp.system_powershell())
        self.assertTrue(exe.is_absolute())
        self.assertTrue(exe.is_file())
        self.assertEqual(tuple(p.lower() for p in exe.parts[-3:]), ("windowspowershell", "v1.0", "powershell.exe"))

    def test_demo_never_resolves_or_launches_powershell(self):
        with patch.object(htl, "system_powershell", side_effect=AssertionError("live resolver called")):
            self.assertEqual(htl.collect(True)["mode"], "demo")

    def test_runtime_check_uses_fixed_synthetic_value(self):
        with patch.object(htl.platform, "system", return_value="Windows"), \
             patch.object(htl, "system_powershell", return_value="system-powershell.exe"), \
             patch.object(htl, "run_powershell", return_value=subprocess.CompletedProcess([], 0, '{"data":"HTL-runtime-ok"}', "")) as run, \
             patch.object(htl, "collect", side_effect=AssertionError("live collection called")):
            htl.check_windows_runtime()
            self.assertEqual(run.call_args.args[0][0], "system-powershell.exe")
            self.assertIn("HTL-runtime-ok", run.call_args.args[0][-1])
            self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_runtime_check_rejects_wrong_value(self):
        with patch.object(htl.platform, "system", return_value="Windows"), \
             patch.object(htl, "system_powershell", return_value="system-powershell.exe"), \
             patch.object(htl, "run_powershell", return_value=subprocess.CompletedProcess([], 0, '{"data":"wrong"}', "")):
            with self.assertRaises(RuntimeError):
                htl.check_windows_runtime()

    def test_non_frozen_uses_normal_subprocess(self):
        with patch.object(wp.sys, "frozen", False, create=True), patch.object(wp.subprocess, "run") as run:
            wp.run_powershell(["powershell.exe"])
        self.assertEqual(run.call_args.args[0], ["powershell.exe"])
        self.assertEqual(run.call_args.kwargs["timeout"], 35)

    def test_child_path_removes_bundle_and_descendants_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "bundle"
            paths = [str(bundle), str(bundle / "bin"), str(root / "bundle-other"), str(root / "system")]
            with patch.dict(os.environ, {"PATH": os.pathsep.join(paths)}):
                env = wp._child_environment(bundle)
                self.assertEqual(env["PATH"].split(os.pathsep), paths[2:])
                self.assertEqual(os.environ["PATH"].split(os.pathsep), paths)

    def test_frozen_restores_search_path_before_waiting(self):
        proc = MagicMock(returncode=0)
        proc.__enter__.return_value = proc
        proc.communicate.return_value = ('{"data":[]}', "")
        events = []
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(wp.sys, "platform", "win32"), \
             patch.object(wp.sys, "frozen", True, create=True), \
             patch.object(wp.sys, "_MEIPASS", temp, create=True), \
             patch.object(wp, "_set_dll_directory", side_effect=lambda p: events.append(p)), \
             patch.object(wp, "_child_environment", return_value={"PATH": "system"}), \
             patch.object(wp.subprocess, "Popen", side_effect=lambda *a, **k: (events.append("spawn"), proc)[1]):
            proc.communicate.side_effect = lambda **k: (events.append("wait"), ('{"data":[]}', ""))[1]
            result = wp.run_powershell(["system-powershell.exe"])
            self.assertEqual(events, [None, "spawn", temp, "wait"])
            self.assertEqual(result.stdout, '{"data":[]}')

    def test_frozen_launch_failure_still_restores_search_path(self):
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(wp.sys, "platform", "win32"), \
             patch.object(wp.sys, "frozen", True, create=True), \
             patch.object(wp.sys, "_MEIPASS", temp, create=True), \
             patch.object(wp, "_child_environment", return_value={}), \
             patch.object(wp, "_set_dll_directory") as setter, \
             patch.object(wp.subprocess, "Popen", side_effect=OSError("test")):
            with self.assertRaises(OSError):
                wp.run_powershell(["system-powershell.exe"])
            self.assertEqual(setter.call_args_list, [call(None), call(temp)])

    def test_frozen_timeout_kills_process(self):
        proc = MagicMock(returncode=1)
        proc.__enter__.return_value = proc
        proc.communicate.side_effect = [subprocess.TimeoutExpired("test", 1), ("", "")]
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(wp.sys, "platform", "win32"), \
             patch.object(wp.sys, "frozen", True, create=True), \
             patch.object(wp.sys, "_MEIPASS", temp, create=True), \
             patch.object(wp, "_child_environment", return_value={}), \
             patch.object(wp, "_set_dll_directory"), \
             patch.object(wp.subprocess, "Popen", return_value=proc):
            with self.assertRaises(subprocess.TimeoutExpired):
                wp.run_powershell(["system-powershell.exe"], timeout=1)
            proc.kill.assert_called_once()
            self.assertEqual(proc.communicate.call_count, 2)


if __name__ == "__main__":
    unittest.main()
