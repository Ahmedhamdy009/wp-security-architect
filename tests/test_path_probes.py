import json
import os
import subprocess
import sys
import tempfile
import unittest

from tests.servers import run_fixture

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))


def run_auditor(url: str, extra_args=None, env=None):
    with tempfile.TemporaryDirectory() as tmp:
        json_path = os.path.join(tmp, "report.json")
        md_path = os.path.join(tmp, "report.md")
        cmd = [sys.executable, SCRIPT, url, "--json", json_path, "--md", md_path, "--timeout", "3"]
        if extra_args:
            cmd.extend(extra_args)
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
        report = None
        md = ""
        if os.path.exists(json_path):
            with open(json_path, "r", encoding="utf-8") as f:
                report = json.load(f)
        if os.path.exists(md_path):
            with open(md_path, "r", encoding="utf-8") as f:
                md = f.read()
        return proc, report, md


class TestPathProbes(unittest.TestCase):
    def test_catchall_200_yields_zero_p1_fail(self):
        with run_fixture("catchall") as (url, _):
            _, report, _ = run_auditor(url)
            self.assertIsNotNone(report)
            self.assertTrue(report["soft_404_host"])
            p1_fails = [c for c in report["checks"] if c["priority"] == "P1" and c["status"] == "FAIL"]
            self.assertEqual(p1_fails, [])
            path_checks = [c for c in report["checks"] if c["id"].startswith("path_")]
            self.assertTrue(len(path_checks) > 0)
            for c in path_checks:
                self.assertEqual(c["status"], "INFO", f"{c['id']} should be INFO on catch-all 200")

    def test_realfiles_confirms_env_and_git_config(self):
        with run_fixture("realfiles") as (url, _):
            _, report, _ = run_auditor(url)
            by_id = {c["id"]: c for c in report["checks"]}
            p1_fails = [c["id"] for c in report["checks"] if c["priority"] == "P1" and c["status"] == "FAIL"]
            self.assertEqual(p1_fails, ["path_env_file", "path_git_config"])
            self.assertEqual(by_id["path_git_config"]["status"], "FAIL")

    def test_forbidden_all_passes_every_path(self):
        with run_fixture("forbidden") as (url, _):
            _, report, _ = run_auditor(url)
            path_checks = [c for c in report["checks"] if c["id"].startswith("path_")]
            self.assertTrue(len(path_checks) > 0)
            for c in path_checks:
                self.assertEqual(c["status"], "PASS", f"{c['id']} should be PASS on 403")


if __name__ == "__main__":
    unittest.main()
