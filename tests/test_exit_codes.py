import json
import os
import subprocess
import sys
import tempfile
import unittest

from tests.servers import run_fixture
from tests.test_path_probes import run_auditor

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))


class TestExitCodes(unittest.TestCase):
    def test_realfiles_fail_exits_2(self):
        with run_fixture("realfiles") as (url, _):
            proc, report, _ = run_auditor(url)
            self.assertEqual(proc.returncode, 2)
            self.assertTrue(any(c["status"] == "FAIL" for c in report["checks"]))

    def test_catchall_exit_code_matches_summary(self):
        with run_fixture("catchall") as (url, _):
            proc, report, _ = run_auditor(url)
            has_fail = any(c["status"] == "FAIL" for c in report["checks"])
            has_warn = any(c["status"] == "WARN" for c in report["checks"])
            expected = 2 if has_fail else (1 if has_warn else 0)
            self.assertEqual(proc.returncode, expected)

    def test_internal_clean_exits_0_and_warn_only_exits_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean_json = os.path.join(tmp, "clean.json")
            with open(clean_json, "w", encoding="utf-8") as f:
                json.dump({"findings": [{"priority": "P2", "status": "PASS", "title": "Clean", "detail": "ok"}]}, f)
            p_clean = subprocess.run([sys.executable, SCRIPT, "https://example.com", "--mode", "internal", "--wp-cli-json", clean_json], capture_output=True, text=True)
            self.assertEqual(p_clean.returncode, 0)

            warn_json = os.path.join(tmp, "warn.json")
            with open(warn_json, "w", encoding="utf-8") as f:
                json.dump({"findings": [{"priority": "P2", "status": "WARN", "title": "Warn only", "detail": "review"}]}, f)
            p_warn = subprocess.run([sys.executable, SCRIPT, "https://example.com", "--mode", "internal", "--wp-cli-json", warn_json], capture_output=True, text=True)
            self.assertEqual(p_warn.returncode, 1)


if __name__ == "__main__":
    unittest.main()
