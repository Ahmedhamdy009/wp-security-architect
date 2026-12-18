import importlib.util
import os
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "verify_wp_fixes.py"))
SPEC = importlib.util.spec_from_file_location("verify_wp_fixes", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestVerifyDelta(unittest.TestCase):
    def test_risky_plugins_regression_and_removed_count(self):
        before = [
            {"id": "wp_risky_plugins", "priority": "P1", "status": "PASS", "title": "Risky plugins", "detail": "Clean"},
            {"id": "dns_mx", "priority": "P3", "status": "PASS", "title": "MX records", "detail": "ok"},
        ]
        after = [
            {"id": "wp_risky_plugins", "priority": "P1", "status": "FAIL", "title": "Risky plugins", "detail": "Active: wp-file-manager"},
        ]
        deltas = MOD.compare_reports(before, after)
        by_id = {d["id"]: d for d in deltas}
        self.assertEqual(by_id["wp_risky_plugins"]["change"], "REGRESSED")
        self.assertEqual(by_id["dns_mx"]["change"], "REMOVED")
        md = MOD.render_markdown("https://example.com", "t0", "t1", deltas)
        self.assertIn("REMOVED=1", md)


if __name__ == "__main__":
    unittest.main()
