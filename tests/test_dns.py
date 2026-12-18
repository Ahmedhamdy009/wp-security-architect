import importlib.util
import os
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))
SPEC = importlib.util.spec_from_file_location("audit_wp_security", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestDnsCandidates(unittest.TestCase):
    def test_parent_candidates(self):
        self.assertEqual(MOD.dns_parent_candidates("staging.example.com"), ["staging.example.com", "example.com"])
        self.assertEqual(MOD.dns_parent_candidates("www.example.com"), ["www.example.com", "example.com"])
        self.assertEqual(MOD.dns_parent_candidates("example.com"), ["example.com"])


if __name__ == "__main__":
    unittest.main()
