import importlib.util
import os
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))
SPEC = importlib.util.spec_from_file_location("audit_wp_security", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestMaskSecret(unittest.TestCase):
    def test_masks_entire_value_and_keeps_length(self):
        secret = "ZZZsecretVALUEzz"
        masked = MOD.mask_value(secret)
        self.assertEqual(masked, "*** (len=16)")
        self.assertNotIn("ZZZ", masked)
        self.assertNotIn("ALUE", masked)
        self.assertNotIn("zz", masked)

    def test_empty_value(self):
        self.assertEqual(MOD.mask_value(""), "***")


if __name__ == "__main__":
    unittest.main()
