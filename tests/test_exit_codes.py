import unittest

from tests.servers import run_fixture
from tests.test_path_probes import run_auditor


class TestExitCodes(unittest.TestCase):
    def test_realfiles_p1_fail_exits_2(self):
        with run_fixture("realfiles") as (url, _):
            proc, report, _ = run_auditor(url)
            self.assertEqual(proc.returncode, 2)
            self.assertTrue(any(c["priority"] == "P1" and c["status"] == "FAIL" for c in report["checks"]))

    def test_catchall_no_p1_fail_exits_1_for_non_p1_fails(self):
        with run_fixture("catchall") as (url, _):
            proc, report, _ = run_auditor(url)
            p1_fails = [c for c in report["checks"] if c["priority"] == "P1" and c["status"] == "FAIL"]
            self.assertEqual(p1_fails, [])
            self.assertIn(proc.returncode, (0, 1))


if __name__ == "__main__":
    unittest.main()
