import os
import unittest

from tests.servers import run_fixture
from tests.test_path_probes import run_auditor


class TestHttpAuthRefusal(unittest.TestCase):
    def test_refuses_wp_auth_over_plain_http(self):
        with run_fixture("forbidden") as (url, seen_auth):
            env = os.environ.copy()
            env["WP_AUTH_USER"] = "admin"
            env["WP_AUTH_APP_PASS"] = "abcd efgh ijkl mnop"
            proc, report, _ = run_auditor(url, extra_args=["--wp-auth"], env=env)
            self.assertEqual(proc.returncode, 3)
            self.assertIsNone(report)
            self.assertEqual(seen_auth, [])
            self.assertIn("plain HTTP", proc.stderr)


if __name__ == "__main__":
    unittest.main()
