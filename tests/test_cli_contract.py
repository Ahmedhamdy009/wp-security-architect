import unittest

from tests.servers import run_fixture
from tests.test_path_probes import run_auditor


class TestCliContract(unittest.TestCase):
    def test_json_and_md_contract(self):
        with run_fixture("forbidden") as (url, _):
            _, report, md = run_auditor(url)
            self.assertIn("version", report)
            self.assertIn("summary", report)
            self.assertIn("checks", report)
            self.assertIn("canary_path", report)
            self.assertIn("soft_404_host", report)
            self.assertIn("Summary:", md)


if __name__ == "__main__":
    unittest.main()
