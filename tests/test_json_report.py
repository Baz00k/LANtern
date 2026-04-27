import unittest

from network_scan.models import build_scan_summary
from tests.helpers import make_device


class JsonReportTests(unittest.TestCase):
    def test_scan_summary_json_excludes_removed_score_and_classification(self) -> None:
        payload = build_scan_summary("127.0.0.1/32", [make_device()]).to_json_dict()
        device = payload["devices"][0]

        self.assertNotIn("score", device)
        self.assertNotIn("classification", device)


if __name__ == "__main__":
    unittest.main()
