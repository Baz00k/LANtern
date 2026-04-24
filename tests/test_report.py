import unittest

from network_scan.tui.report import select_http_clue
from tests.helpers import make_device


class ReportHelperTests(unittest.TestCase):
    def test_http_clue_skips_generic_status_noise(self) -> None:
        device = make_device(
            http_summary={
                "80_status": "400",
                "80_body": "Bad Request",
                "443_location": "Moved Permanently",
            }
        )
        self.assertEqual(select_http_clue(device), "")

    def test_http_clue_prefers_meaningful_title(self) -> None:
        device = make_device(http_summary={"1984_title": "go2rtc", "80_status": "302"})
        self.assertEqual(select_http_clue(device), "go2rtc")


if __name__ == "__main__":
    unittest.main()
