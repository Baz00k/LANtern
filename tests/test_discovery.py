import unittest
from unittest import mock

from network_scan.discovery.onvif import discover_onvif


class OnvifDiscoveryTests(unittest.TestCase):
    def test_empty_onvif_parse_does_not_create_candidate(self) -> None:
        with mock.patch(
            "network_scan.discovery.onvif.send_udp_probe",
            return_value=[("192.168.1.20", "not onvif")],
        ):
            with mock.patch(
                "network_scan.discovery.onvif.parse_onvif_probe_match",
                return_value=([], []),
            ):
                self.assertEqual(discover_onvif(timeout=0.1), {})


if __name__ == "__main__":
    unittest.main()
