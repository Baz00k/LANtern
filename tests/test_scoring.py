import unittest
from unittest import mock

from network_scan.cli import main
from network_scan.models import DeviceRecord
from network_scan.probes import has_observable_evidence
from network_scan.scoring import classify_device


class ScoringTests(unittest.TestCase):
    def test_onvif_and_rtsp_are_high_confidence(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.10",
            open_ports=[554],
            onvif_xaddrs=["http://192.168.1.10/onvif/device_service"],
            rtsp_summary={"554_status": "RTSP/1.0 200 OK"},
        )
        classify_device(device)
        self.assertEqual(device.classification, "likely camera/NVR")
        self.assertGreaterEqual(device.score, 7)

    def test_generic_https_only_is_low_signal(self) -> None:
        device = DeviceRecord(ip="192.168.1.30", open_ports=[443])
        classify_device(device)
        self.assertEqual(device.classification, "likely benign/known service")
        self.assertEqual(device.score, 1)

    def test_http_camera_title_pushes_into_possible(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.40",
            http_summary={"80_title": "IP Camera Admin"},
            hostname="unknown-device",
        )
        classify_device(device)
        self.assertEqual(device.classification, "possible camera/media device")
        self.assertEqual(device.score, 4)

    def test_silent_device_has_no_observable_evidence(self) -> None:
        self.assertFalse(has_observable_evidence(DeviceRecord(ip="192.168.1.50")))

    def test_json_write_error_returns_clean_exit(self) -> None:
        with mock.patch("network_scan.output.json_report.write_json", side_effect=IsADirectoryError("bad path")):
            with mock.patch("network_scan.orchestrator.run_scan", return_value=(mock.Mock(__str__=lambda self: "127.0.0.1/32"), [])):
                self.assertEqual(main(["--subnet", "127.0.0.1/32", "--json", "/tmp", "--no-tui"]), 2)


if __name__ == "__main__":
    unittest.main()
