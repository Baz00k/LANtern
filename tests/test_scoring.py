import unittest
from unittest import mock
from threading import Event

from rich.console import Console

from network_scan.cli import main
from network_scan.models import DeviceRecord
from network_scan.orchestrator import run_scan
from network_scan.probes import has_observable_evidence
from network_scan.scoring import classify_device
from network_scan.tui.progress import CountOrStatusColumn, DetailColumn, RichProgressObserver
from network_scan.tui.report import select_http_clue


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
        self.assertEqual(device.score, 0)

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

    def test_go2rtc_signature_scores_higher_than_generic_rtsp(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.60",
            open_ports=[1984, 8554],
            http_summary={"1984_title": "go2rtc", "1984_body": "go2rtc stream dashboard"},
            rtsp_summary={"8554_status": "RTSP/1.0 200 OK"},
        )
        classify_device(device)
        self.assertGreaterEqual(device.score, 5)
        self.assertEqual(device.classification, "possible camera/media device")

    def test_esphome_alone_is_not_camera_signal(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.61",
            open_ports=[80, 6053],
            http_summary={"80_title": "ESPHome"},
        )
        classify_device(device)
        self.assertEqual(device.score, 0)
        self.assertEqual(device.classification, "likely benign/known service")

    def test_esphome_with_camera_stream_indicators_scores(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.62",
            open_ports=[6053, 8080, 8081],
            http_summary={"8080_body": "ESPHome camera stream snapshot mjpeg"},
        )
        classify_device(device)
        self.assertGreaterEqual(device.score, 7)
        self.assertEqual(device.classification, "likely camera/NVR")

    def test_router_admin_text_stays_benign(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.1",
            open_ports=[443],
            http_summary={"443_title": "NETGEAR Router Login", "443_body": "Router Login admin password"},
        )
        classify_device(device)
        self.assertEqual(device.score, 0)
        self.assertEqual(device.classification, "likely benign/known service")
        self.assertIn("Router/admin UI indicators detected", device.reasons)

    def test_esphome_ports_without_name_can_score(self) -> None:
        device = DeviceRecord(ip="192.168.1.70", open_ports=[6053, 8081])
        classify_device(device)
        self.assertGreaterEqual(device.score, 4)
        self.assertEqual(device.classification, "possible camera/media device")

    def test_http_clue_skips_generic_status_noise(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.71",
            http_summary={"80_status": "400", "80_body": "Bad Request", "443_location": "Moved Permanently"},
        )
        self.assertEqual(select_http_clue(device), "")

    def test_http_clue_prefers_meaningful_title(self) -> None:
        device = DeviceRecord(
            ip="192.168.1.72",
            http_summary={"1984_title": "go2rtc", "80_status": "302"},
        )
        self.assertEqual(select_http_clue(device), "go2rtc")

    def test_progress_columns_use_detail_for_indeterminate_stages(self) -> None:
        task = mock.Mock(total=None, completed=0, finished=False, fields={"indeterminate": True, "detail": "phase 1/4"})
        self.assertEqual(CountOrStatusColumn().render(task).plain, "")
        self.assertEqual(DetailColumn().render(task).plain, "phase 1/4")

    def test_progress_stop_is_idempotent(self) -> None:
        observer = RichProgressObserver(Console(record=True))
        observer.stop()
        observer.stop()

    def test_json_write_error_returns_clean_exit(self) -> None:
        with mock.patch("network_scan.cli.write_json", side_effect=IsADirectoryError("bad path")):
            with mock.patch("network_scan.orchestrator.run_scan", return_value=(mock.Mock(__str__=lambda self: "127.0.0.1/32"), [])):
                self.assertEqual(main(["--subnet", "127.0.0.1/32", "--json", "/tmp", "--no-tui"]), 2)

    def test_keyboard_interrupt_returns_130(self) -> None:
        with mock.patch("network_scan.cli.run_scan", side_effect=KeyboardInterrupt):
            self.assertEqual(main(["--subnet", "127.0.0.1/32", "--no-tui"]), 130)

    def test_run_scan_returns_early_when_cancelled(self) -> None:
        stop_event = Event()
        stop_event.set()
        subnet, results = run_scan(mock.Mock(subnet=mock.Mock(), timeout=1.0, no_active=True), stop_event=stop_event)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
