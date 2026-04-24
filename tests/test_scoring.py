import unittest

from network_scan.classification_types import ReasonText
from network_scan.probes import has_observable_evidence
from network_scan.scoring import classify_device
from tests.helpers import make_device


class ScoreClassificationTests(unittest.TestCase):
    def test_onvif_and_rtsp_are_high_confidence(self) -> None:
        device = make_device(
            open_ports=[554],
            onvif_xaddrs=["http://192.168.1.10/onvif/device_service"],
            rtsp_summary={"554_status": "RTSP/1.0 200 OK"},
        )
        classify_device(device)
        self.assertEqual(device.classification, "likely camera/NVR")
        self.assertGreaterEqual(device.score, 7)

    def test_generic_https_only_is_low_signal(self) -> None:
        device = make_device(open_ports=[443])
        classify_device(device)
        self.assertEqual(device.classification, "likely benign/known service")
        self.assertEqual(device.score, 0)

    def test_http_camera_title_pushes_into_possible(self) -> None:
        device = make_device(
            http_summary={"80_title": "IP Camera Admin"},
            hostname="unknown-device",
        )
        classify_device(device)
        self.assertEqual(device.classification, "possible camera/media device")
        self.assertEqual(device.score, 4)

    def test_go2rtc_signature_scores_higher_than_generic_rtsp(self) -> None:
        device = make_device(
            open_ports=[1984, 8554],
            http_summary={
                "1984_title": "go2rtc",
                "1984_body": "go2rtc stream dashboard",
            },
            rtsp_summary={"8554_status": "RTSP/1.0 200 OK"},
        )
        classify_device(device)
        self.assertGreaterEqual(device.score, 5)
        self.assertEqual(device.classification, "possible camera/media device")

    def test_esphome_alone_is_not_camera_signal(self) -> None:
        device = make_device(
            open_ports=[80, 6053], http_summary={"80_title": "ESPHome"}
        )
        classify_device(device)
        self.assertEqual(device.score, 0)
        self.assertEqual(device.classification, "likely benign/known service")

    def test_esphome_with_camera_stream_indicators_scores(self) -> None:
        device = make_device(
            open_ports=[6053, 8080, 8081],
            http_summary={"8080_body": "ESPHome camera stream snapshot mjpeg"},
        )
        classify_device(device)
        self.assertGreaterEqual(device.score, 7)
        self.assertEqual(device.classification, "likely camera/NVR")

    def test_router_admin_text_stays_benign(self) -> None:
        device = make_device(
            open_ports=[443],
            http_summary={
                "443_title": "NETGEAR Router Login",
                "443_body": "Router Login admin password",
            },
        )
        classify_device(device)
        self.assertEqual(device.score, 0)
        self.assertEqual(device.classification, "likely benign/known service")
        self.assertIn(ReasonText.ROUTER_BENIGN, device.reasons)

    def test_esphome_ports_without_name_can_score(self) -> None:
        device = make_device(open_ports=[6053, 8081])
        classify_device(device)
        self.assertGreaterEqual(device.score, 4)
        self.assertEqual(device.classification, "possible camera/media device")


class EvidenceHelperTests(unittest.TestCase):
    def test_silent_device_has_no_observable_evidence(self) -> None:
        self.assertFalse(has_observable_evidence(make_device()))


if __name__ == "__main__":
    unittest.main()
