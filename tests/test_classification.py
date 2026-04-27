import unittest

from network_scan.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
    ReasonText,
)
from network_scan.probes import has_observable_evidence
from network_scan.scoring import classify_device
from tests.helpers import make_device


class TypedClassificationTests(unittest.TestCase):
    def test_onvif_and_rtsp_are_high_concern_camera_evidence(self) -> None:
        device = make_device(
            open_ports=[554],
            onvif_xaddrs=["http://192.168.1.10/onvif/device_service"],
            rtsp_summary={"554_status": "RTSP/1.0 200 OK"},
        )
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.CAMERA_VIDEO_SOURCE)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertEqual(device.confidence, ConfidenceLevel.MEDIUM)
        self.assertIn(ReasonText.ONVIF, device.reasons)
        self.assertIn(ReasonText.RTSP, device.reasons)
        self.assertIn("onvif_discovery", device.evidence_tags)
        self.assertIn("media_port", device.evidence_tags)

    def test_generic_https_only_is_informational_unknown(self) -> None:
        device = make_device(open_ports=[443])
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.OBSERVED_HOST)
        self.assertEqual(device.concern, ConcernLevel.INFORMATIONAL)
        self.assertEqual(device.reasons, [])

    def test_http_camera_title_sets_camera_family_and_reason(self) -> None:
        device = make_device(
            http_summary={"80_title": "IP Camera Admin"},
            hostname="unknown-device",
        )
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.CAMERA_VIDEO_SOURCE)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.HTTP_CAMERA, device.reasons)
        self.assertIn("http_camera_metadata", device.evidence_tags)

    def test_go2rtc_signature_maps_to_recording_hub_with_evidence(self) -> None:
        device = make_device(
            open_ports=[1984, 8554],
            http_summary={
                "1984_title": "go2rtc",
                "1984_body": "go2rtc stream dashboard",
            },
            rtsp_summary={"8554_status": "RTSP/1.0 200 OK"},
        )
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.GO2RTC, device.reasons)
        self.assertIn(ReasonText.GO2RTC_PORTS, device.reasons)
        self.assertIn(ReasonText.MEDIA_RELAY, device.reasons)

    def test_esphome_alone_is_not_camera_signal(self) -> None:
        device = make_device(
            open_ports=[80, 6053], http_summary={"80_title": "ESPHome"}
        )
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.OBSERVED_HOST)
        self.assertEqual(device.concern, ConcernLevel.INFORMATIONAL)
        self.assertNotIn(ReasonText.ESPHOME_CAMERA_PORTS, device.reasons)
        self.assertNotIn(ReasonText.ESPHOME_CAMERA_TEXT, device.reasons)

    def test_esphome_with_camera_stream_indicators_is_camera(self) -> None:
        device = make_device(
            open_ports=[6053, 8080, 8081],
            http_summary={"8080_body": "ESPHome camera stream snapshot mjpeg"},
        )
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.CAMERA_VIDEO_SOURCE)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.ESPHOME_CAMERA_PORTS, device.reasons)
        self.assertIn(ReasonText.ESPHOME_CAMERA_TEXT, device.reasons)

    def test_router_admin_text_maps_to_admin_infrastructure(self) -> None:
        device = make_device(
            open_ports=[443],
            http_summary={
                "443_title": "NETGEAR Router Login",
                "443_body": "Router Login admin password",
            },
        )
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.ROUTER_ADMIN_INFRASTRUCTURE)
        self.assertEqual(device.concern, ConcernLevel.MEDIUM)
        self.assertIn(ReasonText.ROUTER_BENIGN, device.reasons)
        self.assertIn(ReasonText.ROUTER_ADMIN, device.reasons)

    def test_esphome_ports_without_name_can_indicate_camera(self) -> None:
        device = make_device(open_ports=[6053, 8081])
        classify_device(device)
        self.assertEqual(device.device_family, DeviceFamily.CAMERA_VIDEO_SOURCE)
        self.assertIn(ReasonText.ESPHOME_CAMERA_PORTS, device.reasons)


class EvidenceHelperTests(unittest.TestCase):
    def test_silent_device_has_no_observable_evidence(self) -> None:
        self.assertFalse(has_observable_evidence(make_device()))


if __name__ == "__main__":
    unittest.main()
