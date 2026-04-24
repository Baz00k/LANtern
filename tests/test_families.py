import unittest

from network_scan.classification_types import ConcernLevel, DeviceFamily, ReasonText
from network_scan.families import classify_device_family, humanize_device_family
from tests.helpers import make_device


class FamilyClassificationTests(unittest.TestCase):
    def test_mdns_smart_speaker_family_is_medium_concern(self) -> None:
        device = make_device(mdns_services=["_googlecast._tcp.local."])
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.SMART_SPEAKER_DISPLAY)
        self.assertEqual(device.concern, ConcernLevel.MEDIUM)
        self.assertEqual(device.confidence.value, "high")
        self.assertIn(ReasonText.SMART_SPEAKER, device.reasons)

    def test_go2rtc_maps_to_recording_hub_family(self) -> None:
        device = make_device(
            open_ports=[1984, 8554], http_summary={"1984_title": "go2rtc"}
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.MEDIA_RELAY, device.reasons)

    def test_intercom_family_detected_from_vendor_and_ports(self) -> None:
        device = make_device(
            open_ports=[5060, 554, 8557],
            http_summary={"80_title": "DoorBird IP Intercom"},
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.IP_INTERCOM_DOORBELL)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.INTERCOM, device.reasons)

    def test_access_control_family_detected_from_controller_clues(self) -> None:
        device = make_device(http_summary={"443_title": "Door Access Controller"})
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.ACCESS_CONTROL_CONTROLLER)
        self.assertEqual(device.concern, ConcernLevel.MEDIUM)


class FamilyLabelTests(unittest.TestCase):
    def test_family_labels_are_human_readable(self) -> None:
        cases = [
            (DeviceFamily.SMART_SPEAKER_DISPLAY, "Smart Speaker / Display"),
            (DeviceFamily.ROUTER_ADMIN_INFRASTRUCTURE, "Router / Admin Infrastructure"),
        ]
        for family, expected in cases:
            with self.subTest(family=family):
                self.assertEqual(humanize_device_family(family), expected)


if __name__ == "__main__":
    unittest.main()
