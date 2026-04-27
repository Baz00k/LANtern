import unittest

from lantern.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
    ReasonText,
)
from lantern.families import classify_device_family, humanize_device_family
from tests.helpers import make_device


class FamilyClassificationTests(unittest.TestCase):
    def test_mdns_smart_speaker_family_is_medium_concern(self) -> None:
        device = make_device(mdns_services=["_googlecast._tcp.local."])
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.SMART_SPEAKER_DISPLAY)
        self.assertEqual(device.concern, ConcernLevel.MEDIUM)
        self.assertEqual(device.confidence.value, "high")
        self.assertIn(ReasonText.SMART_SPEAKER, device.reasons)

    def test_airplay_alone_does_not_become_smart_speaker(self) -> None:
        device = make_device(mdns_services=["_airplay._tcp.local."])
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.OBSERVED_HOST)
        self.assertNotIn(ReasonText.SMART_SPEAKER, device.reasons)

    def test_raop_alone_does_not_become_smart_speaker(self) -> None:
        device = make_device(mdns_services=["_raop._tcp.local."])
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.OBSERVED_HOST)
        self.assertNotIn(ReasonText.SMART_SPEAKER, device.reasons)

    def test_airplay_with_homepod_metadata_becomes_smart_speaker(self) -> None:
        device = make_device(
            mdns_services=["_airplay._tcp.local."],
            mdns_properties={"model": "HomePod"},
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.SMART_SPEAKER_DISPLAY)
        self.assertIn(ReasonText.SMART_SPEAKER, device.reasons)

    def test_go2rtc_maps_to_recording_hub_family(self) -> None:
        device = make_device(
            open_ports=[1984, 8554], http_summary={"1984_title": "go2rtc"}
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.MEDIA_RELAY, device.reasons)

    def test_frigate_text_maps_to_recording_hub_family(self) -> None:
        device = make_device(
            open_ports=[8971, 8554, 8555], http_summary={"8971_title": "Frigate"}
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertEqual(device.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.FRIGATE_RECORDER, device.reasons)
        self.assertIn("frigate_recorder", device.evidence_tags)

    def test_frigate_port_combination_maps_to_recording_hub_family(self) -> None:
        device = make_device(open_ports=[5000, 8554, 8555])
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertIn(ReasonText.FRIGATE_RECORDER, device.reasons)

    def test_blue_iris_title_maps_to_recording_hub_family(self) -> None:
        device = make_device(http_summary={"80_title": "Blue Iris UI3"})
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertEqual(device.confidence, ConfidenceLevel.HIGH)
        self.assertIn(ReasonText.BLUE_IRIS_RECORDER, device.reasons)

    def test_synology_surveillance_text_maps_to_recording_hub_family(self) -> None:
        device = make_device(
            http_summary={"5000_title": "Synology Surveillance Station"}
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertIn(ReasonText.SYNOLOGY_SURVEILLANCE, device.reasons)

    def test_recorder_vendor_text_maps_to_recording_hub_family(self) -> None:
        device = make_device(http_summary={"443_title": "UniFi Protect"})
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertIn(ReasonText.RECORDER_VENDOR, device.reasons)

    def test_generic_port_5000_alone_does_not_map_to_recording_hub(self) -> None:
        device = make_device(
            open_ports=[5000], http_summary={"5000_title": "Flask App"}
        )
        classify_device_family(device)
        self.assertNotEqual(device.device_family, DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertNotIn(ReasonText.FRIGATE_RECORDER, device.reasons)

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

    def test_unifi_network_controller_is_not_access_control(self) -> None:
        device = make_device(http_summary={"443_title": "UniFi Network Controller"})
        classify_device_family(device)
        self.assertNotEqual(
            device.device_family, DeviceFamily.ACCESS_CONTROL_CONTROLLER
        )

    def test_access_denied_text_is_not_access_control(self) -> None:
        device = make_device(http_summary={"443_body": "Access denied"})
        classify_device_family(device)
        self.assertNotEqual(
            device.device_family, DeviceFamily.ACCESS_CONTROL_CONTROLLER
        )

    def test_generic_controller_with_vnc_is_not_access_control(self) -> None:
        device = make_device(
            open_ports=[80, 81, 443, 5900], http_summary={"80_title": "Controller"}
        )
        classify_device_family(device)
        self.assertNotEqual(
            device.device_family, DeviceFamily.ACCESS_CONTROL_CONTROLLER
        )

    def test_pikvm_text_maps_to_remote_admin_appliance(self) -> None:
        device = make_device(
            open_ports=[80, 443, 5900], http_summary={"443_title": "PiKVM"}
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.REMOTE_ADMIN_APPLIANCE)
        self.assertEqual(device.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(device.concern, ConcernLevel.HIGH)
        self.assertIn(ReasonText.KVM_OVER_IP, device.reasons)
        self.assertIn("kvm_over_ip", device.evidence_tags)

    def test_ipmi_management_text_maps_to_remote_admin_appliance(self) -> None:
        device = make_device(http_summary={"443_title": "IPMI BMC Redfish"})
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.REMOTE_ADMIN_APPLIANCE)
        self.assertIn(ReasonText.MANAGEMENT_CONTROLLER, device.reasons)

    def test_generic_vnc_port_alone_does_not_map_to_remote_admin_appliance(
        self,
    ) -> None:
        device = make_device(open_ports=[5900])
        classify_device_family(device)
        self.assertNotEqual(device.device_family, DeviceFamily.REMOTE_ADMIN_APPLIANCE)
        self.assertNotIn(ReasonText.KVM_OVER_IP, device.reasons)

    def test_generic_management_text_does_not_map_to_remote_admin_appliance(
        self,
    ) -> None:
        device = make_device(http_summary={"443_title": "Device Management"})
        classify_device_family(device)
        self.assertNotEqual(device.device_family, DeviceFamily.REMOTE_ADMIN_APPLIANCE)
        self.assertNotIn(ReasonText.REMOTE_ADMIN, device.reasons)

    def test_camera_management_text_remains_camera_family(self) -> None:
        device = make_device(
            open_ports=[554], http_summary={"80_title": "IP Camera Management"}
        )
        classify_device_family(device)
        self.assertEqual(device.device_family, DeviceFamily.CAMERA_VIDEO_SOURCE)
        self.assertIn(ReasonText.CAMERA_VIDEO, device.reasons)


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
