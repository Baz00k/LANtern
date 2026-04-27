import unittest
from ipaddress import ip_address
from threading import Event
from unittest import mock

from lantern.classification_types import ConcernLevel, ConfidenceLevel, DeviceFamily
from lantern.orchestrator import device_sort_key, has_reportable_risk, run_scan
from tests.helpers import make_device


class OrchestratorTests(unittest.TestCase):
    def test_run_scan_returns_early_when_cancelled(self) -> None:
        stop_event = Event()
        stop_event.set()
        subnet, results = run_scan(
            mock.Mock(subnet=mock.Mock(), timeout=1.0, no_active=True),
            stop_event=stop_event,
        )
        self.assertEqual(results, [])

    def test_device_sort_key_prioritizes_concern_then_confidence_then_ip(self) -> None:
        high_confidence = make_device(
            ip="192.168.1.20",
            concern=ConcernLevel.HIGH,
            confidence=ConfidenceLevel.HIGH,
            device_family=DeviceFamily.CAMERA_VIDEO_SOURCE,
        )
        medium_confidence = make_device(
            ip="192.168.1.10",
            concern=ConcernLevel.HIGH,
            confidence=ConfidenceLevel.MEDIUM,
            device_family=DeviceFamily.CAMERA_VIDEO_SOURCE,
        )
        informational = make_device(
            ip="192.168.1.1",
            concern=ConcernLevel.INFORMATIONAL,
            confidence=ConfidenceLevel.HIGH,
            device_family=DeviceFamily.OBSERVED_HOST,
        )

        devices = [informational, medium_confidence, high_confidence]
        devices.sort(key=device_sort_key)

        self.assertEqual(
            [device.ip for device in devices],
            ["192.168.1.20", "192.168.1.10", "192.168.1.1"],
        )
        self.assertEqual(
            device_sort_key(high_confidence)[-1], ip_address("192.168.1.20")
        )

    def test_no_reason_informational_observed_host_is_not_reportable(self) -> None:
        device = make_device(mac="aa:bb:cc:dd:ee:ff")
        self.assertFalse(has_reportable_risk(device))

    def test_reasoned_or_non_informational_device_is_reportable(self) -> None:
        reasoned = make_device(reasons=["ONVIF/WS-Discovery response detected"])
        concerning = make_device(concern=ConcernLevel.MEDIUM)
        self.assertTrue(has_reportable_risk(reasoned))
        self.assertTrue(has_reportable_risk(concerning))


if __name__ == "__main__":
    unittest.main()
