import unittest
from ipaddress import ip_address
from threading import Event
from unittest import mock

from network_scan.classification_types import ConcernLevel, ConfidenceLevel, DeviceFamily
from network_scan.orchestrator import device_sort_key, run_scan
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
            device_family=DeviceFamily.UNKNOWN_IOT,
        )

        devices = [informational, medium_confidence, high_confidence]
        devices.sort(key=device_sort_key)

        self.assertEqual([device.ip for device in devices], ["192.168.1.20", "192.168.1.10", "192.168.1.1"])
        self.assertEqual(device_sort_key(high_confidence)[-1], ip_address("192.168.1.20"))


if __name__ == "__main__":
    unittest.main()
