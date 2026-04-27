from __future__ import annotations

from network_scan.families import classify_device_family
from network_scan.models import DeviceRecord


def classify_device(device: DeviceRecord) -> None:
    classify_device_family(device)
