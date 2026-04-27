from __future__ import annotations

from lantern.families import classify_device_family
from lantern.models import DeviceRecord


def classify_device(device: DeviceRecord) -> None:
    classify_device_family(device)
