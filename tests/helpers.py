from __future__ import annotations

from dataclasses import replace

from network_scan.models import DeviceRecord


def make_device(**overrides) -> DeviceRecord:
    base = DeviceRecord(ip="192.168.1.10")
    return replace(base, **overrides)
