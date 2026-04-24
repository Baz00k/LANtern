from __future__ import annotations

import json

from network_scan.models import DeviceRecord, build_scan_summary


def write_json(path: str, devices: list[DeviceRecord], subnet: str) -> None:
    payload = build_scan_summary(subnet=subnet, devices=devices).to_json_dict()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
