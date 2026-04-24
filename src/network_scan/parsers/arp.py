from __future__ import annotations

import re

from network_scan.models import DeviceRecord


def normalize_mac(value: str) -> str:
    hex_parts = re.findall(r"[0-9A-Fa-f]{2}", value)
    if len(hex_parts) < 6:
        hex_parts = re.findall(r"[0-9A-Fa-f]{1,2}", value)
    if len(hex_parts) < 6:
        return value.strip().lower()
    return ":".join(part.lower().zfill(2) for part in hex_parts[:6])


def parse_arp_output(text: str) -> list[DeviceRecord]:
    records: list[DeviceRecord] = []
    pattern = re.compile(
        r"\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>(?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2}|incomplete)"
        r"(?:\s+\[[^\]]+\])?(?:\s+on\s+(?P<iface>\S+))?(?:\s+ifscope\s+\[[^\]]+\])?(?:\s+\[(?P<type>[^\]]+)\])?"
    )
    for line in text.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        mac_value = match.group("mac")
        mac = None if mac_value.lower() == "incomplete" else normalize_mac(mac_value)
        records.append(DeviceRecord(ip=match.group("ip"), mac=mac))
    return records
