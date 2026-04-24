from __future__ import annotations

import re

from network_scan.models import DeviceRecord
from network_scan.parsers.arp import normalize_mac


def parse_ip_neigh_output(text: str) -> list[DeviceRecord]:
    records: list[DeviceRecord] = []
    pattern = re.compile(
        r"^(?P<ip>\d+\.\d+\.\d+\.\d+).*?(?:lladdr\s+(?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}))?\s+(?P<state>REACHABLE|STALE|DELAY|PROBE|FAILED|INCOMPLETE|PERMANENT)"
    )
    for line in text.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        mac = normalize_mac(match.group("mac")) if match.group("mac") else None
        records.append(DeviceRecord(ip=match.group("ip"), mac=mac))
    return records
