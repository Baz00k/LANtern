from __future__ import annotations

from network_scan.models import DeviceRecord
from network_scan.parsers import parse_arp_output, parse_ip_neigh_output
from network_scan.utils import run_command


def collect_neighbors() -> dict[str, DeviceRecord]:
    devices: dict[str, DeviceRecord] = {}
    for parser, command in (
        (parse_arp_output, ["arp", "-a"]),
        (parse_ip_neigh_output, ["ip", "neigh"]),
    ):
        output = run_command(command)
        for device in parser(output):
            devices.setdefault(device.ip, DeviceRecord(ip=device.ip)).merge(device)
    return devices
