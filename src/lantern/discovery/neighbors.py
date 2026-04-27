from __future__ import annotations

from lantern.models import DeviceRecord
from lantern.parsers import parse_arp_output, parse_ip_neigh_output
from lantern.utils import run_command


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
