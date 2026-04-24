from __future__ import annotations

import socket
import time

from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
from zeroconf._exceptions import NotRunningException

from network_scan.models import DeviceRecord


SERVICE_TYPES = [
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
]


class _MdnsListener(ServiceListener):
    def __init__(self, zeroconf: Zeroconf, devices: dict[str, DeviceRecord]) -> None:
        self._zeroconf = zeroconf
        self._devices = devices

    def add_service(self, zc: Zeroconf, service_type: str, name: str) -> None:
        try:
            info = zc.get_service_info(service_type, name, timeout=500)
        except NotRunningException:
            return
        if info is None:
            return
        for address in info.parsed_addresses():
            try:
                socket.inet_aton(address)
            except OSError:
                continue
            device = self._devices.setdefault(address, DeviceRecord(ip=address))
            device.mdns_services.append(service_type)
            device.hostname = device.hostname or (
                info.server.rstrip(".") if info.server else None
            )
            for key, value in info.properties.items():
                decoded_key = (
                    key.decode("utf-8", errors="ignore")
                    if isinstance(key, bytes)
                    else str(key)
                )
                decoded_value = (
                    value.decode("utf-8", errors="ignore")
                    if isinstance(value, bytes)
                    else str(value)
                )
                if decoded_key and decoded_value:
                    device.mdns_properties[decoded_key] = decoded_value

    def update_service(self, zc: Zeroconf, service_type: str, name: str) -> None:
        self.add_service(zc, service_type, name)

    def remove_service(self, zc: Zeroconf, service_type: str, name: str) -> None:
        return None


def discover_mdns(timeout: float) -> dict[str, DeviceRecord]:
    devices: dict[str, DeviceRecord] = {}
    zeroconf = Zeroconf()
    listener = _MdnsListener(zeroconf, devices)
    browsers = [
        ServiceBrowser(zeroconf, service_type, listener)
        for service_type in SERVICE_TYPES
    ]
    try:
        time.sleep(min(max(timeout, 0.25), 2.0))
    finally:
        for _browser in browsers:
            pass
        zeroconf.close()
    for device in devices.values():
        device.mdns_services = sorted(set(device.mdns_services))
    return devices
