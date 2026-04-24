from __future__ import annotations

import ipaddress
import socket
from threading import Event
from typing import Iterable

from network_scan.models import DeviceRecord
from network_scan.probes.dns import reverse_dns
from network_scan.probes.http import probe_http
from network_scan.probes.ports import HTTP_PORTS, MEDIA_PORTS, SCAN_PORTS
from network_scan.probes.rtsp import probe_rtsp


def tcp_connect(ip: str, port: int, timeout: float) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def active_probe(
    ip: str, timeout: float, stop_event: Event | None = None
) -> DeviceRecord:
    device = DeviceRecord(ip=ip)
    for port in SCAN_PORTS:
        if stop_event is not None and stop_event.is_set():
            break
        if tcp_connect(ip, port, timeout):
            device.open_ports.append(port)
            if port in HTTP_PORTS:
                summary = probe_http(ip, port, timeout)
                for key, value in summary.items():
                    if value:
                        device.http_summary[f"{port}_{key}"] = value
            if port in MEDIA_PORTS:
                summary = probe_rtsp(ip, port, timeout)
                for key, value in summary.items():
                    if value:
                        device.rtsp_summary[f"{port}_{key}"] = value
    device.hostname = reverse_dns(ip)
    return device


def has_observable_evidence(device: DeviceRecord) -> bool:
    return any(
        (
            device.mac,
            device.open_ports,
            device.ssdp_headers,
            device.ssdp_description,
            device.onvif_xaddrs,
            device.onvif_scopes,
            device.http_summary,
            device.rtsp_summary,
        )
    )


def enumerate_targets(
    network: ipaddress.IPv4Network, known_ips: Iterable[str]
) -> list[str]:
    targets = {
        ip
        for ip in known_ips
        if ipaddress.ip_address(ip) in network
        and not ipaddress.ip_address(ip).is_multicast
    }
    targets.update(str(ip) for ip in network.hosts())
    return sorted(
        targets, key=lambda value: tuple(int(part) for part in value.split("."))
    )
