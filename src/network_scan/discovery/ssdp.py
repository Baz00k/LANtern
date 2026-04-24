from __future__ import annotations

import ipaddress
import socket
import textwrap
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from network_scan.models import DeviceRecord
from network_scan.parsers import parse_ssdp_headers


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def send_udp_probe(
    target: tuple[str, int], message: bytes, timeout: float
) -> list[tuple[str, str]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(message, target)
        responses: list[tuple[str, str]] = []
        while True:
            try:
                payload, address = sock.recvfrom(8192)
            except socket.timeout:
                break
            except OSError:
                break
            responses.append((address[0], payload.decode("utf-8", errors="ignore")))
    except OSError:
        return []
    finally:
        sock.close()
    return responses


def location_matches_scope(
    location: str, responder_ip: str, subnet: ipaddress.IPv4Network
) -> bool:
    parsed = urllib.parse.urlparse(location)
    if parsed.scheme not in {"http", "https"}:
        return False
    if not parsed.hostname:
        return False
    try:
        host_ip = ipaddress.ip_address(parsed.hostname)
        responder = ipaddress.ip_address(responder_ip)
    except ValueError:
        return False
    if not isinstance(host_ip, ipaddress.IPv4Address) or not isinstance(
        responder, ipaddress.IPv4Address
    ):
        return False
    if host_ip != responder:
        return False
    return host_ip in subnet and not host_ip.is_loopback


def fetch_ssdp_description(location: str, timeout: float) -> dict[str, str]:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirectHandler()
    )
    try:
        request = urllib.request.Request(
            location, headers={"User-Agent": "lan-camera-scan/1.0"}
        )
        with opener.open(request, timeout=timeout) as response:
            payload = response.read(4096)
    except Exception:
        return {}
    if b"<!DOCTYPE" in payload.upper():
        return {}
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return {}
    tags = {
        "friendlyName": "friendly_name",
        "manufacturer": "manufacturer",
        "modelName": "model_name",
        "deviceType": "device_type",
    }
    result: dict[str, str] = {}
    for node in root.iter():
        local_name = node.tag.split("}")[-1]
        if local_name in tags and node.text:
            result[tags[local_name]] = node.text.strip()
    return result


def discover_ssdp(
    subnet: ipaddress.IPv4Network,
    timeout: float,
    include_descriptions: bool,
) -> dict[str, DeviceRecord]:
    request = textwrap.dedent(
        """\
        M-SEARCH * HTTP/1.1\r
        HOST: 239.255.255.250:1900\r
        MAN: \"ssdp:discover\"\r
        MX: 1\r
        ST: ssdp:all\r
        USER-AGENT: lan-camera-scan/1.0\r
        \r
        """
    ).encode()
    devices: dict[str, DeviceRecord] = {}
    for ip, payload in send_udp_probe(("239.255.255.250", 1900), request, timeout):
        if ipaddress.ip_address(ip) not in subnet:
            continue
        headers = parse_ssdp_headers(payload)
        device = devices.setdefault(ip, DeviceRecord(ip=ip))
        device.ssdp_headers.update(headers)
        location = headers.get("location")
        if (
            include_descriptions
            and location
            and location_matches_scope(location, ip, subnet)
        ):
            device.ssdp_description.update(fetch_ssdp_description(location, timeout))
    return devices
