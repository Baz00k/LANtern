from __future__ import annotations

import textwrap

from network_scan.discovery.ssdp import send_udp_probe
from network_scan.models import DeviceRecord
from network_scan.parsers import parse_onvif_probe_match


def discover_onvif(timeout: float) -> dict[str, DeviceRecord]:
    probe = textwrap.dedent(
        """\
        <?xml version="1.0" encoding="UTF-8"?>
        <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
          <e:Header>
            <w:MessageID>uuid:4e8cb102-6d4a-4a33-a0a3-19f8dd7fc1e2</w:MessageID>
            <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
            <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
          </e:Header>
          <e:Body>
            <d:Probe />
          </e:Body>
        </e:Envelope>
        """
    ).encode()
    devices: dict[str, DeviceRecord] = {}
    for ip, payload in send_udp_probe(("239.255.255.250", 3702), probe, timeout):
        xaddrs, scopes = parse_onvif_probe_match(payload)
        if not xaddrs and not scopes:
            continue
        device = devices.setdefault(ip, DeviceRecord(ip=ip))
        device.onvif_xaddrs = xaddrs
        device.onvif_scopes = scopes
    return devices
