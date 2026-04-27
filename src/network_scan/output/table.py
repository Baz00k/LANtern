from __future__ import annotations

import json

from network_scan.families import humanize_device_family
from network_scan.models import DeviceRecord


def render_table(devices: list[DeviceRecord], verbose: bool) -> str:
    lines = []
    header = f"{'IP':<15} {'Concern':<15} {'Family':<28} {'Open Ports':<18} Why"
    lines.append(header)
    lines.append("-" * len(header))
    for device in devices:
        ports = ",".join(str(port) for port in device.open_ports) or "-"
        reasons = "; ".join(device.reasons) or "No strong indicators"
        lines.append(
            f"{device.ip:<15} {device.concern:<15} {humanize_device_family(device.device_family):<28} {ports:<18} {reasons}"
        )
        if verbose:
            extra = {
                "mac": device.mac,
                "vendor": device.vendor,
                "hostname": device.hostname,
                "mdns": {
                    "services": device.mdns_services,
                    "properties": device.mdns_properties,
                },
                "ssdp": device.ssdp_description or device.ssdp_headers,
                "onvif": {"xaddrs": device.onvif_xaddrs, "scopes": device.onvif_scopes},
                "http": device.http_summary,
                "rtsp": device.rtsp_summary,
                "family": device.device_family,
                "confidence": device.confidence,
                "concern": device.concern,
                "score": device.score,
                "classification": device.classification,
                "evidence_tags": device.evidence_tags,
            }
            lines.append(
                f"  details: {json.dumps(extra, ensure_ascii=True, sort_keys=True)}"
            )
    return "\n".join(lines)
