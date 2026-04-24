from __future__ import annotations

import json

from network_scan.models import DeviceRecord


def render_table(devices: list[DeviceRecord], verbose: bool) -> str:
    lines = []
    header = f"{'IP':<15} {'Class':<29} {'Score':<5} {'Open Ports':<18} Reasons"
    lines.append(header)
    lines.append("-" * len(header))
    for device in devices:
        ports = ",".join(str(port) for port in device.open_ports) or "-"
        reasons = "; ".join(device.reasons) or "No strong indicators"
        lines.append(
            f"{device.ip:<15} {device.classification:<29} {device.score:<5} {ports:<18} {reasons}"
        )
        if verbose:
            extra = {
                "mac": device.mac,
                "vendor": device.vendor,
                "hostname": device.hostname,
                "ssdp": device.ssdp_description or device.ssdp_headers,
                "onvif": {"xaddrs": device.onvif_xaddrs, "scopes": device.onvif_scopes},
                "http": device.http_summary,
                "rtsp": device.rtsp_summary,
            }
            lines.append(f"  details: {json.dumps(extra, ensure_ascii=True, sort_keys=True)}")
    return "\n".join(lines)
