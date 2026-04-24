from __future__ import annotations

from network_scan.models import DeviceRecord
from network_scan.probes.ports import MEDIA_PORTS


CAMERA_HINT_WORDS = {
    "cam",
    "camera",
    "ipcam",
    "ipc",
    "nvr",
    "dvr",
    "hik",
    "hikvision",
    "dahua",
    "amcrest",
    "reolink",
    "axis",
    "foscam",
    "vivotek",
    "wyze",
    "arlo",
    "nest",
    "ring",
    "tapo",
    "ezviz",
    "unifi",
    "protect",
}


def hostname_or_text_has_camera_hint(*values: str | None) -> bool:
    haystack = " ".join(value.lower() for value in values if value)
    return any(word in haystack for word in CAMERA_HINT_WORDS)


def classify_device(device: DeviceRecord) -> None:
    score = 0
    reasons: list[str] = []

    if device.onvif_xaddrs or device.onvif_scopes:
        score += 4
        reasons.append("ONVIF/WS-Discovery response detected")

    if any(port in device.open_ports for port in MEDIA_PORTS) or device.rtsp_summary:
        score += 3
        reasons.append("RTSP/media port reachable")

    ssdp_text = " ".join(device.ssdp_headers.values()) + " " + " ".join(device.ssdp_description.values())
    if hostname_or_text_has_camera_hint(ssdp_text):
        score += 4
        reasons.append("SSDP metadata suggests camera or NVR")

    http_text = " ".join(device.http_summary.values())
    if hostname_or_text_has_camera_hint(http_text):
        score += 4
        reasons.append("HTTP response suggests camera or NVR")

    if hostname_or_text_has_camera_hint(device.hostname):
        score += 2
        reasons.append("Hostname contains camera-related terms")

    if 443 in device.open_ports and not reasons:
        score += 1
        reasons.append("Embedded HTTPS/admin port reachable")

    if score >= 7:
        classification = "likely camera/NVR"
    elif score >= 4:
        classification = "possible camera/media device"
    elif score >= 2:
        classification = "unknown IoT/device"
    else:
        classification = "likely benign/known service"

    device.score = score
    device.classification = classification
    device.reasons = reasons
