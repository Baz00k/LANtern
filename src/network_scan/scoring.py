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

CAMERA_STREAM_HINT_WORDS = {
    "snapshot",
    "mjpeg",
    "video",
    "stream",
    "webcam",
}

ESPHOME_HINT_WORDS = {
    "esphome",
    "esp32",
    "esp32-cam",
}

GO2RTC_HINT_WORDS = {
    "go2rtc",
    "/api/streams",
    "frame.jpeg",
    "stream.m3u8",
}

ROUTER_HINT_WORDS = {
    "routerlogin",
    "tplinkwifi",
    "asusrouter",
    "openwrt",
    "luci",
    "linksys",
    "netgear",
    "tp-link",
    "d-link",
    "router login",
    "web management",
    "admin password",
}


def text_has_keywords(text: str | None, keywords: set[str]) -> bool:
    if not text:
        return False
    haystack = text.lower()
    return any(word in haystack for word in keywords)


def hostname_or_text_has_camera_hint(*values: str | None) -> bool:
    haystack = " ".join(value.lower() for value in values if value)
    return any(word in haystack for word in CAMERA_HINT_WORDS)


def classify_device(device: DeviceRecord) -> None:
    score = 0
    reasons: list[str] = []
    open_ports = set(device.open_ports)
    http_text = " ".join(device.http_summary.values())
    ssdp_text = " ".join(device.ssdp_headers.values()) + " " + " ".join(device.ssdp_description.values())
    router_signal = text_has_keywords(http_text, ROUTER_HINT_WORDS) or text_has_keywords(device.hostname, ROUTER_HINT_WORDS)
    go2rtc_signal = text_has_keywords(http_text, GO2RTC_HINT_WORDS) or text_has_keywords(device.hostname, GO2RTC_HINT_WORDS)
    esphome_signal = text_has_keywords(http_text, ESPHOME_HINT_WORDS) or text_has_keywords(device.hostname, ESPHOME_HINT_WORDS) or 6053 in open_ports
    camera_stream_signal = text_has_keywords(http_text, CAMERA_HINT_WORDS | CAMERA_STREAM_HINT_WORDS) or text_has_keywords(
        device.hostname, CAMERA_HINT_WORDS | CAMERA_STREAM_HINT_WORDS
    )

    if device.onvif_xaddrs or device.onvif_scopes:
        score += 4
        reasons.append("ONVIF/WS-Discovery response detected")

    if any(port in open_ports for port in MEDIA_PORTS) or device.rtsp_summary:
        score += 3
        reasons.append("RTSP/media port reachable")

    if hostname_or_text_has_camera_hint(ssdp_text):
        score += 4
        reasons.append("SSDP metadata suggests camera or NVR")

    if hostname_or_text_has_camera_hint(http_text):
        score += 4
        reasons.append("HTTP response suggests camera or NVR")

    if hostname_or_text_has_camera_hint(device.hostname):
        score += 2
        reasons.append("Hostname contains camera-related terms")

    if go2rtc_signal and 1984 in open_ports:
        score += 2
        reasons.append("go2rtc relay interface detected")

    if 1984 in open_ports and ({8554, 8555} & open_ports):
        score += 1
        reasons.append("go2rtc-style media relay port combination detected")

    if 6053 in open_ports and ({8080, 8081} & open_ports):
        score += 4
        reasons.append("ESPHome service paired with camera web ports")
    elif esphome_signal and camera_stream_signal:
        score += 4
        reasons.append("ESPHome device also exposes camera/stream indicators")

    if router_signal and score == 0:
        reasons.append("Router/admin UI indicators detected")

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
