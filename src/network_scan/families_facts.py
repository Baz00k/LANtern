from __future__ import annotations

from dataclasses import dataclass

from network_scan.models import DeviceRecord


@dataclass(frozen=True)
class DeviceFacts:
    http_text: str
    ssdp_text: str
    host_text: str
    onvif_text: str
    rtsp_text: str
    open_ports: frozenset[int]
    mdns_services: frozenset[str]
    mdns_text: str
    has_onvif: bool
    has_media_port: bool
    has_rtsp_response: bool


def build_device_facts(device: DeviceRecord, media_ports: set[int]) -> DeviceFacts:
    http_text = " ".join(device.http_summary.values())
    ssdp_text = (
        " ".join(device.ssdp_headers.values())
        + " "
        + " ".join(device.ssdp_description.values())
    )
    host_text = device.hostname or ""
    onvif_text = " ".join(device.onvif_scopes) + " " + " ".join(device.onvif_xaddrs)
    rtsp_text = " ".join(device.rtsp_summary.values())
    open_ports = frozenset(device.open_ports)
    mdns_services = frozenset(device.mdns_services)
    mdns_text = " ".join(device.mdns_properties.values())
    has_onvif = bool(device.onvif_xaddrs or device.onvif_scopes)
    has_media_port = any(port in open_ports for port in media_ports)
    has_rtsp_response = bool(device.rtsp_summary)
    return DeviceFacts(
        http_text=http_text,
        ssdp_text=ssdp_text,
        host_text=host_text,
        onvif_text=onvif_text,
        rtsp_text=rtsp_text,
        open_ports=open_ports,
        mdns_services=mdns_services,
        mdns_text=mdns_text,
        has_onvif=has_onvif,
        has_media_port=has_media_port,
        has_rtsp_response=has_rtsp_response,
    )
