from __future__ import annotations

from dataclasses import asdict, dataclass, field
import platform

from network_scan.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
)


@dataclass
class DeviceRecord:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    mdns_services: list[str] = field(default_factory=list)
    mdns_properties: dict[str, str] = field(default_factory=dict)
    open_ports: list[int] = field(default_factory=list)
    ssdp_headers: dict[str, str] = field(default_factory=dict)
    ssdp_description: dict[str, str] = field(default_factory=dict)
    onvif_xaddrs: list[str] = field(default_factory=list)
    onvif_scopes: list[str] = field(default_factory=list)
    http_summary: dict[str, str] = field(default_factory=dict)
    rtsp_summary: dict[str, str] = field(default_factory=dict)
    device_family: DeviceFamily = DeviceFamily.UNKNOWN_IOT
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    concern: ConcernLevel = ConcernLevel.INFORMATIONAL
    evidence_tags: list[str] = field(default_factory=list)
    score: int = 0
    classification: str = "unknown IoT/device"
    reasons: list[str] = field(default_factory=list)

    def merge(self, other: "DeviceRecord") -> None:
        if other.mac and not self.mac:
            self.mac = other.mac
        if other.vendor and not self.vendor:
            self.vendor = other.vendor
        if other.hostname and not self.hostname:
            self.hostname = other.hostname
        self.mdns_services = sorted(set(self.mdns_services + other.mdns_services))
        self.mdns_properties.update(
            {key: value for key, value in other.mdns_properties.items() if value}
        )
        self.open_ports = sorted(set(self.open_ports + other.open_ports))
        self.ssdp_headers.update(
            {key: value for key, value in other.ssdp_headers.items() if value}
        )
        self.ssdp_description.update(
            {key: value for key, value in other.ssdp_description.items() if value}
        )
        self.onvif_xaddrs = sorted(set(self.onvif_xaddrs + other.onvif_xaddrs))
        self.onvif_scopes = sorted(set(self.onvif_scopes + other.onvif_scopes))
        self.http_summary.update(
            {key: value for key, value in other.http_summary.items() if value}
        )
        self.rtsp_summary.update(
            {key: value for key, value in other.rtsp_summary.items() if value}
        )
        self.evidence_tags = sorted(set(self.evidence_tags + other.evidence_tags))


@dataclass(frozen=True)
class ScanSummary:
    subnet: str
    platform_name: str
    devices: list[DeviceRecord]

    def to_json_dict(self) -> dict[str, object]:
        return {
            "subnet": self.subnet,
            "platform": self.platform_name,
            "devices": [asdict(device) for device in self.devices],
        }


def build_scan_summary(subnet: str, devices: list[DeviceRecord]) -> ScanSummary:
    return ScanSummary(
        subnet=subnet, platform_name=platform.platform(), devices=devices
    )
