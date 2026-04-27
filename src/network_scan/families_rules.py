from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from network_scan.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
    FamilyDecision,
    ReasonText,
)
from network_scan.families_facts import DeviceFacts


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

CAMERA_STREAM_HINT_WORDS = {"snapshot", "mjpeg", "video", "stream", "webcam"}
GO2RTC_HINT_WORDS = {"go2rtc", "/api/streams", "frame.jpeg", "stream.m3u8"}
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
SMART_SPEAKER_SERVICES = {
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
}
INTERCOM_HINT_WORDS = {
    "doorbird",
    "akuvox",
    "2n",
    "intercom",
    "doorbell",
    "sip",
    "entry phone",
    "station",
}
NVR_HINT_WORDS = {
    "nvr",
    "dvr",
    "surveillance",
    "record",
    "recorder",
    "recordings",
    "frigate",
}
FRIGATE_HINT_WORDS = {"frigate"}
FRIGATE_PORTS = {5000, 8554, 8555, 8971}
BLUE_IRIS_HINT_WORDS = {"blue iris", "ui3", "perspective software"}
SYNOLOGY_SURVEILLANCE_HINT_WORDS = {
    "synology surveillance station",
    "surveillance station",
    "ds cam",
    "visualstation",
}
RECORDER_VENDOR_HINT_WORDS = {
    "unifi protect",
    "hikvision dvr",
    "hikvision nvr",
    "dahua dvr",
    "dahua nvr",
    "network video recorder",
    "digital video recorder",
}
ACCESS_CONTROL_HINT_WORDS = {
    "access",
    "door controller",
    "smart lock",
    "alarm",
    "entry",
    "door access",
    "badge",
    "credential",
    "controller",
}
REMOTE_ADMIN_HINT_WORDS = {
    "pikvm",
    "kvmd",
    "kvm",
    "kvm over ip",
    "kvm-over-ip",
    "remote admin",
}
KVM_OVER_IP_HINT_WORDS = {"pikvm", "kvmd", "kvm over ip", "kvm-over-ip", "ip kvm"}
KVM_OVER_IP_PORTS = {5900}
MANAGEMENT_CONTROLLER_HINT_WORDS = {
    "ipmi",
    "bmc",
    "redfish",
    "idrac",
    "ilo",
    "xclarity",
    "imm",
    "baseboard management",
}


def text_has_keywords(text: str | None, keywords: set[str]) -> bool:
    if not text:
        return False
    haystack = text.lower()
    return any(word in haystack for word in keywords)


@dataclass(frozen=True)
class FamilyRule:
    name: str
    predicate: Callable[[DeviceFacts], bool]
    decision: FamilyDecision


def _combined_text(facts: DeviceFacts) -> str:
    return f"{facts.http_text} {facts.ssdp_text} {facts.host_text} {facts.onvif_text}".strip()


def _smart_speaker_match(facts: DeviceFacts) -> bool:
    return bool(facts.mdns_services & SMART_SPEAKER_SERVICES)


def _intercom_match(facts: DeviceFacts) -> bool:
    has_keywords = text_has_keywords(_combined_text(facts), INTERCOM_HINT_WORDS)
    has_sip = bool({5060, 5061} & facts.open_ports)
    has_video = bool({554, 8557} & facts.open_ports)
    return (has_keywords and (has_sip or has_video or facts.has_onvif)) or (
        has_sip and has_video
    )


def _nvr_match(facts: DeviceFacts) -> bool:
    text = _combined_text(facts)
    return text_has_keywords(text, NVR_HINT_WORDS)


def _frigate_match(facts: DeviceFacts) -> bool:
    text = _combined_text(facts)
    return text_has_keywords(text, FRIGATE_HINT_WORDS) or len(facts.open_ports & FRIGATE_PORTS) >= 3


def _blue_iris_match(facts: DeviceFacts) -> bool:
    return text_has_keywords(_combined_text(facts), BLUE_IRIS_HINT_WORDS)


def _synology_surveillance_match(facts: DeviceFacts) -> bool:
    text = _combined_text(facts)
    return text_has_keywords(text, SYNOLOGY_SURVEILLANCE_HINT_WORDS)


def _recorder_vendor_match(facts: DeviceFacts) -> bool:
    return text_has_keywords(_combined_text(facts), RECORDER_VENDOR_HINT_WORDS)


def _access_control_match(facts: DeviceFacts) -> bool:
    return text_has_keywords(_combined_text(facts), ACCESS_CONTROL_HINT_WORDS)


def _router_match(facts: DeviceFacts) -> bool:
    return text_has_keywords(_combined_text(facts), ROUTER_HINT_WORDS)


def _remote_admin_match(facts: DeviceFacts) -> bool:
    return text_has_keywords(_combined_text(facts), REMOTE_ADMIN_HINT_WORDS)


def _kvm_over_ip_match(facts: DeviceFacts) -> bool:
    text = _combined_text(facts)
    return text_has_keywords(text, KVM_OVER_IP_HINT_WORDS) or (
        bool(facts.open_ports & KVM_OVER_IP_PORTS)
        and text_has_keywords(text, {"pikvm", "kvmd", "kvm"})
    )


def _management_controller_match(facts: DeviceFacts) -> bool:
    text = _combined_text(facts)
    has_management_text = text_has_keywords(text, MANAGEMENT_CONTROLLER_HINT_WORDS)
    has_product_text = text_has_keywords(text, {"redfish", "idrac", "ilo", "xclarity"})
    return has_management_text and has_product_text


def _go2rtc_match(facts: DeviceFacts) -> bool:
    return 1984 in facts.open_ports and (
        {8554, 8555} & facts.open_ports
        or text_has_keywords(facts.http_text, GO2RTC_HINT_WORDS)
    )


def _camera_video_match(facts: DeviceFacts) -> bool:
    return (
        facts.has_onvif
        or facts.has_media_port
        or text_has_keywords(
            _combined_text(facts), CAMERA_HINT_WORDS | CAMERA_STREAM_HINT_WORDS
        )
    )


FAMILY_LABELS = {
    DeviceFamily.UNKNOWN_IOT: "Unknown IoT",
    DeviceFamily.CAMERA_VIDEO_SOURCE: "Camera / Video Source",
    DeviceFamily.SMART_SPEAKER_DISPLAY: "Smart Speaker / Display",
    DeviceFamily.IP_INTERCOM_DOORBELL: "IP Intercom / Doorbell",
    DeviceFamily.NVR_DVR_RECORDING_HUB: "Recording Hub / NVR",
    DeviceFamily.ACCESS_CONTROL_CONTROLLER: "Access Control Controller",
    DeviceFamily.ROUTER_ADMIN_INFRASTRUCTURE: "Router / Admin Infrastructure",
    DeviceFamily.REMOTE_ADMIN_APPLIANCE: "Remote Admin Appliance",
}


FAMILY_RULES: tuple[FamilyRule, ...] = (
    FamilyRule(
        name="smart speaker via mdns",
        predicate=_smart_speaker_match,
        decision=FamilyDecision(
            family=DeviceFamily.SMART_SPEAKER_DISPLAY,
            confidence=ConfidenceLevel.HIGH,
            concern=ConcernLevel.MEDIUM,
            reason=ReasonText.SMART_SPEAKER,
            evidence_tag="mdns_media_receiver",
        ),
    ),
    FamilyRule(
        name="intercom combination",
        predicate=_intercom_match,
        decision=FamilyDecision(
            family=DeviceFamily.IP_INTERCOM_DOORBELL,
            confidence=ConfidenceLevel.HIGH,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.INTERCOM,
            evidence_tag="audio_video_entry",
        ),
    ),
    FamilyRule(
        name="frigate recorder",
        predicate=_frigate_match,
        decision=FamilyDecision(
            family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            confidence=ConfidenceLevel.HIGH,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.FRIGATE_RECORDER,
            evidence_tag="frigate_recorder",
        ),
    ),
    FamilyRule(
        name="blue iris recorder",
        predicate=_blue_iris_match,
        decision=FamilyDecision(
            family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            confidence=ConfidenceLevel.HIGH,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.BLUE_IRIS_RECORDER,
            evidence_tag="blue_iris_recorder",
        ),
    ),
    FamilyRule(
        name="synology surveillance station",
        predicate=_synology_surveillance_match,
        decision=FamilyDecision(
            family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            confidence=ConfidenceLevel.HIGH,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.SYNOLOGY_SURVEILLANCE,
            evidence_tag="surveillance_station",
        ),
    ),
    FamilyRule(
        name="recorder vendor clues",
        predicate=_recorder_vendor_match,
        decision=FamilyDecision(
            family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.RECORDER_VENDOR,
            evidence_tag="surveillance_recorder",
        ),
    ),
    FamilyRule(
        name="nvr clues",
        predicate=_nvr_match,
        decision=FamilyDecision(
            family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.RECORDING_HUB,
            evidence_tag="recording_storage",
        ),
    ),
    FamilyRule(
        name="access control",
        predicate=_access_control_match,
        decision=FamilyDecision(
            family=DeviceFamily.ACCESS_CONTROL_CONTROLLER,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.MEDIUM,
            reason=ReasonText.ACCESS_CONTROL,
            evidence_tag="entry_control",
        ),
    ),
    FamilyRule(
        name="router infrastructure",
        predicate=_router_match,
        decision=FamilyDecision(
            family=DeviceFamily.ROUTER_ADMIN_INFRASTRUCTURE,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.MEDIUM,
            reason=ReasonText.ROUTER_ADMIN,
            evidence_tag="network_broker",
        ),
    ),
    FamilyRule(
        name="kvm over ip",
        predicate=_kvm_over_ip_match,
        decision=FamilyDecision(
            family=DeviceFamily.REMOTE_ADMIN_APPLIANCE,
            confidence=ConfidenceLevel.HIGH,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.KVM_OVER_IP,
            evidence_tag="kvm_over_ip",
        ),
    ),
    FamilyRule(
        name="management controller",
        predicate=_management_controller_match,
        decision=FamilyDecision(
            family=DeviceFamily.REMOTE_ADMIN_APPLIANCE,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.MANAGEMENT_CONTROLLER,
            evidence_tag="management_controller",
        ),
    ),
    FamilyRule(
        name="remote admin appliance",
        predicate=_remote_admin_match,
        decision=FamilyDecision(
            family=DeviceFamily.REMOTE_ADMIN_APPLIANCE,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.REMOTE_ADMIN,
            evidence_tag="management_surface",
        ),
    ),
    FamilyRule(
        name="go2rtc relay",
        predicate=_go2rtc_match,
        decision=FamilyDecision(
            family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.MEDIA_RELAY,
            evidence_tag="media_relay",
        ),
    ),
    FamilyRule(
        name="camera or video source",
        predicate=_camera_video_match,
        decision=FamilyDecision(
            family=DeviceFamily.CAMERA_VIDEO_SOURCE,
            confidence=ConfidenceLevel.MEDIUM,
            concern=ConcernLevel.HIGH,
            reason=ReasonText.CAMERA_VIDEO,
            evidence_tag="video_surveillance",
        ),
    ),
)
