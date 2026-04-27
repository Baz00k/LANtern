from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class DeviceFamily(StrEnum):
    OBSERVED_HOST = "observed_host"
    CAMERA_VIDEO_SOURCE = "likely_camera_or_video_source"
    SMART_SPEAKER_DISPLAY = "smart_speaker_or_display"
    IP_INTERCOM_DOORBELL = "ip_intercom_or_doorbell"
    NVR_DVR_RECORDING_HUB = "nvr_dvr_recording_hub"
    ACCESS_CONTROL_CONTROLLER = "access_control_controller"
    ROUTER_ADMIN_INFRASTRUCTURE = "router_or_admin_infrastructure"
    REMOTE_ADMIN_APPLIANCE = "remote_admin_appliance"


class ConfidenceLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ConcernLevel(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low concern"
    MEDIUM = "medium concern"
    HIGH = "high concern"


class ReasonText(StrEnum):
    SMART_SPEAKER = "mDNS media-receiver services suggest a smart speaker or display"
    INTERCOM = "Intercom or doorbell-style service combination detected"
    RECORDING_HUB = "Recorder or surveillance hub clues detected"
    FRIGATE_RECORDER = "Frigate recording hub clues detected"
    BLUE_IRIS_RECORDER = "Blue Iris recording server clues detected"
    SYNOLOGY_SURVEILLANCE = "Synology Surveillance Station clues detected"
    RECORDER_VENDOR = "Surveillance recorder vendor clues detected"
    ACCESS_CONTROL = "Access-control or entry-management clues detected"
    ROUTER_ADMIN = "Router or network-admin infrastructure clues detected"
    REMOTE_ADMIN = "Remote management appliance clues detected"
    KVM_OVER_IP = "KVM-over-IP remote management clues detected"
    MANAGEMENT_CONTROLLER = "IPMI/BMC/Redfish management-controller clues detected"
    MEDIA_RELAY = "Media relay or recording hub port combination detected"
    CAMERA_VIDEO = "Camera or video-source indicators detected"
    ONVIF = "ONVIF/WS-Discovery response detected"
    RTSP = "RTSP/media port reachable"
    SSDP_CAMERA = "SSDP metadata suggests camera or NVR"
    HTTP_CAMERA = "HTTP response suggests camera or NVR"
    HOSTNAME_CAMERA = "Hostname contains camera-related terms"
    GO2RTC = "go2rtc relay interface detected"
    GO2RTC_PORTS = "go2rtc-style media relay port combination detected"
    ESPHOME_CAMERA_PORTS = "ESPHome service paired with camera web ports"
    ESPHOME_CAMERA_TEXT = "ESPHome device also exposes camera/stream indicators"
    ROUTER_BENIGN = "Router/admin UI indicators detected"


@dataclass(frozen=True)
class FamilyDecision:
    family: DeviceFamily
    confidence: ConfidenceLevel
    concern: ConcernLevel
    reason: ReasonText
    evidence_tag: str
