from __future__ import annotations


def risk_style(classification: str) -> str:
    if classification == "likely camera/NVR":
        return "bold red"
    if classification == "possible camera/media device":
        return "bold yellow"
    if classification == "unknown IoT/device":
        return "cyan"
    return "green"
