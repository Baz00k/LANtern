from __future__ import annotations


def risk_style(concern: str) -> str:
    if concern == "high concern":
        return "bold red"
    if concern == "medium concern":
        return "bold yellow"
    if concern == "low concern":
        return "cyan"
    return "green"
