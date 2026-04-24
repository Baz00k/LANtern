from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from network_scan.families import humanize_device_family
from network_scan.models import DeviceRecord
from network_scan.tui.theme import risk_style

NOISY_HTTP_CLUES = {
    "400",
    "302",
    "moved permanently",
    "bad request",
}


def select_http_clue(device: DeviceRecord) -> str:
    candidates = [
        device.http_summary.get("1984_title", ""),
        device.http_summary.get("8080_title", ""),
        device.http_summary.get("8081_title", ""),
        device.http_summary.get("80_title", ""),
        device.http_summary.get("443_title", ""),
        device.http_summary.get("1984_body", ""),
        device.http_summary.get("8080_body", ""),
        device.http_summary.get("8081_body", ""),
        device.http_summary.get("80_body", ""),
        device.http_summary.get("443_server", ""),
        device.http_summary.get("80_server", ""),
        device.http_summary.get("443_realm", ""),
        device.http_summary.get("80_realm", ""),
        device.http_summary.get("443_location", ""),
        device.http_summary.get("80_location", ""),
    ]
    for candidate in candidates:
        normalized = candidate.strip()
        if not normalized:
            continue
        lowered = normalized.lower()
        if lowered in NOISY_HTTP_CLUES:
            continue
        if len(normalized) <= 3 and normalized.isdigit():
            continue
        return normalized[:50]
    return ""


def render_rich_report(
    console: Console, subnet: str, devices: list[DeviceRecord]
) -> None:
    summary = Panel(
        f"[bold]Scan complete[/bold]\nSubnet: {subnet}\nDevices with evidence: {len(devices)}",
        title="LAN Scan Report",
    )
    console.print(summary)

    table = Table(title="Risk Report")
    table.add_column("IP", style="cyan")
    table.add_column("Family")
    table.add_column("Concern")
    table.add_column("Confidence")
    table.add_column("Score", justify="right")
    table.add_column("Open Ports")
    table.add_column("Reasons")
    table.add_column("HTTP Clue")

    for device in devices:
        table.add_row(
            device.ip,
            humanize_device_family(device.device_family),
            f"[{risk_style(device.concern)}]{device.concern}[/{risk_style(device.concern)}]",
            device.confidence,
            str(device.score),
            ",".join(str(port) for port in device.open_ports) or "-",
            "; ".join(device.reasons) or "No strong indicators",
            select_http_clue(device),
        )
    console.print(table)
