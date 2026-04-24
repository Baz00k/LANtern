from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from network_scan.models import DeviceRecord
from network_scan.tui.theme import risk_style


def render_rich_report(console: Console, subnet: str, devices: list[DeviceRecord]) -> None:
    summary = Panel(
        f"[bold]Scan complete[/bold]\nSubnet: {subnet}\nDevices with evidence: {len(devices)}",
        title="LAN Camera Scan",
    )
    console.print(summary)

    table = Table(title="Risk Report")
    table.add_column("IP", style="cyan")
    table.add_column("Classification")
    table.add_column("Score", justify="right")
    table.add_column("Open Ports")
    table.add_column("Reasons")

    for device in devices:
        table.add_row(
            device.ip,
            f"[{risk_style(device.classification)}]{device.classification}[/{risk_style(device.classification)}]",
            str(device.score),
            ",".join(str(port) for port in device.open_ports) or "-",
            "; ".join(device.reasons) or "No strong indicators",
        )
    console.print(table)
