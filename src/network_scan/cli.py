from __future__ import annotations

import argparse
import sys
from threading import Event

from rich.console import Console

from network_scan.config import ScanConfig, positive_float, validate_scan_subnet
from network_scan.orchestrator import run_scan
from network_scan.output import render_table, write_json
from network_scan.tui import RichProgressObserver, render_rich_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local-only LAN camera and suspicious device inventory scanner"
    )
    parser.add_argument(
        "--subnet", help="CIDR to scan; defaults to detected local subnet"
    )
    parser.add_argument("--json", dest="json_path", help="Write JSON report to path")
    parser.add_argument(
        "--timeout", type=positive_float, default=1.0, help="Socket timeout in seconds"
    )
    parser.add_argument(
        "--concurrency", type=int, default=32, help="Max concurrent probes"
    )
    parser.add_argument(
        "--no-active",
        action="store_true",
        help="Only use neighbor table plus multicast discovery, skip TCP probes",
    )
    parser.add_argument(
        "--allow-large-subnet",
        action="store_true",
        help="Allow scanning broader than /24 when --subnet is provided",
    )
    parser.add_argument(
        "--verbose", action="store_true", help="Show extra evidence fields"
    )
    parser.add_argument(
        "--no-tui",
        action="store_true",
        help="Disable Rich progress UI and use plain text output",
    )
    return parser


def parse_config(argv: list[str] | None = None) -> ScanConfig:
    args = build_parser().parse_args(argv)
    subnet = (
        validate_scan_subnet(args.subnet, args.allow_large_subnet)
        if args.subnet
        else None
    )
    return ScanConfig(
        subnet=subnet,
        timeout=args.timeout,
        concurrency=args.concurrency,
        no_active=args.no_active,
        allow_large_subnet=args.allow_large_subnet,
        verbose=args.verbose,
        json_path=args.json_path,
        tui=not args.no_tui,
    )


def main(argv: list[str] | None = None) -> int:
    try:
        config = parse_config(argv)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    console = Console()
    observer = RichProgressObserver(console) if config.tui else None
    stop_event = Event()

    try:
        subnet, results = run_scan(config, observer=observer, stop_event=stop_event)
    except KeyboardInterrupt:
        stop_event.set()
        if observer is not None:
            observer.stop()
        console.print("[yellow]Scan cancelled by user.[/yellow]")
        return 130
    except RuntimeError as exc:
        if observer is not None:
            observer.stop()
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if observer is not None:
            observer.stop()

    if observer is not None:
        render_rich_report(console, str(subnet), results)
        if config.verbose:
            console.print(render_table(results, verbose=True))
    else:
        print(f"Scanning subnet: {subnet}")
        print("Safety: local-only inventory, bounded probes, no auth attempts.")
        print(render_table(results, config.verbose))

    if config.json_path:
        try:
            write_json(config.json_path, results, str(subnet))
        except OSError as exc:
            print(f"error: could not write JSON report: {exc}", file=sys.stderr)
            return 2
        print(f"\nWrote JSON report to {config.json_path}")
    return 0
