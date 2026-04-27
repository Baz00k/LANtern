from __future__ import annotations

from dataclasses import dataclass
import argparse
import ipaddress


def positive_float(value: str) -> float:
    parsed = float(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than 0")
    return parsed


def validate_scan_subnet(value: str, allow_large: bool) -> ipaddress.IPv4Network:
    network = ipaddress.ip_network(value, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 subnets are supported in this version.")
    if network.prefixlen < 24 and not allow_large:
        raise ValueError(
            "Refusing to scan broader than /24 without --allow-large-subnet."
        )
    return network


@dataclass(frozen=True)
class ScanConfig:
    subnet: ipaddress.IPv4Network | None
    timeout: float
    concurrency: int
    no_active: bool
    allow_large_subnet: bool
    verbose: bool
    json_path: str | None
    tui: bool
