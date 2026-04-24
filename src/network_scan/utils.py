from __future__ import annotations

import ipaddress
import socket
import subprocess


def run_command(command: list[str]) -> str:
    try:
        completed = subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return ""
    return completed.stdout


def get_local_ipv4() -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
    except OSError:
        ip = None
    finally:
        sock.close()
    return ip


def detect_local_subnet() -> ipaddress.IPv4Network:
    local_ip = get_local_ipv4()
    if not local_ip:
        raise RuntimeError(
            "Could not determine local IPv4 address. Pass --subnet explicitly."
        )
    return ipaddress.ip_network(f"{local_ip}/24", strict=False)
