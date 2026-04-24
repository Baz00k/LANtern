from __future__ import annotations

import socket


def reverse_dns(ip: str) -> str | None:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
    except OSError:
        return None
    return name.rstrip(".")
