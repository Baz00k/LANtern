from __future__ import annotations


def parse_ssdp_headers(payload: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in payload.splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers
