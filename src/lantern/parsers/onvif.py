from __future__ import annotations

import xml.etree.ElementTree as ET


def parse_onvif_probe_match(payload: str) -> tuple[list[str], list[str]]:
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return [], []
    xaddrs: list[str] = []
    scopes: list[str] = []
    for node in root.iter():
        local_name = node.tag.split("}")[-1]
        if local_name == "XAddrs" and node.text:
            xaddrs.extend(node.text.split())
        elif local_name == "Scopes" and node.text:
            scopes.extend(node.text.split())
    return sorted(set(xaddrs)), sorted(set(scopes))
