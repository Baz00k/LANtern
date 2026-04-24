from __future__ import annotations

import html
import http.client
import re


def probe_http(ip: str, port: int, timeout: float) -> dict[str, str]:
    response_bits: dict[str, str] = {}
    use_ssl = port in {443, 8443}
    connection_cls = http.client.HTTPSConnection if use_ssl else http.client.HTTPConnection
    try:
        connection = connection_cls(ip, port=port, timeout=timeout)
        connection.request("HEAD", "/", headers={"User-Agent": "lan-camera-scan/1.0"})
        response = connection.getresponse()
        response_bits["status"] = str(response.status)
        response_bits["server"] = response.getheader("Server", "")
        response_bits["realm"] = response.getheader("WWW-Authenticate", "")
        response.read()
        connection.close()
    except Exception:
        return response_bits

    if response_bits.get("server") or response_bits.get("realm"):
        return response_bits

    try:
        connection = connection_cls(ip, port=port, timeout=timeout)
        connection.request("GET", "/", headers={"User-Agent": "lan-camera-scan/1.0"})
        response = connection.getresponse()
        payload = response.read(2048).decode("utf-8", errors="ignore")
        title_match = re.search(r"<title>(.*?)</title>", payload, re.IGNORECASE | re.DOTALL)
        if title_match:
            response_bits["title"] = html.unescape(title_match.group(1).strip())
        response_bits.setdefault("status", str(response.status))
        response_bits.setdefault("server", response.getheader("Server", ""))
        response_bits.setdefault("realm", response.getheader("WWW-Authenticate", ""))
        connection.close()
    except Exception:
        return response_bits
    return response_bits
