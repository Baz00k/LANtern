from __future__ import annotations

import html
import http.client
import re


def _extract_body_text(payload: str) -> str:
    without_tags = re.sub(r"<[^>]+>", " ", payload)
    normalized = " ".join(without_tags.split())
    return normalized[:400]


def probe_http(ip: str, port: int, timeout: float) -> dict[str, str]:
    response_bits: dict[str, str] = {}
    use_ssl = port in {443, 8443}
    connection_cls = (
        http.client.HTTPSConnection if use_ssl else http.client.HTTPConnection
    )
    try:
        connection = connection_cls(ip, port=port, timeout=timeout)
        connection.request("HEAD", "/", headers={"User-Agent": "lan-camera-scan/1.0"})
        response = connection.getresponse()
        response_bits["status"] = str(response.status)
        response_bits["server"] = response.getheader("Server", "")
        response_bits["realm"] = response.getheader("WWW-Authenticate", "")
        response_bits["location"] = response.getheader("Location", "")
        response.read()
        connection.close()
    except Exception:
        return response_bits

    try:
        connection = connection_cls(ip, port=port, timeout=timeout)
        connection.request("GET", "/", headers={"User-Agent": "lan-camera-scan/1.0"})
        response = connection.getresponse()
        payload = response.read(2048).decode("utf-8", errors="ignore")
        title_match = re.search(
            r"<title>(.*?)</title>", payload, re.IGNORECASE | re.DOTALL
        )
        if title_match:
            response_bits["title"] = html.unescape(title_match.group(1).strip())
        body_text = _extract_body_text(payload)
        if body_text:
            response_bits["body"] = body_text
        response_bits.setdefault("status", str(response.status))
        response_bits.setdefault("server", response.getheader("Server", ""))
        response_bits.setdefault("realm", response.getheader("WWW-Authenticate", ""))
        response_bits.setdefault("location", response.getheader("Location", ""))
        connection.close()
    except Exception:
        return response_bits
    return response_bits
