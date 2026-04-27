from __future__ import annotations

import re
import socket
import textwrap


def probe_rtsp(ip: str, port: int, timeout: float) -> dict[str, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        request = textwrap.dedent(
            f"""\
            OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r
            CSeq: 1\r
            User-Agent: lan-camera-scan/1.0\r
            \r
            """
        ).encode()
        sock.sendall(request)
        response = sock.recv(512).decode("utf-8", errors="ignore")
    except OSError:
        return {}
    finally:
        sock.close()
    first_line = response.splitlines()[0] if response else ""
    public_match = re.search(r"Public:\s*(.+)", response, re.IGNORECASE)
    return {
        "status": first_line,
        "public": public_match.group(1).strip() if public_match else "",
    }
