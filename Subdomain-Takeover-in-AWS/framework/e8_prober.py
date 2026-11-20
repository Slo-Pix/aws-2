# ruff: noqa: E501
"""E8 content prober (runs inside AWS, outside the operator's network filter).

The operator's campus web filter redirects plain-HTTP requests whose Host is in
the test domain to a block page, so custom-hostname website routing cannot be
observed from there. This Lambda does one plain HTTP GET BY NAME (real DNS
resolution inside AWS, real Host header = the requested host) and returns the
status, a few response headers, the peer address and the body. It has no AWS
permissions beyond writing its own logs and only fetches ``e8-*`` hosts under
the authorized subtree or ``e8-*`` S3 website endpoints.
"""

from __future__ import annotations

import base64
import http.client
import os
import socket
from typing import Any

REGION_SUFFIX = ".s3-website-us-east-1.amazonaws.com"
WANTED_HEADERS = ("location", "x-amz-bucket-region", "x-amz-request-id", "server")


def allowed(host: str, subtree: str) -> bool:
    host = host.lower().rstrip(".")
    if not host.startswith("e8-"):
        return False
    return host.endswith("." + subtree.lower()) or host.endswith(REGION_SUFFIX)


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    host = str(event["host"]).lower().rstrip(".")
    if not allowed(host, os.environ["E8_PROBE_SUFFIX"]):
        return {"error": "host outside the authorized E8 scope"}
    try:
        resolved = sorted(
            {a[4][0] for a in socket.getaddrinfo(host, 80, socket.AF_INET)}
        )
    except OSError as error:
        return {"error": f"DnsError:{type(error).__name__}", "resolved": []}
    conn = http.client.HTTPConnection(host, 80, timeout=8)
    try:
        conn.request(
            "GET",
            "/" + str(event.get("path", "")),
            headers={"Host": host, "Connection": "close"},
        )
        response = conn.getresponse()
        body = response.read(65536)
        peer = conn.sock.getpeername()[0] if conn.sock else ""
        headers = {
            k.lower(): v
            for k, v in response.getheaders()
            if k.lower() in WANTED_HEADERS
        }
        return {
            "status": response.status,
            "body_b64": base64.b64encode(body).decode(),
            "remote_ip": peer,
            "headers": headers,
            "resolved": resolved,
        }
    except Exception as error:  # noqa: BLE001 - reported as an observation failure
        return {"error": type(error).__name__, "resolved": resolved}
    finally:
        conn.close()
