"""E7 content prober (runs inside AWS, outside the operator's network filter).

The operator's campus filter rewrites plain-HTTP requests to S3 website
addresses into block-page redirects, so S3 marker content cannot be observed
from there. This Lambda does one plain HTTP GET to an address the harness
resolved over DNS-over-HTTPS (Host header set to the test hostname) and returns
the status and body. It has no AWS permissions beyond writing its own logs and
only fetches hostnames inside the authorized E7 subtree.
"""

from __future__ import annotations

import base64
import http.client
import os
from typing import Any


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    host = str(event["host"]).lower().rstrip(".")
    allowed = os.environ["E7_PROBE_SUFFIX"].lower()
    prefix = os.environ["E7_PROBE_PREFIX"].lower()
    if not host.startswith(prefix) or not host.endswith("." + allowed):
        return {"error": "host outside the authorized E7 scope"}
    conn = http.client.HTTPConnection(str(event["ip"]), 80, timeout=8)
    try:
        conn.request(
            "GET",
            "/" + str(event.get("path", "")),
            headers={"Host": host, "Connection": "close"},
        )
        response = conn.getresponse()
        body = response.read(65536)
        return {"status": response.status, "body_b64": base64.b64encode(body).decode()}
    except Exception as error:  # noqa: BLE001 - reported as an observation failure
        return {"error": type(error).__name__}
    finally:
        conn.close()
