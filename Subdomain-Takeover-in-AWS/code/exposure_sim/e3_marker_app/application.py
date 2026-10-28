"""Inert marker web application for the E3 full-content-takeover experiment.

This is the only code that runs on the Elastic Beanstalk instances. It is
deliberately minimal and uses the standard library only, so the source bundle
installs no dependencies and pulls nothing from the network.

Behaviour is driven entirely by environment properties set on the environment:

* ``E3_MARKER_PATH``  - the single unguessable path segment that serves the
  marker. It is per-trial and per-actor, so neither the owner nor an outside
  observer can guess the attacker's path (or vice versa).
* ``E3_MARKER_VALUE`` - the exact bytes returned at that path. The owner and the
  second account are given *distinct* values, so a retrieved marker proves which
  account is actually serving the hostname.

The app collects nothing. There are no cookies, no authentication, no inbound
data capture, and no outbound requests. ``/`` returns a bare ``200`` so the
Elastic Beanstalk health check stays green without exposing the marker on a
guessable path; every path other than the configured marker path is ``404``.
The marker response carries ``Cache-Control: no-store`` so an intermediary
cannot let a stale owner marker stand in for a live attacker marker.
"""

from __future__ import annotations

import os

# Read configuration once at import. Environment properties are injected by
# Elastic Beanstalk before the WSGI server starts.
_MARKER_PATH = os.environ.get("E3_MARKER_PATH", "").strip("/")
_MARKER_VALUE = os.environ.get("E3_MARKER_VALUE", "").encode("utf-8")


def application(environ, start_response):
    """Minimal WSGI entry point (Elastic Beanstalk Python platform default)."""
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/").strip("/")

    if method not in ("GET", "HEAD"):
        return _respond(
            start_response, "405 Method Not Allowed", b"method not allowed", method
        )

    # Health-check / liveness probe: bare 200, no marker.
    if path == "":
        return _respond(start_response, "200 OK", b"e3", method)

    # The one marker path. Both must be configured and must match exactly.
    if _MARKER_PATH and path == _MARKER_PATH:
        headers = [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Content-Length", str(len(_MARKER_VALUE))),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ]
        start_response("200 OK", headers)
        return [] if method == "HEAD" else [_MARKER_VALUE]

    return _respond(start_response, "404 Not Found", b"not found", method)


def _respond(start_response, status: str, body: bytes, method: str):
    headers = [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
    ]
    start_response(status, headers)
    return [] if method == "HEAD" else [body]
