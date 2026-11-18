"""E7 observation and analysis helpers (pure where possible).

Resolver observations use public resolvers over DNS-over-HTTPS (JSON API)
because plain UDP/53 to public resolvers is blocked from the operator network.
Each round pairs, per resolver, the DNS answer with a content fetch made to the
address that resolver returned (Host header = test hostname), so DNS state and
marker content are always observed together.

Definitions (frozen in protocol.md):
  * first cessation  - first round in which at least one resolver does not serve
    the attacker marker;
  * sustained cessation - the first round that begins ``sustain_n`` consecutive
    rounds in which EVERY resolver is free of the attacker marker;
  * censored - sustained cessation not reached within the horizon.
"""

from __future__ import annotations

import json
import math
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DOH_RESOLVERS = {
    "google": "https://dns.google/resolve",
    "cloudflare": "https://cloudflare-dns.com/dns-query",
}

ATTACKER = "attacker"
OWNER = "owner"
OTHER = "other"  # reachable, but neither marker
NONE = "none"  # no answer / no content (NXDOMAIN, error, timeout)


def doh_query(name: str, resolver_url: str, timeout_s: float = 8.0) -> dict[str, Any]:
    """One A query (the answer includes the CNAME chain)."""
    url = f"{resolver_url}?name={name}&type=A"
    request = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(
            request, timeout=timeout_s
        ) as response:  # noqa: S310
            body = json.loads(response.read())
    except Exception as error:  # noqa: BLE001 - recorded as an observation failure
        return {"error": type(error).__name__, "status": None, "cnames": [], "ips": []}
    answers = body.get("Answer", [])
    return {
        "status": body.get("Status"),
        "cnames": [a["data"].rstrip(".") for a in answers if a.get("type") == 5],
        "ips": [a["data"] for a in answers if a.get("type") == 1],
        "ttl": min((a.get("TTL", 0) for a in answers), default=None),
    }


def http_get(
    ip: str, host: str, path: str, timeout_s: float = 8.0
) -> tuple[int, bytes]:
    """Plain HTTP GET to ip with an explicit Host header; no proxy, no redirects."""
    import http.client

    conn = http.client.HTTPConnection(ip, 80, timeout=timeout_s)
    try:
        conn.request("GET", "/" + path, headers={"Host": host, "Connection": "close"})
        response = conn.getresponse()
        return response.status, response.read(65536)
    finally:
        conn.close()


def classify_body(status: int, body: bytes, attacker: bytes, owner: bytes) -> str:
    if status != 200:
        return OTHER if status else NONE
    if body == attacker:
        return ATTACKER
    if body == owner:
        return OWNER
    return OTHER


def observe_round(
    hostname: str,
    path: str,
    attacker: bytes,
    owner: bytes,
    *,
    resolvers: dict[str, str] = DOH_RESOLVERS,
    dns: Callable[[str, str], dict[str, Any]] = doh_query,
    fetch: Callable[[str, str, str], tuple[int, bytes]] = http_get,
) -> dict[str, dict[str, Any]]:
    """One paired DNS+content observation per resolver."""
    out: dict[str, dict[str, Any]] = {}
    for name, url in resolvers.items():
        answer = dns(hostname, url)
        content, error, status = NONE, "", None
        if answer.get("ips"):
            try:
                status, body = fetch(answer["ips"][0], hostname, path)
                content = classify_body(status, body, attacker, owner)
            except Exception as exc:  # noqa: BLE001
                error = type(exc).__name__
        out[name] = {
            "dns_status": answer.get("status"),
            "dns_error": answer.get("error", ""),
            "cnames": answer.get("cnames", []),
            "ips": answer.get("ips", []),
            "ttl": answer.get("ttl"),
            "http_status": status,
            "fetch_error": error,
            "content": content,
        }
    return out


@dataclass(frozen=True)
class Timeline:
    first_cessation_s: float | None
    sustained_cessation_s: float | None
    reappeared: bool
    rounds: int
    censored: bool


def round_serves(round_: dict[str, Any], who: str) -> dict[str, bool]:
    return {r: obs["content"] == who for r, obs in round_["resolvers"].items()}


def containment_timeline(
    rounds: list[dict[str, Any]], t_ref: float, sustain_n: int
) -> Timeline:
    """Compute cessation times (seconds after t_ref) from post-activation rounds.

    Each round: {"t": monotonic seconds, "resolvers": {name: {"content": ...}}}.
    Rounds with t < t_ref are ignored.
    """
    post = [r for r in rounds if r["t"] >= t_ref]
    clear = [
        all(obs["content"] != ATTACKER for obs in r["resolvers"].values()) for r in post
    ]
    any_clear = [
        any(obs["content"] != ATTACKER for obs in r["resolvers"].values()) for r in post
    ]
    first = next((post[i]["t"] - t_ref for i, v in enumerate(any_clear) if v), None)
    sustained = None
    for i in range(len(post) - sustain_n + 1):
        if all(clear[i : i + sustain_n]):
            sustained = post[i]["t"] - t_ref
            break
    reappeared = False
    if first is not None:
        seen_clear = False
        for ok in any_clear:
            if ok:
                seen_clear = True
            elif seen_clear:
                reappeared = True
    return Timeline(first, sustained, reappeared, len(post), sustained is None)


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    phat = k / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    k = (pct / 100.0) * (len(ordered) - 1)
    lo, hi = math.floor(k), math.ceil(k)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def distribution(values: list[float]) -> dict[str, Any]:
    return {
        "n": len(values),
        "min": min(values) if values else None,
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "max": max(values) if values else None,
    }
