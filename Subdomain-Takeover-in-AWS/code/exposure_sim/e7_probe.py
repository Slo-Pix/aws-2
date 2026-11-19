"""E7 observation and analysis helpers (pure where possible).

Resolver observations use public resolvers over DNS-over-HTTPS (JSON API)
because plain UDP/53 to public resolvers is blocked from the operator network.
Each round pairs, per resolver, the DNS answer with a content fetch made to the
address that resolver returned (Host header = test hostname), so DNS state and
marker content are always observed together.

Definitions (frozen in protocol.md):
  * clear - a resolver round that positively establishes the attacker marker is
    NOT being served: either a successful DNS response with no A record
    (NXDOMAIN/NODATA), or a successful HTTP fetch whose body is not the attacker
    marker. A transport failure (DNS query exception, or HTTP fetch exception)
    is UNAVAILABLE and is never treated as clear.
  * first cessation  - first round in which at least one resolver is clear;
  * sustained cessation - the first round that begins ``sustain_n`` consecutive
    rounds in which EVERY resolver is clear;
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
OTHER = "other"  # reachable, but neither marker (a successful, non-matching fetch)
NONE = "none"  # successful DNS response with no A record (NXDOMAIN/NODATA) -- clear
UNAVAILABLE = "unavailable"  # transport failure (DNS or fetch) -- never clear

# Content states that positively establish "not serving the attacker marker".
_CLEAR_STATES = frozenset({OWNER, OTHER, NONE})


def doh_query(name: str, resolver_url: str, timeout_s: float = 8.0) -> dict[str, Any]:
    """One A query (the answer includes the CNAME chain).

    ``available`` is False only on a transport-level failure (the DoH endpoint
    itself could not be reached or returned invalid JSON); it is True for any
    real DNS response, including NXDOMAIN/SERVFAIL, since those are successful
    DNS responses that happen to carry a non-zero RCODE.
    """
    url = f"{resolver_url}?name={name}&type=A"
    request = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(
            request, timeout=timeout_s
        ) as response:  # noqa: S310
            body = json.loads(response.read())
    except Exception as error:  # noqa: BLE001 - recorded as an observation failure
        return {
            "error": type(error).__name__,
            "status": None,
            "cnames": [],
            "ips": [],
            "available": False,
        }
    answers = body.get("Answer", [])
    return {
        "status": body.get("Status"),
        "cnames": [a["data"].rstrip(".") for a in answers if a.get("type") == 5],
        "ips": [a["data"] for a in answers if a.get("type") == 1],
        "ttl": min((a.get("TTL", 0) for a in answers), default=None),
        "available": True,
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
    """One paired DNS+content observation per resolver.

    A DNS transport failure, or an HTTP fetch transport failure, is recorded as
    ``UNAVAILABLE`` and is never conflated with a genuine NXDOMAIN/NODATA (which
    is a successful DNS response establishing "clear") or a genuine non-attacker
    HTTP response. Every field needed to independently recompute the
    classification is included: dns_status, dns_error, dns_available, cnames,
    ips, ttl, http_status, fetch_error, content.
    """
    out: dict[str, dict[str, Any]] = {}
    for name, url in resolvers.items():
        answer = dns(hostname, url)
        # Backward-compatible with callers that omit "available": treat any
        # non-None status as a successful DNS response.
        dns_available = bool(answer.get("available", answer.get("status") is not None))
        content, error, status = UNAVAILABLE, "", None
        if dns_available:
            if not answer.get("ips"):
                # Successful DNS response, no A record: NXDOMAIN/NODATA is clear.
                content = NONE
            else:
                try:
                    status, body = fetch(answer["ips"][0], hostname, path)
                    content = classify_body(status, body, attacker, owner)
                except Exception as exc:  # noqa: BLE001 - transport failure
                    error = type(exc).__name__
                    content = UNAVAILABLE
        out[name] = {
            "dns_status": answer.get("status"),
            "dns_error": answer.get("error", ""),
            "dns_available": dns_available,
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
    unavailable_resolver_observations: int = 0


def round_serves(round_: dict[str, Any], who: str) -> dict[str, bool]:
    return {r: obs["content"] == who for r, obs in round_["resolvers"].items()}


def _is_clear(obs: dict[str, Any]) -> bool:
    """True only for an observation that positively establishes non-attacker
    content or absence. UNAVAILABLE (a transport failure) is never clear."""
    return obs["content"] in _CLEAR_STATES


def containment_timeline(
    rounds: list[dict[str, Any]], t_ref: float, sustain_n: int
) -> Timeline:
    """Compute cessation times (seconds after t_ref) from post-activation rounds.

    Each round: {"t": monotonic seconds, "resolvers": {name: {"content": ...}}}.
    Rounds with t < t_ref are ignored. An UNAVAILABLE resolver observation is
    never counted toward first or sustained cessation; it breaks a streak of
    sustained-clear rounds just like an attacker-served observation would.
    """
    post = [r for r in rounds if r["t"] >= t_ref]
    clear = [all(_is_clear(obs) for obs in r["resolvers"].values()) for r in post]
    any_clear = [any(_is_clear(obs) for obs in r["resolvers"].values()) for r in post]
    unavailable = sum(
        1
        for r in post
        for obs in r["resolvers"].values()
        if obs["content"] == UNAVAILABLE
    )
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
    return Timeline(
        first, sustained, reappeared, len(post), sustained is None, unavailable
    )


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
