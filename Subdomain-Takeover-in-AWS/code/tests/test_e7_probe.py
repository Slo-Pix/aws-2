"""Offline tests for the E7 observation/analysis helpers."""

from __future__ import annotations

from exposure_sim import e7_probe as p

ATK, OWN = b"atk", b"own"


def rnd(t: float, **content: str) -> dict:
    return {"t": t, "resolvers": {k: {"content": v} for k, v in content.items()}}


def test_classify_body_requires_200_and_exact_bytes() -> None:
    assert p.classify_body(200, ATK, ATK, OWN) == p.ATTACKER
    assert p.classify_body(200, OWN, ATK, OWN) == p.OWNER
    assert p.classify_body(200, b"atk!", ATK, OWN) == p.OTHER
    assert p.classify_body(403, ATK, ATK, OWN) == p.OTHER
    assert p.classify_body(0, b"", ATK, OWN) == p.NONE


def test_observe_round_pairs_dns_with_content() -> None:
    def dns(name: str, url: str) -> dict:
        if "google" in url:
            return {"status": 0, "cnames": ["x"], "ips": ["1.2.3.4"], "ttl": 30}
        return {"status": 3, "cnames": [], "ips": []}

    got = p.observe_round(
        "h.example",
        "",
        ATK,
        OWN,
        resolvers={"google": "https://google", "cf": "https://cf"},
        dns=dns,
        fetch=lambda ip, host, path: (200, ATK),
    )
    assert got["google"]["content"] == p.ATTACKER and got["google"]["ips"] == [
        "1.2.3.4"
    ]
    assert got["cf"]["content"] == p.NONE and got["cf"]["dns_status"] == 3


def test_fetch_exception_is_unavailable_not_clear() -> None:
    def boom(ip: str, host: str, path: str):
        raise TimeoutError

    got = p.observe_round(
        "h",
        "",
        ATK,
        OWN,
        resolvers={"g": "u"},
        dns=lambda n, u: {"status": 0, "ips": ["1.1.1.1"], "cnames": []},
        fetch=boom,
    )
    assert got["g"]["fetch_error"] == "TimeoutError"
    assert got["g"]["content"] == p.UNAVAILABLE


def test_dns_transport_failure_is_unavailable_not_clear() -> None:
    got = p.observe_round(
        "h",
        "",
        ATK,
        OWN,
        resolvers={"g": "u"},
        dns=lambda n, u: {
            "error": "URLError",
            "status": None,
            "cnames": [],
            "ips": [],
            "available": False,
        },
        fetch=lambda ip, host, path: (200, OWN),
    )
    assert got["g"]["content"] == p.UNAVAILABLE
    assert got["g"]["dns_available"] is False


def test_nxdomain_with_successful_dns_response_is_clear() -> None:
    got = p.observe_round(
        "h",
        "",
        ATK,
        OWN,
        resolvers={"g": "u"},
        dns=lambda n, u: {
            "status": 3,
            "cnames": [],
            "ips": [],
            "available": True,
        },
        fetch=lambda ip, host, path: (200, ATK),  # must not be called
    )
    assert got["g"]["content"] == p.NONE
    assert got["g"]["dns_available"] is True


def test_timeline_first_vs_sustained_and_reappearance() -> None:
    rounds = [
        rnd(0, g=p.ATTACKER, c=p.ATTACKER),
        rnd(10, g=p.NONE, c=p.ATTACKER),  # first cessation on one resolver
        rnd(20, g=p.NONE, c=p.NONE),
        rnd(30, g=p.NONE, c=p.NONE),
        rnd(40, g=p.NONE, c=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=3)
    assert tl.first_cessation_s == 10 and tl.sustained_cessation_s == 20
    assert not tl.censored and not tl.reappeared


def test_timeline_censored_when_attacker_keeps_being_served() -> None:
    rounds = [
        rnd(0, g=p.ATTACKER),
        rnd(10, g=p.NONE),
        rnd(20, g=p.ATTACKER),
        rnd(30, g=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    assert tl.censored and tl.sustained_cessation_s is None and tl.reappeared


def test_timeline_ignores_pre_activation_rounds() -> None:
    rounds = [
        rnd(-30, g=p.NONE),
        rnd(5, g=p.ATTACKER),
        rnd(15, g=p.NONE),
        rnd(25, g=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    assert tl.first_cessation_s == 15 and tl.sustained_cessation_s == 15


def test_unavailable_round_is_never_counted_as_clear() -> None:
    # Both resolvers unavailable for every round: never a cessation signal, even
    # though neither resolver is actively serving the attacker marker.
    rounds = [
        rnd(0, g=p.UNAVAILABLE, c=p.UNAVAILABLE),
        rnd(10, g=p.UNAVAILABLE, c=p.UNAVAILABLE),
        rnd(20, g=p.UNAVAILABLE, c=p.UNAVAILABLE),
        rnd(30, g=p.UNAVAILABLE, c=p.UNAVAILABLE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=3)
    assert tl.first_cessation_s is None
    assert tl.sustained_cessation_s is None
    assert tl.censored is True
    assert tl.unavailable_resolver_observations == 8


def test_unavailable_resolver_blocks_sustained_cessation_streak() -> None:
    # One resolver goes unavailable mid-streak: the sustain count must restart,
    # not silently treat "unavailable" as equivalent to "clear".
    rounds = [
        rnd(0, g=p.NONE, c=p.NONE),
        rnd(10, g=p.NONE, c=p.NONE),
        rnd(20, g=p.UNAVAILABLE, c=p.NONE),  # breaks the streak
        rnd(30, g=p.NONE, c=p.NONE),
        rnd(40, g=p.NONE, c=p.NONE),
        rnd(50, g=p.NONE, c=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=3)
    assert tl.sustained_cessation_s == 30  # first *clean* run of 3, not rounds 0-20
    assert tl.unavailable_resolver_observations == 1


def test_unavailable_does_not_count_as_first_cessation() -> None:
    rounds = [
        rnd(0, g=p.ATTACKER, c=p.ATTACKER),
        rnd(10, g=p.UNAVAILABLE, c=p.ATTACKER),  # unavailable, not clear
        rnd(20, g=p.NONE, c=p.ATTACKER),  # genuine first cessation
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=1)
    assert tl.first_cessation_s == 20


def test_wilson_and_distribution() -> None:
    lo, hi = p.wilson_interval(0, 15)
    assert lo == 0.0 and round(hi, 3) == 0.204
    assert p.wilson_interval(0, 0) == (0.0, 1.0)
    d = p.distribution([1.0, 2.0, 3.0])
    assert d["n"] == 3 and d["p50"] == 2.0 and d["max"] == 3.0
    assert p.distribution([])["p50"] is None
