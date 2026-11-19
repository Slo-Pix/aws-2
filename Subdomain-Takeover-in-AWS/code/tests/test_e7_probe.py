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


# ---- DNS error RCODE / malformed response handling -------------------------


def _observe_one(answer: dict) -> dict:
    return p.observe_round(
        "h",
        "",
        ATK,
        OWN,
        resolvers={"g": "u"},
        dns=lambda n, u: answer,
        fetch=lambda ip, host, path: (200, OWN),  # must never be reached
    )["g"]


def test_error_rcodes_are_unavailable_never_clear() -> None:
    for rcode in (1, 2, 4, 5, 9):  # FORMERR, SERVFAIL, NOTIMP, REFUSED, NOTAUTH
        got = _observe_one(
            {"status": rcode, "cnames": [], "ips": [], "available": True}
        )
        assert got["content"] == p.UNAVAILABLE, rcode
        assert got["dns_status"] == rcode
        assert got["dns_error"] == f"RCODE_{rcode}"
        assert not p._is_clear(got)


def test_error_rcode_with_stray_answer_is_still_unavailable() -> None:
    # A SERVFAIL that nevertheless carries an A record must not be fetched/trusted.
    got = _observe_one(
        {"status": 2, "cnames": [], "ips": ["1.2.3.4"], "available": True}
    )
    assert got["content"] == p.UNAVAILABLE


def test_malformed_dns_status_is_unavailable() -> None:
    for status in (None, "0", 0.0, True, [], {}):
        got = _observe_one(
            {"status": status, "cnames": [], "ips": [], "available": True}
        )
        assert got["content"] == p.UNAVAILABLE, status
        assert got["dns_error"] == "MalformedDnsResponse"


def test_only_noerror_nodata_and_nxdomain_establish_dns_absence() -> None:
    noerror_nodata = _observe_one(
        {"status": 0, "cnames": [], "ips": [], "available": True}
    )
    nxdomain = _observe_one({"status": 3, "cnames": [], "ips": [], "available": True})
    assert noerror_nodata["content"] == p.NONE and p._is_clear(noerror_nodata)
    assert nxdomain["content"] == p.NONE and p._is_clear(nxdomain)
    assert noerror_nodata["dns_error"] == "" == nxdomain["dns_error"]


def test_error_rcode_round_breaks_sustained_streak_and_first_cessation() -> None:
    servfail = {"status": 2, "cnames": [], "ips": [], "available": True}
    rounds = [
        rnd(0, g=p.ATTACKER),
        rnd(10, g=_observe_one(servfail)["content"]),
        rnd(20, g=p.NONE),
        rnd(30, g=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    # The SERVFAIL round (t=10) is neither first cessation nor part of the streak.
    assert tl.first_cessation_s == 20 and tl.sustained_cessation_s == 20
    assert tl.unavailable_resolver_observations == 1


def test_doh_query_malformed_body_is_unavailable(monkeypatch) -> None:
    import io

    def fake(body: bytes):
        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        return lambda request, timeout=None: Resp(body)

    for body in (b"[]", b'"x"', b'{"Status":0,"Answer":[1]}', b'{"Answer":"x"}', b"zz"):
        monkeypatch.setattr(p.urllib.request, "urlopen", fake(body))
        got = p.doh_query("h", "https://r")
        assert got["available"] is False, body
        ok, _ = p.dns_response_is_valid(got)
        assert not ok
    monkeypatch.setattr(
        p.urllib.request,
        "urlopen",
        fake(b'{"Status":2}'),
    )
    servfail = p.doh_query("h", "https://r")
    assert servfail["available"] is True and servfail["status"] == 2
    assert not p.dns_response_is_valid(servfail)[0]


# ---- reappearance metrics ---------------------------------------------------


def test_reappearance_metrics_differ_total_relapse_vs_per_resolver() -> None:
    # google goes clear then back to attacker while cloudflare stays clear:
    # a per-resolver reappearance, but NOT a total relapse (some resolver is
    # clear in every round after first cessation).
    rounds = [
        rnd(0, g=p.ATTACKER, c=p.ATTACKER),
        rnd(10, g=p.NONE, c=p.NONE),
        rnd(20, g=p.ATTACKER, c=p.NONE),
        rnd(30, g=p.NONE, c=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    assert tl.reappeared is False  # frozen total-relapse flag unchanged
    assert tl.resolver_reappeared is True
    assert tl.resolver_reappearance_events == 1


def test_total_relapse_without_each_resolver_flipping_is_still_flagged() -> None:
    # g clear, c attacker; then g attacker (nobody clear): total relapse, and g
    # also flipped clear -> attacker on its own.
    rounds = [
        rnd(0, g=p.ATTACKER, c=p.ATTACKER),
        rnd(10, g=p.NONE, c=p.ATTACKER),
        rnd(20, g=p.ATTACKER, c=p.ATTACKER),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    assert tl.reappeared is True
    assert tl.resolver_reappeared and tl.resolver_reappearance_events == 1


def test_per_resolver_reappearance_ignores_unavailable_and_counts_each_flip() -> None:
    rounds = [
        rnd(0, g=p.NONE, c=p.ATTACKER),
        rnd(10, g=p.UNAVAILABLE, c=p.ATTACKER),  # neither clear nor attacker
        rnd(20, g=p.ATTACKER, c=p.NONE),  # g: clear->attacker (1); c: attacker->clear
        rnd(30, g=p.NONE, c=p.ATTACKER),  # c: clear->attacker (2)
        rnd(40, g=p.ATTACKER, c=p.ATTACKER),  # g: clear->attacker (3)
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    assert tl.resolver_reappearance_events == 3


def test_no_reappearance_when_resolvers_never_serve_attacker_after_clearing() -> None:
    rounds = [
        rnd(0, g=p.ATTACKER, c=p.ATTACKER),
        rnd(10, g=p.NONE, c=p.UNAVAILABLE),
        rnd(20, g=p.NONE, c=p.NONE),
    ]
    tl = p.containment_timeline(rounds, 0, sustain_n=2)
    assert not tl.reappeared and not tl.resolver_reappeared
    assert tl.resolver_reappearance_events == 0
