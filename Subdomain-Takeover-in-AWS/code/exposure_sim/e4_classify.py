"""E4 outcome classification (pure, frozen definitions from protocol.md).

Given what the attacker observed, what the deployed responder did, and the
authenticated ownership checks at the end of the episode, decide the outcome.
Definitions are frozen before collection:

- defender_secured : responder verified it holds the name and the attacker
                     never acquired.
- takeover         : the second account verifiably acquired the name at any
                     point in the episode.
- permanent_takeover : the attacker still holds the name at the observation
                     horizon. E4's five policies are PREVENTIVE and the deployed
                     responder's containment is non-destructive (it never evicts
                     an account that already holds the name -- eviction is E7's
                     containment question), so once the attacker wins the race it
                     holds indefinitely: an attacker hold at the horizon is a
                     permanent takeover regardless of whether the reclaim
                     schedule is still retrying.
- no_release       : neither account acquired and the name never released in
                     the horizon (interval-censored; e.g. no-defence where the
                     original was not deallocated within the horizon).
- invalid          : a setup/permission/throttle/config failure; never counted
                     as a defence success.
- ambiguous        : the end-of-episode ownership evidence does not establish a
                     single exclusive endpoint controller (e.g. after an EB CNAME
                     handover both accounts still appear to hold the name and the
                     authoritative DNS/instance check cannot break the tie). Never
                     counted as takeover, permanent-takeover, or defence success;
                     retained and reported explicitly so no unsupported "recovery"
                     or "permanent takeover" claim is made.

Attacker control time is interval-censored and never set to zero when
unobserved: if the defender reclaimed after the attacker, control spans
[acquired, reclaimed]; if the attacker still holds at the horizon, control is
[horizon - acquired, open-ended].
"""

from __future__ import annotations

from dataclasses import dataclass

DEFENDER_SECURED = "defender_secured"
TAKEOVER = "takeover"
PERMANENT_TAKEOVER = "permanent_takeover"
NO_RELEASE = "no_release"
INVALID = "invalid"
AMBIGUOUS = "ambiguous"


@dataclass
class Classification:
    status: str
    winning_actor: str  # "defender" | "attacker" | "none"
    takeover: bool
    permanent_takeover: bool
    attacker_control_lower_s: float | None
    attacker_control_upper_s: float | None  # None = open-ended (still censored)
    censored: bool


def classify(
    *,
    policy: str,
    horizon_s: float,
    attacker_acquired: bool,
    attacker_acquired_offset_s: float | None,
    defender_secured: bool,
    defender_secured_offset_s: float | None,
    owner_holds_at_end: bool,
    attacker_holds_at_end: bool,
    schedule_exhausted: bool,
    invalid: bool = False,
    ambiguous: bool = False,
) -> Classification:
    """Classify one episode. See module docstring for the frozen definitions."""
    if invalid:
        return Classification(INVALID, "none", False, False, None, None, True)

    # The end-state ownership evidence is contradictory / not authoritative
    # (e.g. both accounts appear to hold the EB CNAME and the DNS/instance check
    # could not resolve a single controller). We cannot claim recovery or
    # permanent takeover, so record it as ambiguous with an open control bound.
    if ambiguous:
        acquired = attacker_acquired_offset_s
        lower = None if acquired is None else max(0.0, horizon_s - acquired)
        return Classification(AMBIGUOUS, "unresolved", False, False, lower, None, True)

    if not attacker_acquired:
        if defender_secured and owner_holds_at_end:
            return Classification(
                DEFENDER_SECURED, "defender", False, False, None, None, False
            )
        # Neither account took the name within the horizon: censored no-release.
        return Classification(NO_RELEASE, "none", False, False, None, None, True)

    # The attacker acquired at some point -> takeover.
    acquired = attacker_acquired_offset_s
    if owner_holds_at_end and defender_secured:
        # Defender reclaimed after the attacker: contained takeover.
        lower = upper = None
        if acquired is not None and defender_secured_offset_s is not None:
            lower = max(0.0, defender_secured_offset_s - acquired)
            upper = lower
        return Classification(
            TAKEOVER, "defender", True, False, lower, upper, upper is None
        )

    if attacker_holds_at_end:
        lower = None if acquired is None else max(0.0, horizon_s - acquired)
        # Preventive, non-destructive policies never evict a held name, so an
        # attacker hold at the horizon is permanent (schedule_exhausted is kept
        # for the record but does not change this).
        _ = schedule_exhausted
        # Upper bound is open-ended: still controlling at the horizon.
        return Classification(
            PERMANENT_TAKEOVER, "attacker", True, True, lower, None, True
        )

    # Attacker acquired but no one clearly holds at end (e.g. both released
    # again): record as a censored takeover.
    return Classification(TAKEOVER, "none", True, False, None, None, True)
