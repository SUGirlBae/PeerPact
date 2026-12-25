"""Fail-closed contract for post-M2 evidence. No synthetic runtime, clock or grant API."""

from __future__ import annotations

from itertools import product

from rust_checks import require

ROUTES = ("p2p", "relay")
GUARDS = ("expired", "signed_revocation", "left", "clock_rollback")
DURATIONS = ("15d", "30d", "365d", "no_expiry")
REQUIRED = frozenset(product(ROUTES, GUARDS))


def assess(rows):
    """Judge complete observed results, separate relay custody from recipient proof.

    The M1 gate never calls this on runtime data. It is intentionally impossible to
    generate results by passing a filename, claimed status or external live path.
    """
    fields = {
        "route",
        "guard",
        "fresh_fixture",
        "authorized_control",
        "denial_observed",
        "route_exercised",
        "pin_unchanged",
        "sender_delivery_ack",
        "recipient_commit",
        "board_inserts",
        "wakes",
        "relay_transport_ack",
        "revocation_verified",
        "rollback_guard_triggered",
        "restart_still_blocked",
    }
    require(len(rows) == len(REQUIRED), "missing membership evidence")
    seen = set()
    for r in rows:
        require(set(r) == fields, "unexpected membership evidence fields")
        key = r["route"], r["guard"]
        require(key in REQUIRED and key not in seen, "duplicate or unknown guard")
        seen.add(key)
        for k in (
            "fresh_fixture",
            "authorized_control",
            "route_exercised",
            "denial_observed",
            "pin_unchanged",
            "restart_still_blocked",
        ):
            require(r[k] is True, "missing guard proof")
        require(
            r["sender_delivery_ack"] is False and r["recipient_commit"] is False,
            "unauthorized delivery or acknowledgement",
        )
        for k in ("board_inserts", "wakes"):
            require(type(r[k]) is int and r[k] == 0, "denied operation had side effects")
        require(
            type(r["relay_transport_ack"]) is bool
            and (r["route"] == "relay" or not r["relay_transport_ack"]),
            "wrong ACK route",
        )
        require(
            r["revocation_verified"] is (r["guard"] == "signed_revocation"),
            "signed revocation not verified",
        )
        require(
            r["rollback_guard_triggered"] is (r["guard"] == "clock_rollback"), "missing clock gate"
        )
    return seen == REQUIRED


def pending():
    return {
        "case": "timed-membership-guards",
        "status": "NOT_RUN",
        "routes": list(ROUTES),
        "guards": list(GUARDS),
        "duration_surface": list(DURATIONS),
        "reason": "M2 runtime adapter requires review against the published merge",
        "observed_rows": 0,
    }
