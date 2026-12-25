#------------------------------------------------------------------------------
# Wyrm — wyrm/security/spray.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Lockout-aware password spraying against an engagement's own login.

Spraying tries ONE password across MANY accounts per round (then the next password), the opposite of brute-
forcing one account — so no single account accrues attempts quickly. The point of this module is to keep it
**lockout-safe**: given the target's lockout policy (N failures within a window locks the account), it plans a
schedule that never lets any account reach that threshold — at most ``max_attempts - margin`` rounds per window,
then a full-window pause so the counter ages out — and it classifies each response (success / failure / lockout)
so the run halts the instant a lockout signature appears.

Pure and fully unit-tested: the schedule maths and the response classification. The panel sends the requests,
scope-gated and behind an explicit authorization tick; this module sends nothing.
"""
from __future__ import annotations

import math

# A failed login usually says so — used to tell a failure apart from a success against a baseline.
FAIL_MARKERS = ("invalid", "incorrect", "failed", "wrong password", "not recognized", "try again",
                "bad credentials", "authentication failed", "username or password")
# A lockout / throttle response — the run must stop the moment one appears.
LOCKOUT_MARKERS = ("locked", "too many", "temporarily disabled", "exceeded", "try again later", "blocked",
                   "account is locked", "maximum attempts", "rate limit")


def is_lockout(status: int, body: str) -> bool:
    """True when a response looks like an account lockout or throttle (so spraying must stop)."""
    if status in (423, 429):
        return True
    low = (body or "").lower()
    return any(m in low for m in LOCKOUT_MARKERS)


def plan(num_users: int, num_passwords: int, max_attempts: int = 0, lockout_window_s: int = 0,
         margin: int = 1) -> dict:
    """A lockout-safe spray schedule. One *round* = one password tried once against every user, so each account
    gains one failed attempt per round. To stay under a policy of ``max_attempts`` failures per
    ``lockout_window_s``, at most ``allowed = max_attempts - margin`` rounds run per window, then a full-window
    pause lets the oldest attempts age out. ``max_attempts<=0`` means "no known lockout policy" — no throttling.

    Returns the batch/timing summary (and ``safe``: False when the policy is too tight to spray even once while
    keeping the safety margin)."""
    num_users = max(0, int(num_users))
    num_passwords = max(0, int(num_passwords))
    if max_attempts and max_attempts > 0:
        allowed = max(1, max_attempts - margin)
        safe = max_attempts > margin
    else:
        allowed = max(1, num_passwords)   # no policy -> everything in one batch
        safe = True
    batches = math.ceil(num_passwords / allowed) if num_passwords else 0
    pauses = max(0, batches - 1)
    return {
        "allowed_per_window": allowed,
        "rounds": num_passwords,
        "batches": batches,
        "pause_s": lockout_window_s if (max_attempts and max_attempts > 0) else 0,
        "pauses": pauses,
        "total_attempts": num_users * num_passwords,
        "est_duration_s": pauses * (lockout_window_s if (max_attempts and max_attempts > 0) else 0),
        "safe": safe,
    }


def attempt_order(usernames, passwords) -> list[dict]:
    """The spray order: password-major (each password against all users before the next password), with a
    1-based ``round`` per password. Spraying this way keeps each account's attempts maximally spread in time."""
    out = []
    for r, pw in enumerate(passwords, start=1):
        for user in usernames:
            out.append({"round": r, "user": user, "password": pw})
    return out


def pause_after_round(round_1based: int, allowed: int, total_rounds: int) -> bool:
    """True when the schedule must pause a full lockout window after this round (every `allowed` rounds, except
    after the very last one)."""
    if allowed <= 0 or round_1based >= total_rounds:
        return False
    return round_1based % allowed == 0


def classify(resp: dict, baseline: dict) -> str:
    """Classify a login response against a known-FAILURE `baseline` (a deliberate wrong-password request):
    returns ``"lockout"``, ``"success"``, ``"failure"`` or ``"unknown"``. `resp`/`baseline` are dicts with
    ``status``, ``length``, ``location`` and ``body``."""
    status = int(resp.get("status") or 0)
    body = resp.get("body") or ""
    if is_lockout(status, body):
        return "lockout"
    low = body.lower()
    if any(m in low for m in FAIL_MARKERS):
        return "failure"
    loc = (resp.get("location") or "").lower()
    if status in (301, 302, 303, 307, 308) and loc and not any(k in loc for k in ("login", "signin", "error", "fail")):
        return "success"                      # redirected away from the login form
    base_status = int(baseline.get("status") or 0)
    base_len = int(baseline.get("length") or 0)
    length = int(resp.get("length") or 0)
    # For a 200, a page markedly different from the failure page is a likely success. Redirects are NOT judged by
    # length here (their bodies are empty regardless) — a redirect is only a success via the location check above,
    # so a 302 back to the login form falls through to failure.
    if base_len and status == 200 and abs(length - base_len) > max(40, base_len * 0.2):
        return "success"
    if status == 200 and base_status and base_status != 200:
        return "success"                      # failure baseline wasn't a 200 but this is
    return "failure" if base_len else "unknown"
