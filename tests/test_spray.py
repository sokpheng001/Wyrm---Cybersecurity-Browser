#------------------------------------------------------------------------------
# Wyrm — tests/test_spray.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Lockout-aware password spraying: safe schedule maths and response classification."""
import sys

from wyrm.security import spray


def test_plan_keeps_under_lockout_threshold():
    # policy: 5 failures / 900s locks. margin 1 -> at most 4 rounds per window.
    p = spray.plan(num_users=50, num_passwords=10, max_attempts=5, lockout_window_s=900)
    assert p["allowed_per_window"] == 4
    assert p["batches"] == 3                 # ceil(10/4)
    assert p["pauses"] == 2 and p["pause_s"] == 900
    assert p["total_attempts"] == 500
    assert p["est_duration_s"] == 2 * 900
    assert p["safe"] is True


def test_plan_no_policy_runs_in_one_batch():
    p = spray.plan(num_users=20, num_passwords=6, max_attempts=0)
    assert p["batches"] == 1 and p["pauses"] == 0 and p["pause_s"] == 0
    assert p["allowed_per_window"] == 6 and p["safe"] is True


def test_plan_flags_too_tight_policy():
    # lockout at 1 failure -> can't keep a margin; still produces a plan but safe=False
    p = spray.plan(num_users=10, num_passwords=3, max_attempts=1, lockout_window_s=600)
    assert p["safe"] is False and p["allowed_per_window"] == 1


def test_attempt_order_is_password_major():
    order = spray.attempt_order(["a", "b"], ["pw1", "pw2"])
    assert [(o["round"], o["user"], o["password"]) for o in order] == [
        (1, "a", "pw1"), (1, "b", "pw1"), (2, "a", "pw2"), (2, "b", "pw2")]


def test_pause_after_round():
    # allowed 4, 10 rounds -> pause after round 4 and 8, not after 10
    assert spray.pause_after_round(4, 4, 10) is True
    assert spray.pause_after_round(8, 4, 10) is True
    assert spray.pause_after_round(10, 4, 10) is False
    assert spray.pause_after_round(3, 4, 10) is False


def test_is_lockout():
    assert spray.is_lockout(429, "") and spray.is_lockout(423, "")
    assert spray.is_lockout(200, "Your account is locked for 30 minutes")
    assert not spray.is_lockout(200, "Invalid username or password")


def test_classify_success_failure_lockout():
    base = {"status": 200, "length": 1000, "location": "", "body": "Invalid username or password"}
    # failure: looks like the baseline, carries a fail marker
    assert spray.classify({"status": 200, "length": 1010, "body": "Invalid username or password"}, base) == "failure"
    # success: redirect away from login
    assert spray.classify({"status": 302, "length": 0, "location": "/dashboard", "body": ""}, base) == "success"
    # success: markedly different length, no fail marker
    assert spray.classify({"status": 200, "length": 4000, "body": "Welcome back, admin"}, base) == "success"
    # lockout: stops the run
    assert spray.classify({"status": 429, "length": 0, "body": "Too many attempts"}, base) == "lockout"
    # redirect back to login is NOT success
    assert spray.classify({"status": 302, "length": 0, "location": "/login?error=1", "body": ""}, base) == "failure"


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn(); print(f"PASS {fn.__name__}")
        except Exception:
            failed += 1; print(f"FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
