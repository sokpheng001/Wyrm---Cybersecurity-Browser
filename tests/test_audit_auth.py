#------------------------------------------------------------------------------
# Wyrm — tests/test_audit_auth.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Auth-aware scanning: the Audit panel carries the browser's in-scope session into probe/spider requests, and
only ever back to the same host, so a scan reaches logged-in pages without ever leaking a cookie cross-origin."""
import sys
import types

from wyrm.panels.audit import AuditTab


def test_merge_auth_adds_session_for_same_host():
    amap = {"app.test": {"cookie": "sid=abc", "authorization": "Bearer t"}}
    h = AuditTab._merge_auth("https://app.test/admin", {"User-Agent": "x"}, amap)
    assert h["cookie"] == "sid=abc"
    assert h["authorization"] == "Bearer t"
    assert h["User-Agent"] == "x"          # original header kept


def test_merge_auth_never_overrides_existing_cookie():
    amap = {"app.test": {"cookie": "sid=abc", "authorization": "Bearer t"}}
    h = AuditTab._merge_auth("https://app.test/x", {"Cookie": "mine=1"}, amap)
    assert h["Cookie"] == "mine=1"         # request's own cookie untouched
    assert "cookie" not in h               # no duplicate lower-case key added
    assert h["authorization"] == "Bearer t"  # a missing one is still filled


def test_merge_auth_does_not_cross_hosts():
    amap = {"app.test": {"cookie": "sid=abc"}}
    h = AuditTab._merge_auth("https://evil.test/x", {"User-Agent": "x"}, amap)
    assert "cookie" not in {k.lower() for k in h}   # session never sent to another host


def test_session_auth_collects_inscope_latest_only():
    from wyrm.security import mitm

    class FakeEng:
        scope = ["app.test"]
        def in_scope(self, host):
            return host == "app.test"

    fake = types.SimpleNamespace(win=types.SimpleNamespace(engagement=FakeEng()),
                                 _AUTH_HEADERS=AuditTab._AUTH_HEADERS)

    class FakeActive:
        flows = [
            {"host": "app.test", "req_headers": [("Cookie", "sid=old")]},
            {"host": "other.test", "req_headers": [("Cookie", "leak=1")]},   # out of scope
            {"host": "app.test", "req_headers": [("Cookie", "sid=new"), ("Authorization", "Bearer z")]},
        ]

    old = mitm.ACTIVE
    mitm.ACTIVE = FakeActive()
    try:
        auth = AuditTab._session_auth(fake)
    finally:
        mitm.ACTIVE = old

    assert auth["app.test"]["cookie"] == "sid=new"          # freshest flow wins
    assert auth["app.test"]["authorization"] == "Bearer z"
    assert "other.test" not in auth                         # out-of-scope host dropped


def test_session_auth_empty_without_scope():
    from wyrm.security import mitm

    class FakeEng:
        scope = []
        def in_scope(self, host):
            return True

    fake = types.SimpleNamespace(win=types.SimpleNamespace(engagement=FakeEng()),
                                 _AUTH_HEADERS=AuditTab._AUTH_HEADERS)
    old = mitm.ACTIVE
    mitm.ACTIVE = types.SimpleNamespace(flows=[{"host": "app.test", "req_headers": [("Cookie", "s=1")]}])
    try:
        assert AuditTab._session_auth(fake) == {}           # no scope set -> carry nothing
    finally:
        mitm.ACTIVE = old


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except Exception:
            failed += 1
            print(f"FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
