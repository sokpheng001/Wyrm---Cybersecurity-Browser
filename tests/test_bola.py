#------------------------------------------------------------------------------
# Wyrm — tests/test_bola.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""IDOR/BOLA helpers: object-id sweep generation and the owner-vs-other-session access comparison."""
import sys

from wyrm.security import bola


def test_id_kind():
    assert bola.id_kind("123") == "int"
    assert bola.id_kind("550e8400-e29b-41d4-a716-446655440000") == "uuid"
    assert bola.id_kind("abc-slug") == "other"


def test_id_variants_numeric_keeps_padding_and_excludes_self():
    v = bola.id_variants("100", span=2)
    assert "100" not in v
    assert set(v) == {"98", "99", "101", "102"}
    padded = bola.id_variants("0007", span=1)
    assert padded == ["0006", "0008"]          # leading zeros preserved


def test_id_variants_uuid_includes_zero_and_valid_randoms():
    v = bola.id_variants("550e8400-e29b-41d4-a716-446655440000", uuid_count=4)
    assert "00000000-0000-0000-0000-000000000000" in v
    assert len(v) == 5                         # zero + 4 random
    for u in v:
        assert bola.id_kind(u) == "uuid"


def test_id_variants_other_is_empty():
    assert bola.id_variants("not-an-id-slug") == []


def test_same_object_only_for_matching_2xx():
    a = {"status": 200, "text": "x" * 500}
    assert bola.same_object(a, {"status": 200, "text": "x" * 505}) is True   # ~same object
    assert bola.same_object(a, {"status": 200, "text": "x" * 50}) is False   # very different body
    assert bola.same_object(a, {"status": 403, "text": "x" * 500}) is False  # denied
    assert bola.same_object(a, {"status": 404, "text": ""}) is False


def test_broken_access_flags_only_improper_roles():
    owner = {"status": 200, "text": '{"id":42,"ssn":"***","balance":1000}'}
    roles = {
        "anon": {"status": 401, "text": "login required"},        # correctly denied
        "other_user": {"status": 200, "text": '{"id":42,"ssn":"***","balance":1000}'},  # BOLA!
        "lowpriv": {"status": 403, "text": "forbidden"},          # correctly denied
    }
    assert bola.broken_access(owner, roles) == ["other_user"]


def test_idor_hits_filters_same_object_and_errors():
    baseline = {"status": 200, "text": "my own record " * 10}
    probes = {
        "101": {"status": 200, "text": "someone else's record entirely, different length here"},  # IDOR
        "102": {"status": 404, "text": "not found"},                 # no object
        "103": {"status": 200, "text": "my own record " * 10},       # same as baseline -> not a leak
    }
    assert bola.idor_hits(baseline, probes) == ["101"]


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
