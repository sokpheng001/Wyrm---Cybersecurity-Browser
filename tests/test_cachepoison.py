#------------------------------------------------------------------------------
# Wyrm — tests/test_cachepoison.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
#------------------------------------------------------------------------------
"""Tests for the web cache poisoning proof logic (wyrm/security/cachepoison.py)."""
from wyrm.security import cachepoison as cp


def test_canary_is_unique_hostlike_marker():
    c = cp.canary("ab12")
    assert c == "wyrmab12cache.example"
    assert cp.canary("x") != cp.canary("y")


def test_header_value_shapes_per_header():
    assert cp.header_value("X-Forwarded-Host", "m") == "m"
    assert cp.header_value("X-Host", "m") == "m"
    assert cp.header_value("X-Original-URL", "m") == "/m"
    assert cp.header_value("X-Rewrite-URL", "m") == "/m"
    assert cp.header_value("Forwarded", "m") == "host=m"


def test_cache_buster_appends_to_empty_query():
    assert cp.cache_buster("https://t.example/page", "tok") == "https://t.example/page?cb=tok"


def test_cache_buster_appends_to_existing_query():
    out = cp.cache_buster("https://t.example/page?a=1", "tok")
    assert out == "https://t.example/page?a=1&cb=tok"


def test_cache_buster_supplies_root_path():
    assert cp.cache_buster("https://t.example", "tok") == "https://t.example/?cb=tok"


def test_cache_buster_keeps_each_token_distinct():
    a = cp.cache_buster("https://t.example/p", "one")
    b = cp.cache_buster("https://t.example/p", "two")
    assert a != b


def test_is_cacheable_public():
    assert cp.is_cacheable({"Cache-Control": "public, max-age=60"})


def test_is_cacheable_max_age_only():
    assert cp.is_cacheable({"cache-control": "max-age=120"})


def test_is_cacheable_age_header():
    assert cp.is_cacheable({"Age": "7"})


def test_is_cacheable_cdn_markers():
    assert cp.is_cacheable({"X-Cache": "HIT"})
    assert cp.is_cacheable({"CF-Cache-Status": "HIT"})
    assert cp.is_cacheable({"X-Served-By": "cache-abc"})


def test_not_cacheable_no_store_wins():
    assert not cp.is_cacheable({"Cache-Control": "public, no-store"})
    assert not cp.is_cacheable({"Cache-Control": "private, max-age=60"})


def test_not_cacheable_max_age_zero():
    assert not cp.is_cacheable({"Cache-Control": "max-age=0"})


def test_not_cacheable_empty():
    assert not cp.is_cacheable({})
    assert not cp.is_cacheable(None)


def test_cache_state_hit_miss_unknown():
    assert cp.cache_state({"X-Cache": "HIT from edge"}) == "hit"
    assert cp.cache_state({"CF-Cache-Status": "MISS"}) == "miss"
    assert cp.cache_state({"Age": "5"}) == "hit"
    assert cp.cache_state({"Age": "0"}) == "unknown"
    assert cp.cache_state({}) == "unknown"


def test_reflected_in_body_and_headers():
    mark = "wyrmXcache.example"
    assert cp.reflected({"text": f"<a href=//{mark}/x>", "headers": {}}, mark)
    assert cp.reflected({"text": "", "headers": {"Location": f"https://{mark}/"}}, mark)
    assert not cp.reflected({"text": "clean", "headers": {"X": "y"}}, mark)
    assert not cp.reflected({}, mark)


def test_verdict_confirmed_when_victim_sees_canary():
    mark = cp.canary("tok")
    poison = {"text": f"link //{mark}", "headers": {"Cache-Control": "public, max-age=60"}}
    victim = {"text": f"link //{mark}", "headers": {"Age": "3"}}
    v = cp.verdict(poison, victim, mark)
    assert v["confirmed"] is True
    assert v["reflected"] and v["served"] and v["cacheable"]


def test_verdict_reflection_only_not_cacheable():
    mark = cp.canary("tok")
    poison = {"text": f"//{mark}", "headers": {"Cache-Control": "no-store"}}
    victim = {"text": "clean", "headers": {}}
    v = cp.verdict(poison, victim, mark)
    assert v["confirmed"] is False
    assert v["reflected"] is True
    assert v["cacheable"] is False


def test_verdict_cacheable_but_not_served():
    mark = cp.canary("tok")
    poison = {"text": f"//{mark}", "headers": {"Cache-Control": "public, max-age=60"}}
    victim = {"text": "clean copy", "headers": {"Age": "2"}}
    v = cp.verdict(poison, victim, mark)
    assert v["confirmed"] is False
    assert v["reflected"] is True
    assert v["cacheable"] is True
    assert v["served"] is False


def test_verdict_not_reflected_at_all():
    mark = cp.canary("tok")
    poison = {"text": "no marker here", "headers": {"Cache-Control": "public"}}
    victim = {"text": "no marker", "headers": {}}
    v = cp.verdict(poison, victim, mark)
    assert v["confirmed"] is False
    assert v["reflected"] is False


def test_unkeyed_headers_cover_common_vectors():
    for h in ("X-Forwarded-Host", "X-Forwarded-Scheme", "X-Original-URL", "Forwarded"):
        assert h in cp.UNKEYED_HEADERS
