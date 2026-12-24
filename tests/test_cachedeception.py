#------------------------------------------------------------------------------
# Wyrm — tests/test_cachedeception.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
#------------------------------------------------------------------------------
"""Tests for the web cache deception proof logic (wyrm/security/cachedeception.py)."""
from wyrm.security import cachedeception as cd


def test_deception_urls_graft_token_into_each_style():
    urls = cd.deception_urls("https://t.example/account", "tok")
    styles = {label for label, _ in urls}
    assert len(urls) == len(cd.DECEPTION_STYLES)
    crafted = {label: u for label, u in urls}
    assert crafted["path /token.css"] == "https://t.example/account/tok.css"
    assert crafted["path /token.js"] == "https://t.example/account/tok.js"
    assert crafted["encoded %2f token.css"] == "https://t.example/account%2ftok.css"
    assert crafted["path param ;token.css"] == "https://t.example/account;tok.css"
    assert crafted["newline %0a token.css"] == "https://t.example/account%0atok.css"


def test_deception_urls_preserve_query_and_handle_trailing_slash():
    urls = dict(cd.deception_urls("https://t.example/account/?v=1", "tok"))
    assert urls["path /token.css"] == "https://t.example/account/tok.css?v=1"


def test_deception_urls_root_path():
    urls = dict(cd.deception_urls("https://t.example", "tok"))
    assert urls["path /token.css"] == "https://t.example/tok.css"


def test_each_token_distinct_key():
    a = dict(cd.deception_urls("https://t.example/account", "one"))["path /token.css"]
    b = dict(cd.deception_urls("https://t.example/account", "two"))["path /token.css"]
    assert a != b


def test_swallowed_true_when_marker_present():
    assert cd.swallowed("baseline", "page with alice@corp here", "alice@corp")


def test_swallowed_true_when_bodies_match_closely():
    body = "x" * 200 + "private account page"
    assert cd.swallowed(body, body, "")


def test_swallowed_false_when_content_differs():
    assert not cd.swallowed("private account page for alice", "404 Not Found - no such file", "alice@corp")


def test_swallowed_false_on_empty_without_marker():
    assert not cd.swallowed("", "", "")


def test_marker_leaked():
    assert cd.marker_leaked("welcome alice@corp", "alice@corp")
    assert not cd.marker_leaked("please log in", "alice@corp")
    assert not cd.marker_leaked("anything", "")


def test_verdict_confirmed_when_anon_sees_marker():
    marker = "alice@corp"
    baseline = {"text": f"account page {marker}", "headers": {}}
    authed = {"text": f"account page {marker}", "headers": {"Cache-Control": "public, max-age=60"}}
    anon = {"text": f"account page {marker}", "headers": {"Age": "4"}}
    v = cd.verdict(baseline, authed, anon, marker)
    assert v["confirmed"] is True
    assert v["swallowed"] and v["leaked"]


def test_verdict_swallowed_cacheable_but_not_leaked():
    marker = "alice@corp"
    baseline = {"text": f"account {marker}", "headers": {}}
    authed = {"text": f"account {marker}", "headers": {"Cache-Control": "public, max-age=60"}}
    anon = {"text": "please log in", "headers": {}}
    v = cd.verdict(baseline, authed, anon, marker)
    assert v["confirmed"] is False
    assert v["swallowed"] is True
    assert v["cacheable"] is True
    assert v["leaked"] is False


def test_verdict_swallowed_not_cacheable():
    marker = "alice@corp"
    baseline = {"text": f"account {marker}", "headers": {}}
    authed = {"text": f"account {marker}", "headers": {"Cache-Control": "no-store"}}
    anon = {"text": "please log in", "headers": {}}
    v = cd.verdict(baseline, authed, anon, marker)
    assert v["confirmed"] is False
    assert v["swallowed"] is True
    assert v["cacheable"] is False


def test_verdict_not_swallowed():
    marker = "alice@corp"
    baseline = {"text": f"account page {marker}", "headers": {}}
    authed = {"text": "404 Not Found", "headers": {"Cache-Control": "public"}}
    anon = {"text": "404 Not Found", "headers": {}}
    v = cd.verdict(baseline, authed, anon, marker)
    assert v["confirmed"] is False
    assert v["swallowed"] is False


def test_reexports_match_cachepoison():
    from wyrm.security import cachepoison as cp
    assert cd.is_cacheable is cp.is_cacheable
    assert cd.cache_state is cp.cache_state
    assert cd.send is cp.send
