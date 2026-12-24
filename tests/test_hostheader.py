#------------------------------------------------------------------------------
# Wyrm — tests/test_hostheader.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
#------------------------------------------------------------------------------
"""Tests for the host-header injection sink-proof logic (wyrm/security/hostheader.py)."""
from wyrm.security import hostheader as hh


def test_canary_unique_hostlike():
    assert hh.canary("ab") == "wyrmabhost.example"
    assert hh.canary("x") != hh.canary("y")


def test_host_headers_cover_common_vectors():
    for h in ("Host", "X-Forwarded-Host", "X-Forwarded-Server", "Forwarded"):
        assert h in hh.HOST_HEADERS


def test_find_sinks_location_redirect():
    mark = hh.canary("t")
    resp = {"status": 302, "headers": {"Location": f"https://{mark}/reset"}, "text": ""}
    sinks = hh.find_sinks(resp, mark)
    assert any(s["kind"] == "redirect" for s in sinks)


def test_find_sinks_set_cookie():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {"Set-Cookie": f"sess=1; domain={mark}"}, "text": ""}
    sinks = hh.find_sinks(resp, mark)
    assert any(s["kind"] == "set-cookie" for s in sinks)


def test_find_sinks_body_absolute_link_is_body_link():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {}, "text": f"<a href='https://{mark}/reset?token=abc'>reset</a>"}
    sinks = hh.find_sinks(resp, mark)
    assert any(s["kind"] == "body-link" for s in sinks)


def test_find_sinks_body_plain_text_is_body():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {}, "text": f"your host is {mark} today"}
    sinks = hh.find_sinks(resp, mark)
    kinds = {s["kind"] for s in sinks}
    assert "body" in kinds and "body-link" not in kinds


def test_find_sinks_other_header():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {"X-Backend": f"{mark}:8080"}, "text": ""}
    sinks = hh.find_sinks(resp, mark)
    assert any(s["kind"] == "header" and s["where"] == "x-backend" for s in sinks)


def test_find_sinks_none_when_absent():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {"Location": "https://real.example/"}, "text": "nothing here"}
    assert hh.find_sinks(resp, mark) == []


def test_verdict_ranks_redirect_above_body():
    mark = hh.canary("t")
    resp = {"status": 302, "headers": {"Location": f"https://{mark}/x"},
            "text": f"link {mark}"}
    v = hh.verdict(resp, mark, "X-Forwarded-Host")
    assert v["vulnerable"] is True
    assert v["worst"] == "redirect"
    assert v["severity"] == 3
    assert v["header"] == "X-Forwarded-Host"


def test_verdict_not_vulnerable():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {}, "text": "clean"}
    v = hh.verdict(resp, mark, "Host")
    assert v["vulnerable"] is False
    assert v["severity"] == 0
    assert v["sinks"] == []


def test_verdict_body_link_severity_two():
    mark = hh.canary("t")
    resp = {"status": 200, "headers": {}, "text": f"reset at //{mark}/r"}
    v = hh.verdict(resp, mark, "Host")
    assert v["worst"] == "body-link"
    assert v["severity"] == 2


def test_send_is_shared_with_cache_tools():
    from wyrm.security import cachepoison as cp
    assert hh.send is cp.send
