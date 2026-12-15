#------------------------------------------------------------------------------
# Wyrm — tests/test_traffic_body.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""Traffic request-body enrichment: Chromium's interceptor can't see request bodies, so a Traffic row's body is
filled in from the intercepting proxy's flows (trusted) or, with no proxy, from the in-page fetch/XHR capture
(page-reported). This is what lets a plain POST's JSON reach Repeater the Burp way. match_body is pure."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.panels.traffic import match_body


POST = "POST"
URL = "https://api.example.com/login"


def test_body_from_in_page_capture_without_proxy():
    captures = [{"method": POST, "url": URL, "headers": {"Content-Type": "application/json"},
                 "req": '{"u":"admin","p":"x"}'}]
    headers, body, source = match_body(POST, URL, flows=[], captures=captures)
    assert body == '{"u":"admin","p":"x"}'
    assert source == "page"
    assert headers["Content-Type"] == "application/json"


def test_proxy_flow_is_preferred_and_trusted():
    flows = [{"method": POST, "url": URL, "req_headers": [("Content-Type", "application/json")],
              "req_body": b'{"from":"proxy"}'}]
    captures = [{"method": POST, "url": URL, "req": '{"from":"page"}'}]
    headers, body, source = match_body(POST, URL, flows=flows, captures=captures)
    assert body == '{"from":"proxy"}'          # the trusted MITM body wins over the page-reported one
    assert source == "proxy"


def test_most_recent_match_wins():
    captures = [{"method": POST, "url": URL, "req": "old"},
                {"method": POST, "url": URL, "req": "new"}]
    _, body, _ = match_body(POST, URL, flows=[], captures=captures)
    assert body == "new"


def test_no_match_returns_empty():
    captures = [{"method": "GET", "url": URL, "req": ""},
                {"method": POST, "url": "https://other/", "req": "x"}]
    headers, body, source = match_body(POST, URL, flows=[], captures=captures)
    assert (headers, body, source) == ({}, "", "")


def test_falls_back_to_capture_when_proxy_has_no_matching_flow():
    flows = [{"method": POST, "url": "https://other/", "req_body": b"nope"}]
    captures = [{"method": POST, "url": URL, "req": '{"ok":1}'}]
    _, body, source = match_body(POST, URL, flows=flows, captures=captures)
    assert body == '{"ok":1}' and source == "page"
