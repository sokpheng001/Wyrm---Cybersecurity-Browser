#------------------------------------------------------------------------------
# Wyrm — tests/test_repeater_request.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""The Burp-style raw Repeater request: the method + URL live on line 1 of the request editor, headers follow.
split_request / compose_request are pure, so the parsing round-trips without a GUI."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.panels.tools import compose_request, split_request


def test_method_and_url_on_first_line():
    m, u, h = split_request("POST https://api.example.com/login\nContent-Type: application/json")
    assert m == "POST"
    assert u == "https://api.example.com/login"
    assert h == "Content-Type: application/json"


def test_bare_url_defaults_to_get():
    m, u, h = split_request("https://example.com/path")
    assert (m, u, h) == ("GET", "https://example.com/path", "")


def test_lowercase_method_is_normalised():
    m, u, _ = split_request("get https://example.com/")
    assert m == "GET" and u == "https://example.com/"


def test_a_url_that_is_not_a_method_is_not_eaten():
    # first token isn't an HTTP method -> whole line is the URL, method defaults to GET
    m, u, h = split_request("https://example.com/a b\nX: 1")
    assert m == "GET" and u == "https://example.com/a b" and h == "X: 1"


def test_multiple_header_lines_preserved():
    _, _, h = split_request("GET https://x/\nA: 1\nB: 2\nC: 3")
    assert h == "A: 1\nB: 2\nC: 3"


def test_round_trips():
    for method, url, headers in [
        ("POST", "https://x/login", "Content-Type: application/json\nAuthorization: Bearer z"),
        ("GET", "https://x/", ""),
        ("GET", "", ""),
    ]:
        assert split_request(compose_request(method, url, headers)) == (method, url, headers)


def test_compose_empty_method_defaults_to_get():
    assert compose_request("", "https://x/", "") == "GET https://x/"


def test_intruder_marks_survive_in_url_and_headers():
    # Intruder shares this parser; its §…§ payload positions must come through untouched.
    m, u, h = split_request("POST https://t/search?q=§FUZZ§\nX-Api-Key: §KEY§")
    assert m == "POST"
    assert u == "https://t/search?q=§FUZZ§"
    assert h == "X-Api-Key: §KEY§"


def test_importable_from_common():
    # The functions live in common.py and are re-exported from tools; both import paths resolve to one object.
    from wyrm.panels.common import compose_request as cc, split_request as sc
    assert sc is split_request and cc is compose_request
