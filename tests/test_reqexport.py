#------------------------------------------------------------------------------
# Wyrm — tests/test_reqexport.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Export one request to cURL / Python / fetch / PowerShell, and parse a raw HTTP request."""
import json

import pytest

from wyrm.security import reqexport

REQ = {"method": "POST", "url": "https://api.test/login",
       "headers": {"Content-Type": "application/json", "X-Api": "k", "Content-Length": "13", "Host": "api.test"},
       "body": '{"u":"a\'b"}'}


def test_parse_raw_builds_url_from_host():
    req = reqexport.parse_raw("POST /login HTTP/1.1\nHost: api.test\nX-Api: k\n\n{\"u\":1}")
    assert req["method"] == "POST"
    assert req["url"] == "https://api.test/login"
    assert req["headers"]["X-Api"] == "k"
    assert req["body"] == '{"u":1}'


def test_parse_raw_absolute_url_wins_and_crlf_ok():
    req = reqexport.parse_raw("GET https://x.test/a?b=1 HTTP/1.1\r\nHost: ignored\r\n\r\n")
    assert req["url"] == "https://x.test/a?b=1"


def test_parse_raw_needs_a_request_line():
    with pytest.raises(ValueError):
        reqexport.parse_raw("garbage")


def test_node_axios_export():
    out = reqexport.to_code(REQ, "Node.js (axios)")
    assert "require('axios')" in out
    assert 'method: "POST"' in out
    assert 'url: "https://api.test/login"' in out
    assert '"X-Api": "k"' in out
    assert "data: " in out
    assert "Content-Length" not in out   # body present; computed headers dropped
    # body is a valid JS/JSON string literal
    assert json.loads(out.split("data: ", 1)[1].split(",\n", 1)[0]) == REQ["body"]


def test_go_nethttp_export():
    out = reqexport.to_code(REQ, "Go (net/http)")
    assert out.startswith("package main")
    assert '"net/http"' in out
    assert '"strings"' in out          # body present → strings imported
    assert 'http.NewRequest("POST", "https://api.test/login", body)' in out
    assert 'req.Header.Set("X-Api", "k")' in out
    assert "Content-Length" not in out
    assert "Host:" not in out   # computed headers dropped


def test_go_export_no_body_uses_nil_and_no_strings():
    req = {"method": "GET", "url": "https://x.test/a", "headers": {"X-A": "1"}, "body": ""}
    out = reqexport.to_code(req, "Go (net/http)")
    assert 'http.NewRequest("GET", "https://x.test/a", nil)' in out
    assert '"strings"' not in out                              # no body → strings not imported


def test_rust_reqwest_export():
    out = reqexport.to_code(REQ, "Rust (reqwest)")
    assert "reqwest::blocking::Client::new()" in out
    assert '.request("POST".parse()?, "https://api.test/login")' in out
    assert '.header("X-Api", "k")' in out
    assert ".body(" in out
    assert "Content-Length" not in out      # body present; computed headers dropped
    assert "resp.status()" in out
    assert "resp.text()?" in out


def test_rust_export_no_body_omits_body_call():
    req = {"method": "GET", "url": "https://x.test/a", "headers": {"X-A": "1"}, "body": ""}
    out = reqexport.to_code(req, "Rust (reqwest)")
    assert ".body(" not in out                                  # no body → no .body() call


def test_new_langs_registered():
    assert "Node.js (axios)" in reqexport.LANGS
    assert "Go (net/http)" in reqexport.LANGS
    assert "Rust (reqwest)" in reqexport.LANGS
    assert "PHP (cURL)" in reqexport.LANGS
    assert "HTTPie" in reqexport.LANGS


def test_php_curl_export():
    out = reqexport.to_code(REQ, "PHP (cURL)")
    assert out.startswith("<?php")
    assert "$ch = curl_init('https://api.test/login');" in out
    assert "CURLOPT_CUSTOMREQUEST, 'POST'" in out
    assert "'Content-Type: application/json'," in out
    assert "CURLOPT_POSTFIELDS," in out
    # the single quote inside the body is backslash-escaped for a PHP single-quoted string
    assert "{\"u\":\"a\\'b\"}" in out
    assert "Content-Length" not in out
    assert "Host:" not in out   # client-computed headers dropped


def test_php_export_omits_body_for_get():
    req = {"method": "GET", "url": "https://x.test/a", "headers": {"X-A": "1"}, "body": ""}
    out = reqexport.to_code(req, "PHP (cURL)")
    assert "CURLOPT_POSTFIELDS" not in out


def test_httpie_export():
    out = reqexport.to_code(REQ, "HTTPie")
    assert out.startswith("http POST 'https://api.test/login'")
    assert "'Content-Type:application/json'" in out      # HTTPie Name:Value header syntax
    assert "--raw" in out
    assert "Content-Length" not in out
    assert "Host:" not in out


def test_curl_and_skip_computed_headers():
    out = reqexport.to_code(REQ, "cURL")
    assert out.startswith("curl -i -X POST")
    assert "'X-Api: k'" in out
    assert "Content-Length" not in out
    assert "Host:" not in out   # client-computed headers are dropped


def test_python_is_valid_and_quotes_body():
    out = reqexport.to_code(REQ, "Python (requests)")
    assert "import requests" in out
    assert json.dumps(REQ["body"]) in out    # body is a proper Python string literal (quote inside is escaped)
    compile(out, "<gen>", "exec")            # generated Python at least parses


def test_fetch_includes_body_only_for_methods_that_take_one():
    assert "body:" in reqexport.to_code(REQ, "JavaScript (fetch)")
    get = {**REQ, "method": "GET", "body": ""}
    assert "body:" not in reqexport.to_code(get, "JavaScript (fetch)")


def test_powershell_escapes_quotes_and_splits_content_type():
    out = reqexport.to_code(REQ, "PowerShell")
    assert "-ContentType 'application/json'" in out
    assert "''" in out          # the single quote in the body is doubled, not left raw
    assert "Invoke-WebRequest" in out


def test_raw_http_request_line_host_and_length():
    out = reqexport.to_code(REQ, "HTTP (raw)")
    assert out.startswith("POST /login HTTP/1.1\r\n")
    assert "Host: api.test\r\n" in out                 # kept, unlike the scripting exports
    assert f"Content-Length: {len(REQ['body'].encode())}\r\n" in out   # recomputed to match the body
    assert out.endswith("\r\n\r\n" + REQ["body"])
    assert out.count("Content-Length:") == 1           # the stale '13' header is dropped, not duplicated


def test_raw_http_adds_host_from_url_and_keeps_query():
    req = {"method": "GET", "url": "https://x.test:8443/a?b=1&c=2", "headers": {}, "body": ""}
    out = reqexport.to_code(req, "HTTP (raw)")
    assert out.startswith("GET /a?b=1&c=2 HTTP/1.1\r\n")
    assert "Host: x.test:8443\r\n" in out              # derived from the URL when absent from headers


def test_raw_http_round_trips_through_parse_raw():
    out = reqexport.to_code(REQ, "HTTP (raw)")
    back = reqexport.parse_raw(out)
    assert back["method"] == "POST"
    assert back["url"] == "https://api.test/login"
    assert back["body"] == REQ["body"]


def test_parse_curl_devtools_style_post():
    cmd = (
        "curl 'https://api.test/login' \\\n"
        "  -X POST \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -H 'X-Api: k' \\\n"
        "  --data-raw '{\"u\":\"a\"}'"
    )
    req = reqexport.parse_curl(cmd)
    assert req["method"] == "POST"
    assert req["url"] == "https://api.test/login"
    assert req["headers"]["Content-Type"] == "application/json"
    assert req["headers"]["X-Api"] == "k"
    assert req["body"] == '{"u":"a"}'


def test_parse_curl_infers_post_and_default_content_type_from_data():
    req = reqexport.parse_curl("curl https://x.test/a -d 'a=1&b=2'")
    assert req["method"] == "POST"                                  # -d with no -X implies POST
    assert req["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert req["body"] == "a=1&b=2"


def test_parse_curl_plain_get_and_basic_auth_and_cookie():
    req = reqexport.parse_curl("curl https://x.test/ -u admin:pw -b 'sid=1' -A 'Scanner/1.0'")
    assert req["method"] == "GET"
    assert req["headers"]["Authorization"].startswith("Basic ")
    assert req["headers"]["Cookie"] == "sid=1"
    assert req["headers"]["User-Agent"] == "Scanner/1.0"


def test_parse_curl_needs_a_url():
    import pytest as _pytest
    with _pytest.raises(ValueError):
        reqexport.parse_curl("curl -X POST -H 'A: b'")


def test_unknown_language_raises():
    with pytest.raises(ValueError):
        reqexport.to_code(REQ, "COBOL")
