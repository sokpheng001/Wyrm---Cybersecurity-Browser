#------------------------------------------------------------------------------
# Wyrm — tests/test_fuzzer_capture.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""The fuzzer records, per result, the exact request it sent and the response it got (status, headers, body),
so the Intruder can show them inline and a finding can carry the proof-of-concept request+response."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security import fuzzer


class _FakeResp:
    def __init__(self, body):
        self.status_code = 200
        self.content = body.encode()
        self.text = body
        self.headers = {"Content-Type": "text/html", "Server": "nginx"}


def _patch_session(monkeypatch, body="<html>ok</html>"):
    def fake_request(self, method, url, **kw):
        return _FakeResp(body)
    monkeypatch.setattr(fuzzer.requests.Session, "request", fake_request)


def test_result_carries_request_and_response(monkeypatch):
    _patch_session(monkeypatch)
    got = []
    fuzzer.run("GET", "https://sub.example.com/s?q=§FUZZ§", "X-Test: §FUZZ§", "", ["abc"],
               in_scope=lambda h: True, rate_per_sec=20, max_requests=5,
               on_result=got.append, should_stop=lambda: False)
    assert len(got) == 1
    r = got[0]
    # the concrete request that was sent
    assert r["sent_method"] == "GET"
    assert r["sent_url"] == "https://sub.example.com/s?q=abc"
    assert r["sent_headers"]["X-Test"] == "abc"
    # the response
    assert r["status"] == 200
    assert r["resp_headers"]["Server"] == "nginx"
    assert r["body"] == "<html>ok</html>"
    assert r["truncated"] is False


def test_large_body_is_capped_and_flagged(monkeypatch):
    big = "A" * (fuzzer.RESP_BODY_CAP + 100)
    _patch_session(monkeypatch, body=big)
    got = []
    fuzzer.run("GET", "https://sub.example.com/?q=§FUZZ§", "", "", ["x"],
               in_scope=lambda h: True, rate_per_sec=20, max_requests=1,
               on_result=got.append, should_stop=lambda: False)
    r = got[0]
    assert len(r["body"]) == fuzzer.RESP_BODY_CAP
    assert r["truncated"] is True
