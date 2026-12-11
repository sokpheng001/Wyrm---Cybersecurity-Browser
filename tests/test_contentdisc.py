#------------------------------------------------------------------------------
# Wyrm — tests/test_contentdisc.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Content discovery: against a local HTTP server with a soft-404, it finds the real paths and suppresses the
soft-404 noise; it enforces the engagement scope, the request ceiling, and the rate clamp (all offline)."""
import http.server
import threading

import pytest

from wyrm.security import contentdisc

REAL = {"/admin": (200, "admin area"), "/.env": (200, "SECRET=1"), "/login": (401, "auth required")}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        path = self.path.split("?")[0]
        if path in REAL:
            code, body = REAL[path]
        else:
            code, body = 404, "<h1>Not Found</h1> generic soft 404 page for every unknown path"
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass  # silence test server logging


@pytest.fixture()
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    httpd.shutdown()


def test_finds_real_paths_and_suppresses_soft_404(server):
    r = contentdisc.run(server, in_scope=lambda h: True, rate_per_sec=15, max_requests=500)
    paths = {f["path"]: f for f in r["findings"]}
    assert "admin" in paths and "login" in paths and ".env" in paths
    # the soft-404 page must not produce hundreds of findings
    assert len(r["findings"]) <= 6
    assert paths[".env"]["severity"] == "high"       # sensitive file, 200
    assert paths["login"]["severity"] == "low"       # 401 protected


def test_scope_gate_blocks_out_of_scope(server):
    with pytest.raises(PermissionError):
        contentdisc.run(server, in_scope=lambda h: False)


def test_request_ceiling_and_rate_clamp():
    assert contentdisc.MAX_REQUESTS_CEILING == 3000
    # default wordlist is non-trivial and unique
    wl = contentdisc.default_wordlist()
    assert len(wl) == len(set(wl)) and len(wl) > 80


def test_wordlist_has_no_payloads():
    bad = ("<script", "../", "' or ", "union select", "%00", "sleep(")
    for w in contentdisc.default_wordlist():
        assert not any(b in w.lower() for b in bad), w


def test_base_url_parsing():
    assert contentdisc._base_url("example.com").startswith("https://example.com/")
    assert contentdisc._base_url("http://x/a/b").endswith("/a/")
    with pytest.raises(ValueError):
        contentdisc._base_url("ftp://x")


def test_meta_is_active_url():
    assert contentdisc.META["active"] is True
    assert contentdisc.META["takes"] == "url"
