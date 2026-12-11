#------------------------------------------------------------------------------
# Wyrm — tests/test_mcp.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""AI agents (MCP): protocol, tier policy, scope + privacy gates, approvals, and the loopback HTTP transport."""
import io
import json
import sys
import urllib.error
import urllib.request

import pytest

from wyrm.mcp import bridge, tools as T
from wyrm.mcp.protocol import PROTOCOL_VERSIONS, McpServer
from wyrm.mcp.server import McpHttpServer
from wyrm.security.store import host_in_scope


class FakeHost:
    def __init__(self, scope=("*.example.com",), active=False, approve=True):
        self.eng = {"id": 1, "name": "ACME", "scope": list(scope)} if scope is not None else None
        self.active, self.approve_answer = active, approve
        self.found, self.logs, self.approvals, self.opened, self.repeater = [], [], [], [], []
        self._flows = T.stamp_flow_ids([
            {"host": "app.example.com", "method": "GET", "url": "https://app.example.com/api/orders?orderId=1042",
             "status": 200, "req_headers": [("Authorization", "Bearer x")], "req_body": b"",
             "resp_headers": [("Content-Type", "application/json")], "resp_body": b'{"orderId":"1042"}'},
            {"host": "evil.test", "method": "GET", "url": "https://evil.test/secret", "status": 200,
             "req_headers": [], "req_body": b"", "resp_headers": [], "resp_body": b"personal"},
        ])

    def setting(self, name):
        return self.active if name == "active" else False

    def engagement(self):
        return self.eng

    def in_scope(self, host):
        return bool(self.eng and self.eng["scope"] and host_in_scope(host, self.eng["scope"]))

    def tabs(self):
        return [{"index": 0, "url": "https://app.example.com/", "title": "App", "current": True},
                {"index": 1, "url": "https://mybank.test/", "title": "Bank", "current": False}]

    def traffic(self):
        return [{"host": "app.example.com", "method": "GET", "url": "https://app.example.com/login"}]

    def proxy_on(self):
        return True

    def flows(self):
        return self._flows

    def findings(self):
        return self.found

    def add_finding(self, title, severity, url, description, evidence):
        self.found.append({"id": len(self.found) + 1, "title": title, "severity": severity, "url": url,
                           "description": description, "evidence": evidence})
        return len(self.found)

    def update_finding(self, fid, **fields):
        next(f for f in self.found if f["id"] == fid).update(fields)

    def page_info(self, tab=None, include_html=False):
        return {"url": "https://app.example.com/", "forms": [{"action": "/login"}]}

    def page_for_url(self, url):
        return None

    def open_url(self, url):
        self.opened.append(url)

    def open_in_repeater(self, *req):
        self.repeater.append(req)

    def net(self):
        return None, True

    def notify(self, msg):
        pass

    def approve(self, tool, summary, reason, client):
        self.approvals.append((tool, reason))
        return self.approve_answer

    def log(self, entry):
        self.logs.append(entry)


def rpc(srv, method, params=None, mid=1):
    return srv.handle({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})


def call(srv, name, **args):
    r = rpc(srv, "tools/call", {"name": name, "arguments": args})["result"]
    text = r["content"][0]["text"]
    return r["isError"], (text if r["isError"] else json.loads(text))


def test_initialize_negotiates_version_and_gives_rules():
    srv = McpServer(FakeHost())
    r = rpc(srv, "initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "test"}})["result"]
    assert r["protocolVersion"] == "2025-06-18"
    assert r["serverInfo"]["name"] == "wyrm"
    assert "scope" in r["instructions"].lower()
    assert "brute force" in r["instructions"].lower()
    assert rpc(srv, "initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == PROTOCOL_VERSIONS[0]
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert rpc(srv, "nope")["error"]["code"] == -32601


def test_active_tools_hidden_and_refused_until_enabled():
    srv = McpServer(FakeHost(active=False))
    names = {t["name"] for t in rpc(srv, "tools/list")["result"]["tools"]}
    assert "wyrm_get_context" in names
    assert "wyrm_send_request" not in names
    err, text = call(srv, "wyrm_send_request", url="https://app.example.com/", reason="x")
    assert err
    assert "turned off" in text
    srv2 = McpServer(FakeHost(active=True))
    assert "wyrm_send_request" in {t["name"] for t in rpc(srv2, "tools/list")["result"]["tools"]}


def test_every_tool_listing_is_well_formed():
    srv = McpServer(FakeHost(active=True))
    for t in rpc(srv, "tools/list")["result"]["tools"]:
        assert t["name"].startswith("wyrm_")
        assert t["description"]
        assert t["inputSchema"]["type"] == "object"
        assert t["annotations"]["destructiveHint"] is False


def test_no_engagement_exposes_nothing():
    srv = McpServer(FakeHost(scope=None))
    err, ctx = call(srv, "wyrm_get_context")
    assert not err
    assert ctx["engagement"] is None
    assert all("hidden" in t["url"] for t in ctx["tabs"])
    for tool in ("wyrm_list_proxy_history", "wyrm_site_map", "wyrm_list_findings", "wyrm_get_page"):
        err, text = call(srv, tool)
        assert err, tool
        assert "engagement" in text.lower(), tool


def test_read_tools_only_return_in_scope_data():
    srv = McpServer(FakeHost())
    _e, ctx = call(srv, "wyrm_get_context")
    assert ctx["tabs"][0]["url"] == "https://app.example.com/"
    assert "hidden" in ctx["tabs"][1]["url"]
    _e, hist = call(srv, "wyrm_list_proxy_history")
    assert [f["url"] for f in hist["flows"]] == ["https://app.example.com/api/orders?orderId=1042"]
    tags = hist["flows"][0]["tags"]
    assert "object-id (IDOR?)" in tags
    assert "reflects input" in tags
    assert "auth header" in tags
    out_id = srv.host._flows[1][0]
    err, text = call(srv, "wyrm_get_flow", id=out_id)
    assert err
    assert "No in-scope proxy flow" in text
    _e, sm = call(srv, "wyrm_site_map")
    assert set(sm["hosts"]) == {"app.example.com"}
    assert "/login" in sm["hosts"]["app.example.com"]


def test_probe_tools_refuse_out_of_scope_hosts():
    srv = McpServer(FakeHost())
    err, text = call(srv, "wyrm_open_url", url="https://evil.test/")
    assert err
    assert "OUT OF SCOPE" in text
    err, text = call(srv, "wyrm_recon_subdomains", domain="evil.test")
    assert err
    assert "OUT OF SCOPE" in text
    err, _ = call(srv, "wyrm_open_url", url="https://app.example.com/x")
    assert not err
    assert srv.host.opened == ["https://app.example.com/x"]


def test_findings_are_drafts_and_ai_cannot_edit_accepted_ones():
    h = FakeHost()
    srv = McpServer(h)
    err, r = call(srv, "wyrm_add_finding", title="IDOR on orders", severity="high", description="d",
                  url="https://app.example.com/api/orders", confidence="firm")
    assert not err
    assert h.found[0]["title"] == "[AI draft] IDOR on orders"
    assert h.found[0]["description"].startswith("Confidence: firm")
    err, _ = call(srv, "wyrm_update_finding", id=1, severity="medium")
    assert not err
    assert h.found[0]["severity"] == "medium"
    h.found[0]["title"] = "IDOR on orders"   # the tester accepted it
    err, text = call(srv, "wyrm_update_finding", id=1, severity="low")
    assert err
    assert "Only AI drafts" in text
    err, text = call(srv, "wyrm_add_finding", title="x", severity="bogus", description="d")
    assert err
    assert "severity must be one of" in text
    assert len(h.found) == 1


def test_open_in_repeater_from_flow_sends_nothing():
    h = FakeHost()
    srv = McpServer(h)
    fid = h._flows[0][0]
    err, r = call(srv, "wyrm_open_in_repeater", flow_id=fid, url="https://app.example.com/api/orders?orderId=1043")
    assert not err
    assert h.repeater[0][1].endswith("orderId=1043")
    assert h.repeater[0][2]["Authorization"] == "Bearer x"


def test_active_request_needs_reason_scope_and_approval():
    h = FakeHost(active=True, approve=False)
    srv = McpServer(h)
    err, text = call(srv, "wyrm_send_request", url="https://evil.test/", reason="check")
    assert err
    assert "OUT OF SCOPE" in text
    assert not h.approvals
    err, text = call(srv, "wyrm_send_request", url="https://app.example.com/", reason="   ")
    assert err
    assert "reason" in text
    err, text = call(srv, "wyrm_send_request", url="https://app.example.com/", reason="baseline")
    assert err
    assert "DENIED" in text
    assert h.approvals == [("Send request", "baseline")]
    assert srv.active_used == 0
    assert any(e.get("tool") == "wyrm_send_request" for e in h.logs)   # audit trail


def test_prompts_render_with_arguments():
    srv = McpServer(FakeHost())
    names = [p["name"] for p in rpc(srv, "prompts/list")["result"]["prompts"]]
    assert {"kickoff", "triage_traffic", "verify_finding", "write_report"} <= set(names)
    msg = rpc(srv, "prompts/get", {"name": "verify_finding", "arguments": {"hypothesis": "XSS in q"}})["result"]
    assert "XSS in q" in msg["messages"][0]["content"]["text"]
    assert rpc(srv, "prompts/get", {"name": "verify_finding"})["error"]["code"] == -32602


def _post(url, body, token=None, origin=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if origin:
        h["Origin"] = origin
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, b""


def test_http_transport_requires_token_and_loopback_origin():
    srv = McpHttpServer(FakeHost(), "s3cret", port=0)
    try:
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
        assert _post(srv.url, init)[0] == 401
        assert _post(srv.url, init, "wrong")[0] == 401
        assert _post(srv.url, init, "s3cret", origin="https://evil.example")[0] == 403
        code, headers, body = _post(srv.url, init, "s3cret")
        assert code == 200
        assert headers["Mcp-Session-Id"]
        assert json.loads(body)["result"]["serverInfo"]["name"] == "wyrm"
        assert _post(srv.url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, "s3cret")[0] == 202
        assert srv.url.startswith("http://127.0.0.1:")
    finally:
        srv.stop()


def test_stdio_bridge_relays_to_http(monkeypatch):
    srv = McpHttpServer(FakeHost(), "tok", port=0)
    try:
        lines = [json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
                 json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})]
        monkeypatch.setattr(sys, "stdin", io.StringIO("\n".join(lines) + "\n"))
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        bridge.main(["--url", srv.url, "--token", "tok"])
        replies = [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]
        assert replies == [{"jsonrpc": "2.0", "id": 7, "result": {}}]
    finally:
        srv.stop()


def test_bridge_reports_wrong_token(monkeypatch):
    srv = McpHttpServer(FakeHost(), "tok", port=0)
    try:
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"))
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        bridge.main(["--url", srv.url, "--token", "bad"])
        assert "wrong token" in json.loads(out.getvalue())["error"]["message"]
    finally:
        srv.stop()


@pytest.mark.parametrize("url,expected", [("https://a.example.com/u?userId=5", True),
                                          ("https://a.example.com/static/app.js", False)])
def test_idor_tag(url, expected):
    fl = {"url": url, "method": "GET", "req_headers": [], "resp_headers": [], "req_body": b"", "resp_body": b"",
          "status": 200}
    assert ("object-id (IDOR?)" in T.flow_tags(fl)) is expected
