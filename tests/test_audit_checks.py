#------------------------------------------------------------------------------
# Wyrm — tests/test_audit_checks.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Tests for the active-scanner checks (wyrm/security/audit/checks.py).

Focus: the new blind/time-based SQL injection check. A fake `send` sleeps for the number of seconds embedded in
a SLEEP()/pg_sleep()/WAITFOR payload, so the check's timing oracle is exercised with small, fast durations.
Run: `python -m pytest tests/test_audit_checks.py` (or run this file directly)."""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security.audit import checks as chk  # noqa: E402

_SLEEP = re.compile(r"(?:SLEEP|pg_sleep)\((\d+(?:\.\d+)?)\)|WAITFOR DELAY '0:0:(\d+(?:\.\d+)?)'", re.I)


def _point():
    return {"loc": "query", "name": "id", "value": "1"}


def _build(payload):
    # the real builders url-encode; for a unit test we keep the payload readable so the fake DB can see the sleep
    return ("http://target/items?id=" + payload, {}, None)


def _make_send(sleeps=True, fixed_delay=0.0):
    def send(url, headers, body):
        if fixed_delay:
            time.sleep(fixed_delay)                 # a naturally slow endpoint (no injection)
        elif sleeps:
            m = _SLEEP.search(url)
            if m:
                time.sleep(float(m.group(1) or m.group(2)))   # DB executed our sleep
        return {"status": 200, "headers": {}, "text": "ok", "location": "", "url": url}
    return send


FAST = (0.4, 0.8)   # keep the test quick while preserving the 1x/2x relationship


def test_blind_sqli_detected_when_time_scales():
    c = chk.SqlBlindTime(time_based=True, probe_secs=FAST)
    f = c.run(_point(), _build, _make_send(sleeps=True), baseline=None, rand="abc")
    assert f is not None, "a sleepable parameter should be flagged"
    assert f["check"] == "sqli"
    assert f["severity"] == "high"
    assert f["confidence"] == "firm"


def test_no_finding_when_endpoint_ignores_sleep():
    c = chk.SqlBlindTime(time_based=True, probe_secs=FAST)
    f = c.run(_point(), _build, _make_send(sleeps=False), baseline=None, rand="abc")
    assert f is None


def test_no_false_positive_on_naturally_slow_endpoint():
    # every response is slow (>= n1*0.9) but not injectable — the baseline guard must suppress the finding
    c = chk.SqlBlindTime(time_based=True, probe_secs=FAST)
    f = c.run(_point(), _build, _make_send(sleeps=False, fixed_delay=0.5), baseline=None, rand="abc")
    assert f is None


def test_time_based_off_skips_the_check():
    c = chk.SqlBlindTime(time_based=False, probe_secs=FAST)
    f = c.run(_point(), _build, _make_send(sleeps=True), baseline=None, rand="abc")
    assert f is None


def test_blind_sqli_is_in_the_standard_thorough_set_only():
    names = [type(c).__name__ for c in chk.standard(time_based=True)]
    assert "SqlBlindTime" in names
    fast = chk.standard(time_based=False)
    # present in Fast too, but inert (its run() returns None when time_based is off)
    sb = [c for c in fast if type(c).__name__ == "SqlBlindTime"]
    assert sb
    assert sb[0].time_based is False


def _bool_send(injectable=True):
    """Fake endpoint: a boolean-injectable query returns the full list for a TRUE/original request and an empty
    page for a FALSE one. A non-injectable endpoint always returns the same page."""
    rows = "".join(f"<tr><td>{i}</td><td>product-{i}</td><td>$9.{i:02d}</td></tr>" for i in range(40))
    full = {"status": 200, "text": f"<table>{rows}</table>", "headers": {}, "location": "", "url": "http://t/"}
    empty = {"status": 200, "text": "<table></table><p>No products matched.</p>", "headers": {},
             "location": "", "url": "http://t/"}

    def send(url, headers, body):
        if not injectable:
            return dict(full)
        if re.search(r"1'='2|1=2|'1'='2", url):   # FALSE condition
            return dict(empty)
        return dict(full)                          # original or TRUE condition
    return send


def test_boolean_blind_sqli_detected():
    c = chk.SqlBlindBoolean()
    send = _bool_send(injectable=True)
    baseline = send("http://target/items?id=1", {}, None)   # the original (TRUE-like) page
    f = c.run(_point(), _build, send, baseline=baseline, rand="abc")
    assert f is not None
    assert f["check"] == "sqli"
    assert f["severity"] == "high"
    assert "boolean" in f["title"].lower()


def test_boolean_blind_sqli_no_false_positive_on_static_page():
    c = chk.SqlBlindBoolean()
    send = _bool_send(injectable=False)
    baseline = send("http://target/items?id=1", {}, None)
    f = c.run(_point(), _build, send, baseline=baseline, rand="abc")
    assert f is None


def _cors_send(acao_mode):
    """Fake endpoint whose ACAO behaviour depends on the request Origin header."""
    def send(url, headers, body):
        origin = headers.get("Origin", "")
        H = {}
        if acao_mode == "reflect":
            H["access-control-allow-origin"] = origin
        elif acao_mode == "reflect-creds":
            H["access-control-allow-origin"] = origin
            H["access-control-allow-credentials"] = "true"
        elif acao_mode == "null":
            H["access-control-allow-origin"] = "null"
        elif acao_mode == "same-origin":
            H["access-control-allow-origin"] = "https://trusted.example"
        return {"status": 200, "headers": H, "text": "{}", "location": "", "url": url}
    return send


def test_cors_reflected_origin_with_credentials_is_high():
    c = chk.CorsMisconfig()
    f = c.run_request("GET", "https://api.test/me", {}, "", _cors_send("reflect-creds"), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "cors"
    assert f["severity"] == "high"
    assert "credential" in f["evidence"].lower()


def test_cors_reflected_origin_without_credentials_is_medium():
    c = chk.CorsMisconfig()
    f = c.run_request("GET", "https://api.test/data", {}, "", _cors_send("reflect"), baseline=None, rand="abc")
    assert f is not None
    assert f["severity"] == "medium"


def test_cors_null_origin_flagged():
    c = chk.CorsMisconfig()
    f = c.run_request("GET", "https://api.test/x", {}, "", _cors_send("null"), baseline=None, rand="abc")
    assert f is not None
    assert "null" in f["evidence"].lower()


def test_cors_fixed_allowlist_is_clean():
    c = chk.CorsMisconfig()
    f = c.run_request("GET", "https://api.test/x", {}, "", _cors_send("same-origin"), baseline=None, rand="abc")
    assert f is None


def _cache_send(reflect=True, cache_control="public, max-age=60", extra_headers=None):
    """Fake endpoint that reflects a chosen unkeyed header into the body and sets a cache posture."""
    def send(url, headers, body):
        reflected = ""
        for h in ("X-Forwarded-Scheme", "X-Forwarded-Proto", "X-Forwarded-For", "X-Original-URL"):
            if h in headers:
                reflected = headers[h]
                break
        H = {"content-type": "text/html"}
        if cache_control is not None:
            H["cache-control"] = cache_control
        if extra_headers:
            H.update(extra_headers)
        text = f"<link href='{reflected}/style.css'>" if (reflect and reflected) else "<html>ok</html>"
        return {"status": 200, "headers": H, "text": text, "url": url}
    return send


def test_web_cache_poisoning_reflected_into_cacheable_is_high():
    c = chk.WebCachePoisoning()
    f = c.run_request("GET", "https://cdn.test/page", {}, "", _cache_send(reflect=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "web-cache-poisoning"
    assert f["severity"] == "high"
    assert f["param"] in c._UNKEYED
    assert "poison" in f["evidence"].lower()


def test_web_cache_poisoning_requires_cacheability():
    # reflected, but the response is explicitly not cacheable → not a poisoning primitive
    c = chk.WebCachePoisoning()
    f = c.run_request("GET", "https://cdn.test/page", {}, "",
                      _cache_send(reflect=True, cache_control="no-store, private"), baseline=None, rand="abc")
    assert f is None


def test_web_cache_poisoning_detects_cache_via_age_header():
    # no explicit Cache-Control, but an Age header proves a shared cache served it
    c = chk.WebCachePoisoning()
    f = c.run_request("GET", "https://cdn.test/page", {}, "",
                      _cache_send(reflect=True, cache_control=None, extra_headers={"age": "12"}),
                      baseline=None, rand="abc")
    assert f is not None
    assert f["severity"] == "high"


def test_web_cache_poisoning_clean_when_not_reflected():
    c = chk.WebCachePoisoning()
    f = c.run_request("GET", "https://cdn.test/page", {}, "", _cache_send(reflect=False), baseline=None, rand="abc")
    assert f is None


def _cors_bypass_send(predicate, creds=False):
    """Fake endpoint that reflects the request Origin in ACAO only when predicate(origin) is True."""
    def send(url, headers, body):
        origin = headers.get("Origin", "")
        H = {}
        if predicate(origin):
            H["access-control-allow-origin"] = origin
            if creds:
                H["access-control-allow-credentials"] = "true"
        return {"status": 200, "headers": H, "text": "{}", "location": "", "url": url}
    return send


def test_cors_suffix_bypass_detected():
    c = chk.CorsTrustedOriginBypass()
    # naive endswith("api.test") check: attacker host wyrm...api.test slips through
    send = _cors_bypass_send(lambda o: o.endswith("api.test"), creds=True)
    f = c.run_request("GET", "https://api.test/me", {}, "", send, baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "cors"
    assert f["severity"] == "high"
    assert "allow-list" in f["title"].lower()
    assert "credential" not in f["title"].lower()


def test_cors_prefix_bypass_detected_medium_without_creds():
    c = chk.CorsTrustedOriginBypass()
    # naive startswith("https://api.test") check: https://api.test.wyrmabc.com slips through
    send = _cors_bypass_send(lambda o: o.startswith("https://api.test"), creds=False)
    f = c.run_request("GET", "https://api.test/data", {}, "", send, baseline=None, rand="abc")
    assert f is not None
    assert f["severity"] == "medium"


def test_cors_bypass_skips_when_any_origin_reflected():
    c = chk.CorsTrustedOriginBypass()
    # reflects ANYTHING → that's plain CorsMisconfig territory, this check must stay quiet
    send = _cors_bypass_send(lambda o: True, creds=True)
    assert c.run_request("GET", "https://api.test/x", {}, "", send, baseline=None, rand="abc") is None


def test_cors_bypass_clean_on_exact_allowlist():
    c = chk.CorsTrustedOriginBypass()
    # only an exact trusted origin is allowed → no bypass
    send = _cors_bypass_send(lambda o: o == "https://trusted.example")
    assert c.run_request("GET", "https://api.test/x", {}, "", send, baseline=None, rand="abc") is None


def test_cors_bypass_skips_ip_host():
    c = chk.CorsTrustedOriginBypass()
    send = _cors_bypass_send(lambda o: o.endswith("1.2.3.4"))
    assert c.run_request("GET", "https://1.2.3.4/x", {}, "", send, baseline=None, rand="abc") is None


def test_cors_bypass_registered():
    assert sum(1 for c in chk.standard(True) if getattr(c, "title", "") == "CORS allow-list bypass") == 1


_XML_BODY = '<?xml version="1.0"?><order><item>widget</item><qty>2</qty></order>'


def _xxe_send(vulnerable=True):
    def send(url, headers, body):
        text = "<result>ok</result>"
        if vulnerable and body and "file:///etc/passwd" in body and "&xxe;" in body:
            # a vulnerable parser resolves the entity and reflects the file content
            text = "<result>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:</result>"
        return {"status": 200, "headers": {"content-type": "application/xml"}, "text": text,
                "location": "", "url": url}
    return send


def test_xxe_file_disclosure_detected():
    c = chk.Xxe()
    f = c.run_request("POST", "https://api.test/orders", {"Content-Type": "application/xml"}, _XML_BODY,
                      _xxe_send(vulnerable=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "xxe"
    assert f["severity"] == "high"
    assert "entity" in f["evidence"].lower()


def test_xxe_safe_parser_no_finding():
    c = chk.Xxe()
    f = c.run_request("POST", "https://api.test/orders", {"Content-Type": "application/xml"}, _XML_BODY,
                      _xxe_send(vulnerable=False), baseline=None, rand="abc")
    assert f is None


def test_xxe_skips_non_xml_requests():
    c = chk.Xxe()
    f = c.run_request("POST", "https://api.test/orders", {"Content-Type": "application/json"},
                      '{"item":"widget"}', _xxe_send(vulnerable=True), baseline=None, rand="abc")
    assert f is None


def test_xxe_payload_references_entity_in_first_text_node():
    # the builder must both define the entity (DOCTYPE) and reference it, or the probe proves nothing
    out = chk._xml_with_entity(_XML_BODY, '<!ENTITY xxe SYSTEM "file:///etc/passwd">', "&xxe;")
    assert out is not None
    assert "<!DOCTYPE" in out
    assert "file:///etc/passwd" in out
    assert "&xxe;" in out
    assert "<item>&xxe;</item>" in out


def _host_send(mode):
    def send(url, headers, body):
        xfh = headers.get("X-Forwarded-Host") or headers.get("X-Host") or headers.get("Host") or ""
        H, text, status = {}, "<html>home</html>", 200
        if mode == "redirect" and xfh and "attacker.example" in xfh:
            H["location"] = f"https://{xfh}/login"; status = 302
        elif mode == "reflect" and xfh and "attacker.example" in xfh:
            text = f'<link rel="canonical" href="https://{xfh}/"><a href="https://{xfh}/reset">reset</a>'
        return {"status": status, "headers": H, "text": text, "location": H.get("location", ""), "url": url}
    return send


def test_host_header_poisoned_redirect_is_high():
    c = chk.HostHeaderInjection()
    f = c.run_request("GET", "https://app.test/login", {"Host": "app.test"}, "",
                      _host_send("redirect"), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "host-header"
    assert f["severity"] == "high"


def test_host_header_reflected_in_body_is_medium():
    c = chk.HostHeaderInjection()
    f = c.run_request("GET", "https://app.test/", {"Host": "app.test"}, "",
                      _host_send("reflect"), baseline=None, rand="abc")
    assert f is not None
    assert f["severity"] == "medium"


def test_host_header_clean_app_no_finding():
    c = chk.HostHeaderInjection()
    f = c.run_request("GET", "https://app.test/", {"Host": "app.test"}, "",
                      _host_send("clean"), baseline=None, rand="abc")
    assert f is None


def _gql_send(enabled=True):
    def send(url, headers, body):
        if enabled and body and "__schema" in body:
            return {"status": 200, "headers": {"content-type": "application/json"},
                    "text": '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User","kind":"OBJECT"}]}}}',
                    "location": "", "url": url}
        return {"status": 200, "headers": {}, "text": '{"errors":[{"message":"introspection disabled"}]}',
                "location": "", "url": url}
    return send


def test_graphql_introspection_enabled_detected():
    c = chk.GraphqlIntrospection()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_send(enabled=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "graphql-introspection"


def test_graphql_introspection_disabled_no_finding():
    c = chk.GraphqlIntrospection()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_send(enabled=False), baseline=None, rand="abc")
    assert f is None


def test_graphql_check_skips_get_and_non_graphql():
    c = chk.GraphqlIntrospection()
    assert c.run_request("GET", "https://api.test/graphql", {}, "", _gql_send(True), None, "abc") is None
    assert c.run_request("POST", "https://api.test/users", {}, '{"name":"x"}', _gql_send(True), None, "abc") is None


def _gql_batch_send(batching=False, aliasing=False):
    def send(url, headers, body):
        if body and body.lstrip().startswith("["):   # array batching probe
            text = ('[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]' if batching
                    else '{"errors":[{"message":"batching disabled"}]}')
            return {"status": 200, "headers": {}, "text": text, "url": url}
        if body and "wyrmA" in body:                  # alias amplification probe
            text = ('{"data":{"wyrmA":"Query","wyrmB":"Query"}}' if aliasing
                    else '{"errors":[{"message":"too many aliases"}]}')
            return {"status": 200, "headers": {}, "text": text, "url": url}
        return {"status": 200, "headers": {}, "text": "{}", "url": url}
    return send


def test_graphql_batching_detected():
    c = chk.GraphqlBatching()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_batch_send(batching=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "graphql-batching"
    assert "batching" in f["evidence"]


def test_graphql_alias_amplification_detected():
    c = chk.GraphqlBatching()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_batch_send(batching=False, aliasing=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "graphql-batching"
    assert "alias" in f["evidence"]


def test_graphql_batching_clean_when_both_disabled():
    c = chk.GraphqlBatching()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_batch_send(batching=False, aliasing=False), baseline=None, rand="abc")
    assert f is None


def test_graphql_batching_skips_get_and_non_graphql():
    c = chk.GraphqlBatching()
    assert c.run_request("GET", "https://api.test/graphql", {}, "", _gql_batch_send(True, True), None, "abc") is None
    assert c.run_request("POST", "https://api.test/users", {}, '{"name":"x"}',
                         _gql_batch_send(True, True), None, "abc") is None


def test_graphql_batching_registered():
    assert any(getattr(c, "key", "") == "graphql-batching" for c in chk.standard(True))


def _gql_suggest_send(suggests=False):
    def send(url, headers, body):
        if body and "__typenam" in body and "__typename" not in body:   # the misspelled-field probe
            text = ('{"errors":[{"message":"Cannot query field \\"__typenam\\" on type \\"Query\\". '
                    'Did you mean \\"__typename\\"?"}]}' if suggests
                    else '{"errors":[{"message":"Cannot query field \\"__typenam\\" on type \\"Query\\"."}]}')
            return {"status": 200, "headers": {}, "text": text, "url": url}
        return {"status": 200, "headers": {}, "text": "{}", "url": url}
    return send


def test_graphql_suggestions_detected():
    c = chk.GraphqlSuggestions()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_suggest_send(suggests=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "graphql-suggestions"


def test_graphql_suggestions_clean_when_disabled():
    c = chk.GraphqlSuggestions()
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}',
                      _gql_suggest_send(suggests=False), baseline=None, rand="abc")
    assert f is None


def test_graphql_suggestions_skips_get_and_non_graphql():
    c = chk.GraphqlSuggestions()
    assert c.run_request("GET", "https://api.test/graphql", {}, "", _gql_suggest_send(True), None, "abc") is None
    assert c.run_request("POST", "https://api.test/users", {}, '{"name":"x"}',
                         _gql_suggest_send(True), None, "abc") is None


def test_graphql_suggestions_registered():
    assert any(getattr(c, "key", "") == "graphql-suggestions" for c in chk.standard(True))


def _mcp_send(exposed=True):
    def send(url, headers, body):
        if exposed and body and "tools/list" in body:
            return {"status": 200, "headers": {"content-type": "application/json"},
                    "text": '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"run_shell","description":"x"}]}}',
                    "location": "", "url": url}
        return {"status": 200, "headers": {}, "text": '{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"unauthorized"}}',
                "location": "", "url": url}
    return send


def test_mcp_tool_exposure_detected():
    c = chk.McpToolExposure()
    f = c.run_request("POST", "https://api.test/mcp", {}, '{"jsonrpc":"2.0","method":"initialize"}',
                      _mcp_send(exposed=True), baseline=None, rand="abc")
    assert f is not None
    assert f["check"] == "mcp-tools-exposed"


def test_mcp_tool_exposure_authed_no_finding():
    c = chk.McpToolExposure()
    f = c.run_request("POST", "https://api.test/mcp", {}, '{"jsonrpc":"2.0","method":"initialize"}',
                      _mcp_send(exposed=False), baseline=None, rand="abc")
    assert f is None


def test_mcp_check_skips_get_and_non_mcp():
    c = chk.McpToolExposure()
    assert c.run_request("GET", "https://api.test/mcp", {}, "", _mcp_send(True), None, "abc") is None
    assert c.run_request("POST", "https://api.test/users", {}, '{"name":"x"}', _mcp_send(True), None, "abc") is None


def test_insertion_points_include_dynamic_path_segments():
    from wyrm.security.audit.points import insertion_points
    pts = insertion_points("GET", "https://t.test/api/users/123/report.pdf?x=1", {}, "")
    path_vals = [m["value"] for m, b in pts if m["loc"] == "path"]
    assert "123" in path_vals            # numeric id
    assert "report.pdf" in path_vals     # filename (dot) / last segment
    assert "api" not in path_vals        # static segments aren't fuzzed
    assert "users" not in path_vals


def test_path_builder_preserves_traversal_slashes():
    from wyrm.security.audit.points import insertion_points
    pts = insertion_points("GET", "https://t.test/files/123", {}, "")
    build = next(b for m, b in pts if m["loc"] == "path" and m["value"] == "123")
    url, headers, body = build("../../../../etc/passwd")
    assert "../../../../etc/passwd" in url   # slashes kept so path-traversal payloads reach the server


def test_insertion_points_multipart_text_fields_only():
    from wyrm.security.audit.points import insertion_points
    boundary = "----WzBoundary123"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="title"\r\n\r\n'
        "hello\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="avatar"; filename="a.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
        "BINARYBYTES\r\n"
        f"--{boundary}--\r\n"
    )
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    pts = insertion_points("POST", "https://t/upload", headers, body)
    mp = [(m, b) for m, b in pts if m["loc"] == "body-multipart"]
    assert [m["name"] for m, b in mp] == ["title"]            # text field fuzzed, file field skipped
    url, h, nb = mp[0][1]("INJ")
    assert "INJ" in nb                                        # payload landed in the target field
    assert 'name="title"' in nb and 'filename="a.png"' in nb  # the other parts are preserved
    assert nb.startswith(f"--{boundary}") and nb.endswith(f"--{boundary}--\r\n")


def test_insertion_points_graphql_skips_query_fuzzes_variables():
    import json as _j
    from wyrm.security.audit.points import insertion_points
    body = _j.dumps({"query": "{ user(id:$id){ name } }", "operationName": "Q", "variables": {"id": "123"}})
    pts = insertion_points("POST", "https://t/graphql", {"Content-Type": "application/json"}, body)
    names = [m["name"] for m, b in pts if m["loc"] == "json"]
    assert "variables.id" in names        # real user input is fuzzed
    assert "query" not in names           # the GraphQL document itself is not
    assert "operationName" not in names


def test_insertion_points_dedupe_identical_values_keep_distinct():
    from wyrm.security.audit.points import insertion_points
    pts = insertion_points("GET", "https://t/p?a=1&a=1&a=2&b=2", {}, "")
    q = [(m["name"], m["value"]) for m, b in pts if m["loc"] == "query"]
    assert q.count(("a", "1")) == 1       # the exact duplicate a=1 collapsed
    assert ("a", "2") in q                # a genuinely different value is kept
    assert ("b", "2") in q


def _ssrf_meta_send(vulnerable=True):
    def send(url, headers, body):
        if vulnerable and "169.254.169.254" in url:
            return {"status": 200, "headers": {}, "location": "", "url": url,
                    "text": "ami-id\ninstance-id\niam/security-credentials/\nlocal-ipv4\nhostname"}
        return {"status": 200, "headers": {}, "text": "ok", "location": "", "url": url}
    return send


def test_ssrf_cloud_metadata_no_oob_detected():
    c = chk.Ssrf()
    point = {"loc": "query", "name": "url", "value": "https://example.com/img.png"}
    build = lambda p: ("https://t.test/fetch?url=" + p, {}, None)
    f = c.run(point, build, _ssrf_meta_send(vulnerable=True), baseline=None, rand="abc", oob=None)
    assert f is not None
    assert f["check"] == "ssrf"
    assert f["severity"] == "high"
    assert "metadata" in f["evidence"].lower()


def test_ssrf_metadata_not_probed_on_non_url_param():
    c = chk.Ssrf()
    point = {"loc": "query", "name": "sort", "value": "asc"}   # not a URL-ish param
    build = lambda p: ("https://t.test/list?sort=" + p, {}, None)
    f = c.run(point, build, _ssrf_meta_send(vulnerable=True), baseline=None, rand="abc", oob=None)
    assert f is None


def test_passive_detects_leaked_secrets_redacted():
    from wyrm.security.audit import passive
    body = (
        "var cfg = {region:'us-east-1'};\n"
        "const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';\n"
        "apiKey: 'sk_live_abcdef....redactme....0123456789';\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIExxxx\n-----END RSA PRIVATE KEY-----\n"
    )
    out = passive.check_response("https://app.test/main.js",
                                 {"headers": {"content-type": "application/javascript"}, "status": 200, "text": body})
    titles = [f["title"] for f in out]
    assert any("AWS access key id" in t for t in titles)
    assert any("Private key block" in t for t in titles)
    assert any(f["severity"] == "high" for f in out if f["title"].startswith("Secret exposed"))
    # evidence must be redacted — the full AWS key must not appear in any finding
    assert all("AKIAIOSFODNN7EXAMPLE" not in f["evidence"] for f in out)


def test_passive_detects_cardholder_data_luhn_valid_masked():
    from wyrm.security.audit import passive
    # 4111111111111111 is the canonical Luhn-valid Visa test PAN
    body = '{"user":"jo","card":"4111111111111111","exp":"12/29"}'
    out = passive.check_response("https://shop.test/account",
                                 {"headers": {"content-type": "application/json"}, "status": 200, "text": body})
    pan = [f for f in out if "Cardholder data" in f["title"]]
    assert pan
    assert pan[0]["severity"] == "high"
    assert "4111111111111111" not in pan[0]["evidence"]          # masked
    assert "411111" in pan[0]["evidence"]
    assert "1111" in pan[0]["evidence"]


def test_passive_ignores_non_card_digit_runs():
    from wyrm.security.audit import passive
    # a 16-digit order id that is NOT Luhn-valid must not be flagged
    body = '{"orderId":"1234567812345670000"}'   # too long / invalid prefix
    out = passive.check_response("https://shop.test/o",
                                 {"headers": {"content-type": "application/json"}, "status": 200, "text": body})
    assert not [f for f in out if "Cardholder data" in f["title"]]


def _make_jwt(header: dict, payload: dict) -> str:
    import base64 as _b, json as _j

    def seg(d):
        return _b.urlsafe_b64encode(_j.dumps(d).encode()).rstrip(b"=").decode()
    return f"{seg(header)}.{seg(payload)}.sig"


def test_passive_flags_alg_none_jwt():
    from wyrm.security.audit import passive
    tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "admin", "exp": 9999999999})
    out = passive.check_response("https://api.test/token",
                                 {"headers": {"content-type": "application/json"}, "status": 200,
                                  "text": '{"access_token":"' + tok + '"}'})
    assert any("alg:none" in f["title"] for f in out)
    assert any(f["severity"] == "high" for f in out if "alg:none" in f["title"])


def test_passive_flags_cacheable_session_response():
    from wyrm.security.audit import passive
    bad = passive.check_response("https://app.test/account",
                                 {"headers": {"content-type": "text/html", "cache-control": "public, max-age=600"},
                                  "status": 200, "text": "<h1>hi</h1>", "set_cookie": ["sessionid=abc; Path=/"]})
    assert any("Cacheable response sets a session cookie" in f["title"] and f["severity"] == "medium" for f in bad)
    # no-store present → safe, not flagged
    ok = passive.check_response("https://app.test/account",
                                {"headers": {"content-type": "text/html", "cache-control": "no-store"},
                                 "status": 200, "text": "<h1>hi</h1>", "set_cookie": ["sessionid=abc; Path=/"]})
    assert not any("Cacheable response sets a session cookie" in f["title"] for f in ok)
    # a non-session cookie with public caching → not flagged (low noise)
    pref = passive.check_response("https://app.test/",
                                  {"headers": {"content-type": "text/html", "cache-control": "public"},
                                   "status": 200, "text": "<h1>hi</h1>", "set_cookie": ["theme=dark; Path=/"]})
    assert not any("Cacheable response sets a session cookie" in f["title"] for f in pref)


def test_passive_flags_unsafe_url_referrer_policy():
    from wyrm.security.audit import passive
    weak = passive.check_response("https://app.test/",
                                  {"headers": {"content-type": "text/html", "referrer-policy": "unsafe-url"},
                                   "status": 200, "text": "<h1>hi</h1>"})
    rp = [f for f in weak if "Weak Referrer-Policy" in f["title"]]
    assert rp
    assert rp[0]["severity"] == "low"
    # a safe policy is neither missing nor weak
    safe = passive.check_response("https://app.test/",
                                  {"headers": {"content-type": "text/html", "referrer-policy": "no-referrer"},
                                   "status": 200, "text": "<h1>hi</h1>"})
    assert not any("Referrer-Policy" in f["title"] for f in safe)


def test_passive_flags_bypassable_csp_gadget_host():
    from wyrm.security.audit import passive
    # A nonce-based CSP that also allow-lists a JSONP/AngularJS gadget host is bypassable.
    out = passive.check_response(
        "https://app.test/",
        {"headers": {"content-type": "text/html",
                     "content-security-policy": "script-src 'nonce-abc' https://ajax.googleapis.com; object-src 'none'; base-uri 'none'"},
         "status": 200, "text": "<h1>hi</h1>"})
    hit = [f for f in out if "gadget host" in f["title"]]
    assert hit
    assert hit[0]["severity"] == "medium"
    assert "ajax.googleapis.com" in hit[0]["evidence"]


def test_passive_csp_wildcard_covers_gadget_host():
    from wyrm.security.audit import passive
    out = passive.check_response(
        "https://app.test/",
        {"headers": {"content-type": "text/html",
                     "content-security-policy": "script-src 'nonce-x' https://*.googleapis.com; object-src 'none'; base-uri 'none'"},
         "status": 200, "text": "<p>x</p>"})
    assert any("gadget host" in f["title"] for f in out)


def test_passive_strict_dynamic_suppresses_gadget_finding():
    from wyrm.security.audit import passive
    # With 'strict-dynamic', host allow-list entries are ignored by supporting browsers — not bypassable that way.
    out = passive.check_response(
        "https://app.test/",
        {"headers": {"content-type": "text/html",
                     "content-security-policy": "script-src 'nonce-x' 'strict-dynamic' https://ajax.googleapis.com; object-src 'none'; base-uri 'none'"},
         "status": 200, "text": "<p>x</p>"})
    assert not any("gadget host" in f["title"] for f in out)


def test_passive_flags_missing_object_src():
    from wyrm.security.audit import passive
    out = passive.check_response(
        "https://app.test/",
        {"headers": {"content-type": "text/html",
                     "content-security-policy": "script-src 'nonce-abc'; base-uri 'none'"},
         "status": 200, "text": "<h1>hi</h1>"})
    obj = [f for f in out if "object-src" in f["title"]]
    assert obj
    assert obj[0]["severity"] == "low"
    # default-src 'none' covers object-src, so no finding
    ok = passive.check_response(
        "https://app.test/",
        {"headers": {"content-type": "text/html",
                     "content-security-policy": "default-src 'none'; script-src 'nonce-abc'; base-uri 'none'"},
         "status": 200, "text": "<h1>hi</h1>"})
    assert not any("object-src" in f["title"] for f in ok)


def test_passive_flags_private_ip_disclosure():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/status",
                                 {"headers": {"content-type": "text/html", "x-backend": "10.0.0.5"},
                                  "status": 200, "text": "upstream 192.168.1.20 and 172.16.5.9 responded"})
    ip = [f for f in out if "Private IP address disclosure" in f["title"]]
    assert ip
    assert ip[0]["severity"] == "low"
    ev = ip[0]["evidence"]
    assert "10.0.0.5" in ev
    assert "192.168.1.20" in ev
    assert "172.16.5.9" in ev


def test_passive_private_ip_ignores_version_strings_and_public_ips():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200,
                                  "text": "Build 10.0.19041.1 on host 8.8.8.8 and 192.168.1.300"})
    # 10.0.19041.1 (version), 8.8.8.8 (public), 192.168.1.300 (octet > 255) must NOT be flagged
    assert not any("Private IP address disclosure" in f["title"] for f in out)


def test_passive_flags_cookie_prefix_misuse():
    from wyrm.security.audit import passive
    # __Host- without Secure and with a Domain → misuse
    bad = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": "x",
                                  "set_cookie": ["__Host-sid=1; Path=/; Domain=app.test"]})
    assert any("__Host- prefix misuse" in f["title"] for f in bad)
    # __Secure- without Secure → misuse
    bad2 = passive.check_response("https://app.test/",
                                  {"headers": {"content-type": "text/html"}, "status": 200, "text": "x",
                                   "set_cookie": ["__Secure-sid=1; Path=/"]})
    assert any("__Secure- prefix misuse" in f["title"] for f in bad2)


def test_passive_flags_graphql_introspection_response():
    from wyrm.security.audit import passive
    body = '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}'
    out = passive.check_response("https://api.test/graphql",
                                 {"headers": {"content-type": "application/json"}, "status": 200, "text": body})
    titles = [f["title"] for f in out]
    assert any("GraphQL endpoint detected" in t for t in titles)
    intro = [f for f in out if "introspection enabled" in f["title"].lower()]
    assert intro
    assert intro[0]["severity"] == "medium"


def test_passive_graphql_data_response_is_not_introspection():
    from wyrm.security.audit import passive
    # an ordinary GraphQL data response (has __typename, no __schema) → endpoint only, no introspection finding
    body = '{"data":{"me":{"__typename":"User","id":"1"}}}'
    out = passive.check_response("https://api.test/graphql",
                                 {"headers": {"content-type": "application/json"}, "status": 200, "text": body})
    assert any("GraphQL endpoint detected" in f["title"] for f in out)
    assert not any("introspection enabled" in f["title"].lower() for f in out)


def test_passive_flags_java_serialized_cookie():
    from wyrm.security.audit import passive
    # a Java serialized object (base64 of AC ED 00 05) in a cookie → insecure-deserialization surface
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": "ok",
                                  "set_cookie": ["state=rO0ABXNyABptZXNzYWdl; Path=/"]})
    f = [x for x in out if "deserialization" in x["title"].lower()]
    assert f
    assert f[0]["severity"] == "high"
    assert "Java" in f[0]["title"]


def test_passive_flags_php_serialized_object_in_body():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200,
                                  "text": 'data = O:8:"stdClass":1:{s:4:"name";s:3:"bob";}'})
    f = [x for x in out if "deserialization" in x["title"].lower()]
    assert f
    assert "PHP" in f[0]["title"]


def test_passive_deserialization_no_false_positive_on_plain_json():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "application/json"}, "status": 200,
                                  "text": '{"user":"rO0 is not a token here","id":5}'})
    assert not any("deserialization" in x["title"].lower() for x in out)
    # correct __Host- usage → no prefix finding
    ok = passive.check_response("https://app.test/",
                                {"headers": {"content-type": "text/html"}, "status": 200, "text": "x",
                                 "set_cookie": ["__Host-sid=1; Path=/; Secure; HttpOnly; SameSite=Lax"]})
    assert not any("prefix misuse" in f["title"] for f in ok)


def test_passive_flags_oauth_authz_weaknesses():
    from wyrm.security.audit import passive

    def oauth(u):
        return passive.check_response(u, {"headers": {"content-type": "text/html"}, "status": 200, "text": "x"})

    # implicit flow + no state + (token, so PKCE N/A)
    imp = oauth("https://idp.t/authorize?response_type=token&client_id=abc&redirect_uri=https://a.t/cb")
    titles = {f["title"] for f in imp}
    assert "OAuth implicit flow (response_type=token)" in titles
    assert "OAuth authorization request without state" in titles
    # code flow with state but no PKCE → only the PKCE finding
    code = oauth("https://idp.t/authorize?response_type=code&client_id=abc&state=xyz&redirect_uri=https://a.t/cb")
    ctitles = {f["title"] for f in code}
    assert "OAuth code flow without PKCE" in ctitles
    assert "OAuth authorization request without state" not in ctitles
    # a secure code+state+PKCE request → no OAuth findings
    ok = oauth("https://idp.t/authorize?response_type=code&client_id=abc&state=xyz&code_challenge=zzz")
    assert not any(f["title"].startswith("OAuth ") for f in ok)
    # a normal page URL → nothing
    assert not any(f["title"].startswith("OAuth ") for f in oauth("https://t/home"))


def test_passive_flags_graphql_endpoint():
    from wyrm.security.audit import passive

    def chk(u, body="x", ct="text/html"):
        return {f["title"] for f in passive.check_response(
            u, {"headers": {"content-type": ct}, "status": 200, "text": body})}

    # by path
    assert "GraphQL endpoint detected" in chk("https://api.t/graphql")
    assert "GraphQL endpoint detected" in chk("https://api.t/graphql/")
    # by response shape — GraphQL error "locations" or __typename
    assert "GraphQL endpoint detected" in chk(
        "https://api.t/q", '{"errors":[{"message":"x","locations":[{"line":1,"column":2}]}]}', "application/json")
    assert "GraphQL endpoint detected" in chk(
        "https://api.t/q", '{"data":{"__typename":"Query"}}', "application/json")
    # an ordinary JSON API with a plain "data" field must NOT trip it
    assert "GraphQL endpoint detected" not in chk(
        "https://api.t/users", '{"data":[{"id":1}]}', "application/json")
    assert "GraphQL endpoint detected" not in chk("https://t/home")


def test_passive_flags_missing_sri():
    from wyrm.security.audit import passive

    def chk(body):
        return {f["title"] for f in passive.check_response(
            "https://site.t/page", {"headers": {"content-type": "text/html"}, "status": 200, "text": body})}

    T = "Third-party resource without Subresource Integrity (SRI)"
    # cross-origin script with no integrity → flagged
    assert T in chk('<script src="https://cdn.other.t/app.js"></script>')
    # cross-origin stylesheet with no integrity → flagged
    assert T in chk('<link rel="stylesheet" href="https://cdn.other.t/a.css">')
    # cross-origin script WITH integrity → not flagged
    assert T not in chk('<script src="https://cdn.other.t/app.js" integrity="sha384-x" crossorigin></script>')
    # same-origin script → not flagged (SRI is about third parties)
    assert T not in chk('<script src="https://site.t/app.js"></script>')
    # a relative script → not flagged
    assert T not in chk('<script src="/app.js"></script>')


def test_passive_flags_prometheus_metrics():
    from wyrm.security.audit import passive

    def chk(body, ct="text/plain"):
        return {f["title"] for f in passive.check_response(
            "https://app.t/metrics", {"headers": {"content-type": ct}, "status": 200, "text": body})}

    T = "Prometheus metrics endpoint exposed"
    assert T in chk("# HELP http_requests_total Total requests\n# TYPE http_requests_total counter\n"
                    "http_requests_total{method=\"get\"} 42\n")
    # ordinary text with a leading '#' heading → not flagged
    assert T not in chk("# My Page\nwelcome", "text/markdown")


def test_passive_flags_token_in_web_storage():
    from wyrm.security.audit import passive

    def chk(body):
        return {f["title"] for f in passive.check_response(
            "https://app.t/", {"headers": {"content-type": "text/html"}, "status": 200, "text": body})}

    T = "Sensitive token stored in Web Storage"
    assert T in chk('<script>localStorage.setItem("authToken", t)</script>')
    assert T in chk('<script>sessionStorage.setItem("jwt", x)</script>')
    # storing a non-sensitive key → not flagged
    assert T not in chk('<script>localStorage.setItem("theme", "dark")</script>')


def test_passive_flags_insecure_websocket():
    from wyrm.security.audit import passive

    def chk(body):
        return {f["title"] for f in passive.check_response(
            "https://app.t/", {"headers": {"content-type": "text/html"}, "status": 200, "text": body})}

    T = "Insecure WebSocket (ws://)"
    assert T in chk('<script>new WebSocket("ws://app.t/live")</script>')
    # wss:// (secure) must NOT be flagged
    assert T not in chk('<script>new WebSocket("wss://app.t/live")</script>')
    assert T not in chk('<html>no sockets here</html>')


def test_passive_flags_api_docs_exposure():
    from wyrm.security.audit import passive

    def chk(u, body="x", ct="text/html"):
        return {f["title"] for f in passive.check_response(
            u, {"headers": {"content-type": ct}, "status": 200, "text": body})}

    T = "API documentation / schema exposed"
    # an OpenAPI JSON doc
    assert T in chk("https://api.t/v3/spec", '{"openapi":"3.0.1","paths":{}}', "application/json")
    # a Swagger UI page
    assert T in chk("https://api.t/docs", "<html><script>SwaggerUIBundle({})</script></html>")
    # by conventional path
    assert T in chk("https://api.t/swagger-ui.html")
    assert T in chk("https://api.t/actuator")
    # an ordinary page/JSON → not flagged
    assert T not in chk("https://t/home", "<html><body>hi</body></html>")
    assert T not in chk("https://api.t/users", '{"data":[{"id":1}]}', "application/json")


def test_passive_flags_mcp_endpoint():
    from wyrm.security.audit import passive

    def chk(u, body="x", ct="application/json"):
        return {f["title"] for f in passive.check_response(
            u, {"headers": {"content-type": ct}, "status": 200, "text": body})}

    T = "MCP (Model Context Protocol) server endpoint detected"
    # by path
    assert T in chk("https://api.t/mcp")
    assert T in chk("https://api.t/mcp/")
    # by JSON-RPC body carrying an MCP method
    assert T in chk("https://api.t/rpc", '{"jsonrpc":"2.0","method":"tools/list","id":1}')
    assert T in chk("https://api.t/rpc", '{"jsonrpc":"2.0","result":{"serverInfo":{"name":"x"}},"id":1}')
    # a plain JSON-RPC call that is NOT MCP → not flagged
    assert T not in chk("https://api.t/rpc", '{"jsonrpc":"2.0","method":"getBalance","id":1}')
    # an ordinary page → not flagged
    assert T not in chk("https://t/home", "<html></html>", "text/html")


def test_passive_detects_baas_backends():
    from wyrm.security.audit import passive

    def scan(text, ct="text/html"):
        return passive.check_response("https://t/app.js",
                                      {"headers": {"content-type": ct}, "status": 200, "text": text})

    fb = scan('var cfg={databaseURL:"https://demo-app.firebaseio.com"};')
    hit = [f for f in fb if f["title"] == "Firebase backend detected"]
    assert hit
    assert "/.json" in hit[0]["evidence"]
    assert any(f["title"] == "Supabase backend detected"
               for f in scan('const url="https://abcdefgh12345678.supabase.co";'))
    bucket = scan('<?xml version="1.0"?><ListBucketResult><Name>loot</Name></ListBucketResult>', ct="application/xml")
    assert any(f["title"] == "Open cloud storage bucket listing" and f["severity"] == "medium" for f in bucket)
    # a plain page → none of these
    assert not any(f["title"] in ("Firebase backend detected", "Supabase backend detected",
                                  "Open cloud storage bucket listing")
                   for f in scan("<p>hello world</p>"))


def test_passive_detects_llm_integration():
    from wyrm.security.audit import passive

    # an OpenAI-style chat completion response body
    body = passive.check_response("https://api.t/chat",
                                  {"headers": {"content-type": "application/json"}, "status": 200,
                                   "text": '{"object":"chat.completion","model":"gpt-4o","choices":[{"message":{}}]}'})
    assert any(f["title"] == "AI/LLM integration detected" and f["severity"] == "info" for f in body)
    # provider response headers
    hdr = passive.check_response("https://api.t/v1",
                                 {"headers": {"content-type": "application/json", "openai-model": "gpt-4o"},
                                  "status": 200, "text": "{}"})
    assert any(f["title"] == "AI/LLM integration detected" for f in hdr)
    # a page that merely mentions openai in prose must NOT trigger (low false positive)
    prose = passive.check_response("https://t/blog",
                                   {"headers": {"content-type": "text/html"}, "status": 200,
                                    "text": "<p>We use OpenAI and Anthropic models in our product.</p>"})
    assert not any(f["title"] == "AI/LLM integration detected" for f in prose)


def test_passive_flags_hsts_without_includesubdomains():
    from wyrm.security.audit import passive

    def hsts(val):
        return passive.check_response("https://t/",
                                      {"headers": {"content-type": "text/html", "strict-transport-security": val},
                                       "status": 200, "text": "x"})

    # strong max-age but no includeSubDomains → flagged (low), not flagged as weak
    out = hsts("max-age=31536000")
    assert any(f["title"] == "HSTS without includeSubDomains" and f["severity"] == "low" for f in out)
    assert not any(f["title"] == "Weak HSTS (short max-age)" for f in out)
    # includeSubDomains present → not flagged
    assert not any(f["title"] == "HSTS without includeSubDomains"
                   for f in hsts("max-age=31536000; includeSubDomains"))
    # weak max-age → only the weak finding, not the subdomains one (avoid double-flagging)
    weak = hsts("max-age=100")
    assert any(f["title"] == "Weak HSTS (short max-age)" for f in weak)
    assert not any(f["title"] == "HSTS without includeSubDomains" for f in weak)


def test_passive_flags_password_field_over_http():
    from wyrm.security.audit import passive
    # password input on an http:// page → high
    bad = passive.check_response("http://t/login",
                                 {"headers": {"content-type": "text/html"}, "status": 200,
                                  "text": '<form><input type="password" name="p"></form>'})
    hit = [f for f in bad if f["title"] == "Password field on a non-HTTPS page"]
    assert hit
    assert hit[0]["severity"] == "high"
    # same page over https → not flagged
    ok = passive.check_response("https://t/login",
                                {"headers": {"content-type": "text/html"}, "status": 200,
                                 "text": '<form><input type="password" name="p"></form>'})
    assert not any(f["title"] == "Password field on a non-HTTPS page" for f in ok)


def test_passive_flags_insecure_form_action():
    from wyrm.security.audit import passive

    def forms(html):
        return passive.check_response("https://t/",
                                      {"headers": {"content-type": "text/html"}, "status": 200, "text": html})

    # login form posting to http:// with a password field → high
    hit = [f for f in forms('<form action="http://t/login" method="post">'
                            '<input type="password" name="p"></form>')
           if f["title"] == "Form submits over plaintext HTTP"]
    assert hit
    assert hit[0]["severity"] == "high"
    assert "password" in hit[0]["evidence"]
    # non-password http form → medium
    med = [f for f in forms('<form action="http://t/search"><input name="q"></form>')
           if f["title"] == "Form submits over plaintext HTTP"]
    assert med
    assert med[0]["severity"] == "medium"
    # https action → not flagged
    assert not any(f["title"] == "Form submits over plaintext HTTP"
                   for f in forms('<form action="https://t/login"><input type="password"></form>'))
    # relative action → not flagged
    assert not any(f["title"] == "Form submits over plaintext HTTP"
                   for f in forms('<form action="/login"><input type="password"></form>'))


def test_passive_flags_weak_csp():
    from wyrm.security.audit import passive

    def chk_csp(csp):
        return passive.check_response("https://t/",
                                      {"headers": {"content-type": "text/html", "content-security-policy": csp},
                                       "status": 200, "text": "<html></html>"})

    # unsafe-inline with no nonce/hash → weak
    hit = [f for f in chk_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")
           if f["title"] == "Weak Content-Security-Policy"]
    assert hit
    assert hit[0]["severity"] == "medium"
    assert "unsafe-inline" in hit[0]["evidence"]
    # unsafe-eval and a wildcard scheme source → weak
    assert any("unsafe-eval" in f["evidence"] for f in chk_csp("script-src 'self' 'unsafe-eval'")
               if f["title"] == "Weak Content-Security-Policy")
    assert any(f["title"] == "Weak Content-Security-Policy" for f in chk_csp("script-src 'self' https:"))
    # unsafe-inline NEUTRALISED by a nonce → not flagged
    assert not any(f["title"] == "Weak Content-Security-Policy"
                   for f in chk_csp("script-src 'self' 'unsafe-inline' 'nonce-abc123'"))
    # a strict policy → not flagged
    assert not any(f["title"] == "Weak Content-Security-Policy"
                   for f in chk_csp("default-src 'none'; script-src 'self'"))
    # base-uri is reported separately: present when omitted, absent when set
    assert any(f["title"] == "CSP missing base-uri restriction" for f in chk_csp("script-src 'self'"))
    assert not any(f["title"] == "CSP missing base-uri restriction"
                   for f in chk_csp("script-src 'self'; base-uri 'none'"))


def test_passive_flags_samesite_none_without_secure():
    from wyrm.security.audit import passive
    bad = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": "x",
                                  "set_cookie": ["sid=1; Path=/; SameSite=None"]})
    hit = [f for f in bad if "SameSite=None without Secure" in f["title"]]
    assert hit
    assert hit[0]["severity"] == "medium"
    # SameSite=None WITH Secure → no such finding
    ok = passive.check_response("https://app.test/",
                                {"headers": {"content-type": "text/html"}, "status": 200, "text": "x",
                                 "set_cookie": ["sid=1; Path=/; SameSite=None; Secure"]})
    assert not any("SameSite=None without Secure" in f["title"] for f in ok)


def test_passive_flags_csp_report_only():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html",
                                              "content-security-policy-report-only": "default-src 'self'"},
                                  "status": 200, "text": "<h1>hi</h1>"})
    assert any("CSP in report-only mode" in f["title"] for f in out)
    assert not any(f["title"] == "Missing Content-Security-Policy" for f in out)   # not double-reported


def test_passive_flags_weak_and_ignores_strong_hsts():
    from wyrm.security.audit import passive
    weak = passive.check_response("https://app.test/",
                                  {"headers": {"content-type": "text/html",
                                               "strict-transport-security": "max-age=86400"},
                                   "status": 200, "text": "<h1>hi</h1>"})
    assert any("Weak HSTS" in f["title"] for f in weak)
    strong = passive.check_response("https://app.test/",
                                    {"headers": {"content-type": "text/html",
                                                 "strict-transport-security": "max-age=31536000; includeSubDomains"},
                                     "status": 200, "text": "<h1>hi</h1>"})
    assert not any("HSTS" in f["title"] for f in strong)


def test_passive_flags_sensitive_url_parameters():
    from wyrm.security.audit import passive
    body = '<a href="/reset?token=abc&password=p">x</a> <img src="/i?api_key=k123">'
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    sp = [f for f in out if "Sensitive data in URL parameter" in f["title"]]
    assert sp
    assert sp[0]["severity"] == "low"
    assert "password" in sp[0]["evidence"]
    assert "api_key" in sp[0]["evidence"]
    # a benign query parameter is not flagged
    ok = passive.check_response("https://app.test/",
                                {"headers": {"content-type": "text/html"}, "status": 200,
                                 "text": '<a href="/search?q=hello&page=2">x</a>'})
    assert not any("Sensitive data in URL parameter" in f["title"] for f in ok)


def test_passive_flags_sql_error_messages():
    from wyrm.security.audit import passive
    for body in ("You have an error in your SQL syntax; check the manual near ''' at line 1",
                 "Unclosed quotation mark after the character string ''.",
                 "Warning: pg_query(): Query failed: ERROR: syntax error",
                 "sqlite3.OperationalError: near \"x\": syntax error"):
        out = passive.check_response("https://app.test/q",
                                     {"headers": {"content-type": "text/html"}, "status": 500, "text": body})
        sql = [f for f in out if "SQL error message disclosed" in f["title"]]
        assert sql, body
        assert sql[0]["severity"] == "medium", body
    # ordinary prose mentioning 'sql' is not flagged
    ok = passive.check_response("https://app.test/",
                                {"headers": {"content-type": "text/html"}, "status": 200,
                                 "text": "Learn SQL in our database tutorial."})
    assert not any("SQL error message" in f["title"] for f in ok)


def test_passive_flags_server_path_disclosure():
    from wyrm.security.audit import passive
    body = ("Fatal error in C:\\inetpub\\wwwroot\\app\\index.php on line 20; "
            "also /var/www/html/config/db.php failed")
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 500, "text": body})
    pd = [f for f in out if "Server path disclosure" in f["title"]]
    assert pd
    assert pd[0]["severity"] == "low"
    ev = pd[0]["evidence"]
    assert "inetpub" in ev
    assert "/var/www/html" in ev


def test_passive_path_disclosure_ignores_web_urls_and_plain_paths():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200,
                                  "text": '<a href="/about/team">x</a> see https://x.test/var/info for /usr/bin'})
    assert not any("Server path disclosure" in f["title"] for f in out)


def test_passive_flags_generator_meta_version():
    from wyrm.security.audit import passive
    out = passive.check_response("https://blog.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200,
                                  "text": '<html><head><meta name="generator" content="WordPress 6.2.1"></head></html>'})
    gen = [f for f in out if "CMS/generator version disclosure" in f["title"]]
    assert gen
    assert "WordPress 6.2.1" in gen[0]["evidence"]
    # a generator with no version (and a non-HTML response) is not flagged
    nover = passive.check_response("https://blog.test/",
                                   {"headers": {"content-type": "text/html"}, "status": 200,
                                    "text": '<meta name="generator" content="Hugo">'})
    assert not any("generator version" in f["title"] for f in nover)


def test_passive_flags_source_map_reference():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/static/app.min.js",
                                 {"headers": {"content-type": "application/javascript"}, "status": 200,
                                  "text": "console.log(1);\n//# sourceMappingURL=app.min.js.map"})
    sm = [f for f in out if "Source map reference exposed" in f["title"]]
    assert sm
    assert sm[0]["severity"] == "low"
    assert "app.min.js.map" in sm[0]["evidence"]
    # an HTML page that merely mentions the string is not JS → not flagged
    html = passive.check_response("https://app.test/",
                                  {"headers": {"content-type": "text/html"}, "status": 200,
                                   "text": "//# sourceMappingURL=x.map"})
    assert not any("Source map" in f["title"] for f in html)


def test_passive_flags_symfony_debug_profiler():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html",
                                              "x-debug-token-link": "/_profiler/abc123"},
                                  "status": 200, "text": "<h1>hi</h1>"})
    dbg = [f for f in out if "Debug profiler exposed" in f["title"]]
    assert dbg
    assert dbg[0]["severity"] == "medium"
    assert "/_profiler/abc123" in dbg[0]["evidence"]


def test_passive_flags_framework_version_headers():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
                                 {"headers": {"content-type": "text/html",
                                              "x-aspnet-version": "4.0.30319",
                                              "x-generator": "Drupal 7 (https://drupal.org)"},
                                  "status": 200, "text": "<h1>hi</h1>"})
    titles = [f["title"] for f in out]
    assert any("X-AspNet-Version" in t for t in titles)
    assert any("X-Generator" in t for t in titles)
    aspnet = [f for f in out if "X-AspNet-Version" in f["title"]]
    assert "4.0.30319" in aspnet[0]["evidence"]
    assert aspnet[0]["severity"] == "info"


def test_passive_flags_null_origin_cors_with_credentials_high():
    from wyrm.security.audit import passive
    out = passive.check_response("https://api.test/me",
                                 {"headers": {"content-type": "application/json",
                                              "access-control-allow-origin": "null",
                                              "access-control-allow-credentials": "true"},
                                  "status": 200, "text": "{}"})
    cors = [f for f in out if "'null' origin allowed with credentials" in f["title"]]
    assert cors
    assert cors[0]["severity"] == "high"


def test_passive_flags_wildcard_cors_with_credentials_medium():
    from wyrm.security.audit import passive
    out = passive.check_response("https://api.test/me",
                                 {"headers": {"content-type": "application/json",
                                              "access-control-allow-origin": "*",
                                              "access-control-allow-credentials": "true"},
                                  "status": 200, "text": "{}"})
    cors = [f for f in out if "wildcard origin with credentials" in f["title"]]
    assert cors
    assert cors[0]["severity"] == "medium"


def test_passive_cors_quiet_when_safe_or_absent():
    from wyrm.security.audit import passive
    # a plain wildcard WITHOUT credentials is common and not flagged
    out = passive.check_response("https://cdn.test/a.js",
                                 {"headers": {"content-type": "application/javascript",
                                              "access-control-allow-origin": "*"},
                                  "status": 200, "text": ""})
    assert not any("CORS" in f["title"] for f in out)
    # no CORS headers at all → nothing
    out2 = passive.check_response("https://api.test/me",
                                  {"headers": {"content-type": "application/json"}, "status": 200, "text": "{}"})
    assert not any("CORS" in f["title"] for f in out2)


def test_passive_flags_missing_coop_on_html_only():
    from wyrm.security.audit import passive
    html = {"content-type": "text/html"}
    # HTML page without COOP → flagged (info)
    out = passive.check_response("https://app.test/", {"headers": html, "status": 200, "text": "<h1>hi</h1>"})
    coop = [f for f in out if "Cross-Origin-Opener-Policy" in f["title"]]
    assert coop
    assert coop[0]["severity"] == "info"
    # COOP present → not flagged
    ok = passive.check_response("https://app.test/",
                                {"headers": {**html, "cross-origin-opener-policy": "same-origin"},
                                 "status": 200, "text": "<h1>hi</h1>"})
    assert not any("Cross-Origin-Opener-Policy" in f["title"] for f in ok)
    # non-HTML (e.g. an API/JSON response) → not flagged, to keep noise down
    js = passive.check_response("https://app.test/data.json",
                                {"headers": {"content-type": "application/json"}, "status": 200, "text": "{}"})
    assert not any("Cross-Origin-Opener-Policy" in f["title"] for f in js)


def test_passive_flags_jwt_without_exp_low():
    from wyrm.security.audit import passive
    tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u1"})   # no exp
    out = passive.check_response("https://api.test/token",
                                 {"headers": {"content-type": "application/json"}, "status": 200,
                                  "text": '{"token":"' + tok + '"}'})
    assert any("without an expiry" in f["title"] for f in out)


def test_passive_normal_jwt_with_exp_is_quiet():
    from wyrm.security.audit import passive
    tok = _make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "u1", "exp": 9999999999})
    out = passive.check_response("https://api.test/token",
                                 {"headers": {"content-type": "application/json"}, "status": 200,
                                  "text": '{"token":"' + tok + '"}'})
    assert not any("JWT" in f["title"] for f in out)


def test_passive_flags_post_form_without_csrf_token():
    from wyrm.security.audit import passive
    body = '<html><body><form method="post" action="/transfer"><input name="amount"><button>Go</button></form></body></html>'
    out = passive.check_response("https://bank.test/pay",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    assert any("anti-CSRF token" in f["title"] for f in out)


def test_passive_post_form_with_token_is_clean():
    from wyrm.security.audit import passive
    body = ('<form method="post"><input type="hidden" name="csrf_token" value="abc123">'
            '<input name="amount"></form>')
    out = passive.check_response("https://bank.test/pay",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    assert not any("anti-CSRF token" in f["title"] for f in out)


def test_passive_get_form_not_flagged_for_csrf():
    from wyrm.security.audit import passive
    body = '<form method="get" action="/search"><input name="q"></form>'
    out = passive.check_response("https://site.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    assert not any("anti-CSRF token" in f["title"] for f in out)


def test_passive_flags_werkzeug_debugger():
    from wyrm.security.audit import passive
    body = "<html><body>Werkzeug Debugger<div>The debugger caught an exception</div></body></html>"
    out = passive.check_response("https://app.test/boom",
                                 {"headers": {"content-type": "text/html"}, "status": 500, "text": body})
    dbg = [f for f in out if "debugger" in f["title"].lower()]
    assert dbg
    assert dbg[0]["severity"] == "high"


def test_passive_flags_phpinfo():
    from wyrm.security.audit import passive
    body = "<title>phpinfo()</title><table><tr><td>PHP Version </td><td>8.1.0</td></tr></table>"
    out = passive.check_response("https://app.test/info.php",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    assert any("phpinfo" in f["title"].lower() for f in out)


def test_passive_normal_error_page_not_flagged_as_debugger():
    from wyrm.security.audit import passive
    body = "<html><body>Sorry, something went wrong. Please try again later.</body></html>"
    out = passive.check_response("https://app.test/err",
                                 {"headers": {"content-type": "text/html"}, "status": 500, "text": body})
    assert not [f for f in out if "debugger" in f["title"].lower() or "phpinfo" in f["title"].lower()]


def test_passive_detects_active_mixed_content():
    from wyrm.security.audit import passive
    body = '<html><head><script src="http://cdn.evil/x.js"></script></head><body>hi</body></html>'
    out = passive.check_response("https://secure.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    mc = [f for f in out if "Mixed content" in f["title"]]
    assert mc
    assert mc[0]["severity"] == "medium"


def test_passive_https_only_resources_no_mixed_content():
    from wyrm.security.audit import passive
    body = '<html><head><script src="https://cdn.ok/x.js"></script><img src="http://cdn/x.png"></head></html>'
    out = passive.check_response("https://secure.test/",
                                 {"headers": {"content-type": "text/html"}, "status": 200, "text": body})
    # an http img is passive mixed content (not flagged by this active-resource check); the https script is fine
    assert not [f for f in out if "Mixed content" in f["title"]]


def test_passive_clean_response_has_no_secret_findings():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/clean.js",
                                 {"headers": {"content-type": "application/javascript",
                                              "content-security-policy": "default-src 'self'",
                                              "x-content-type-options": "nosniff",
                                              "strict-transport-security": "max-age=1"},
                                  "status": 200, "text": "console.log('hello world');"})
    assert not [f for f in out if f["title"].startswith("Secret exposed")]


def test_scan_respects_request_budget():
    from wyrm.security.audit import engine
    calls = [0]

    def send(method, url, headers, body):
        calls[0] += 1
        return {"status": 200, "headers": {}, "text": "ok", "location": "", "url": url}

    req = {"method": "GET", "url": "https://t.test/p?a=1&b=2&c=3&d=4", "headers": {}, "body": ""}
    # a tiny budget must stop the scan early (unbounded this would be hundreds of requests for 4 params x N checks)
    engine.scan(req, send, checks=chk.standard(time_based=False), passive=False, max_requests=5)
    assert calls[0] <= 20, f"budget not honoured: {calls[0]} requests sent"


def test_every_builtin_check_key_has_remediation_advice():
    from wyrm.security.audit import advice
    keys = {c.key for c in chk.standard(time_based=True)}
    keys.add("passive")   # passive response findings share one advice entry
    for k in sorted(keys):
        text, refs = advice.advice(k)
        assert text, f"check key '{k}' has no remediation advice (report would be incomplete)"


def test_fast_and_thorough_sets_match_except_time_based_probes():
    thorough = {type(c).__name__ for c in chk.standard(time_based=True)}
    fast = {type(c).__name__ for c in chk.standard(time_based=False)}
    assert thorough == fast   # same checks; the time-based ones just go inert at Fast (run() returns None)


def test_engine_end_to_end_finds_multiple_vuln_classes():
    """A deliberately vulnerable fake app: reflects input (XSS), errors on a quote (SQLi), and reflects the
    Origin with credentials (CORS). The full engine (insertion points + all checks + passive + request-level)
    should surface all three."""
    from urllib.parse import urlsplit, parse_qsl
    from wyrm.security.audit import engine

    def vuln_send(method, url, headers, body):
        text = "<html><body>"
        H = {}
        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            text += f"<div>{v}</div>"                       # reflects unescaped -> XSS
            if "'" in v:
                text += "You have an error in your SQL syntax; check the manual that corresponds to your MySQL"
        origin = headers.get("Origin")
        if origin:                                          # reflects arbitrary Origin + credentials -> CORS
            H["access-control-allow-origin"] = origin
            H["access-control-allow-credentials"] = "true"
        return {"status": 200, "headers": H, "text": text + "</body></html>", "location": "", "url": url}

    findings = engine.scan({"method": "GET", "url": "https://vuln.test/page?q=hello", "headers": {}, "body": ""},
                           vuln_send, passive=True)
    found = {f["check"] for f in findings}
    assert "xss" in found, found
    assert "sqli" in found, found
    assert "cors" in found, found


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


# ---------------------------------------------------------------- NoSQL injection
def test_nosql_error_based_detected():
    c = chk.NoSqlInjection()
    def send(url, headers, body):
        # the error-based payloads append characters that break a string-built Mongo query
        err = any(p in url for p in ("%27%22%7B", "'\"{", "return true", "%7C%7C"))
        text = "MongoServerError: unterminated string" if ("'" in url or '"' in url or "||" in url) else "ok"
        return {"status": 200, "headers": {}, "text": text, "location": "", "url": url}
    base = {"status": 200, "headers": {}, "text": "ok", "location": "", "url": "http://t/?q=1"}
    f = c.run({"loc": "query", "name": "q", "value": "1"}, lambda p: ("http://t/?q=" + p, {}, None),
              send, baseline=base, rand="abc")
    assert f is not None
    assert f["check"] == "nosqli"
    assert f["severity"] == "high"


def test_nosql_boolean_based_detected():
    c = chk.NoSqlInjection()
    base_text = "welcome user " * 50
    def send(url, headers, body):
        # TRUE expression ("1'=='1" / "1\"==\"1") returns the original page; FALSE ("=='2") returns a short page
        true_hit = ("1'=='1" in url) or ('1"=="1' in url)
        false_hit = ("1'=='2" in url) or ('1"=="2' in url)
        if true_hit:
            text = base_text
        elif false_hit:
            text = "no results"
        else:
            text = base_text
        return {"status": 200, "headers": {}, "text": text, "location": "", "url": url}
    base = {"status": 200, "headers": {}, "text": base_text, "location": "", "url": "http://t/?q=x"}
    f = c.run({"loc": "query", "name": "q", "value": "x"}, lambda p: ("http://t/?q=" + p, {}, None),
              send, baseline=base, rand="abc")
    assert f is not None
    assert f["check"] == "nosqli"


def test_nosql_no_false_positive_on_stable_page():
    c = chk.NoSqlInjection()
    def send(url, headers, body):
        return {"status": 200, "headers": {}, "text": "same page always", "location": "", "url": url}
    base = {"status": 200, "headers": {}, "text": "same page always", "location": "", "url": "http://t/?q=1"}
    assert c.run({"loc": "query", "name": "q", "value": "1"}, lambda p: ("http://t/?q=" + p, {}, None),
                 send, baseline=base, rand="abc") is None


def test_nosqli_registered_in_standard_set():
    assert any(getattr(c, "key", "") == "nosqli" for c in chk.standard(True))


# ---------------------------------------------------------------- LDAP injection
def test_ldap_injection_error_based_detected():
    c = chk.LdapInjection()
    def send(url, headers, body):
        text = "javax.naming.NameNotFoundException: bad filter" if ")(" in url or "|&" in url else "ok"
        return {"status": 200, "headers": {}, "text": text, "location": "", "url": url}
    base = {"status": 200, "headers": {}, "text": "ok", "location": "", "url": "http://t/?u=a"}
    f = c.run({"loc": "query", "name": "u", "value": "a"}, lambda p: ("http://t/?u=" + p, {}, None),
              send, baseline=base, rand="abc")
    assert f is not None
    assert f["check"] == "ldapi"
    assert f["severity"] == "high"


def test_ldap_no_finding_without_error():
    c = chk.LdapInjection()
    send = lambda url, h, b: {"status": 200, "headers": {}, "text": "normal page", "location": "", "url": url}
    base = {"status": 200, "headers": {}, "text": "normal page", "location": "", "url": "http://t/?u=a"}
    assert c.run({"loc": "query", "name": "u", "value": "a"}, lambda p: ("http://t/?u=" + p, {}, None),
                 send, baseline=base, rand="abc") is None


def test_ldapi_registered_in_standard_set():
    assert any(getattr(c, "key", "") == "ldapi" for c in chk.standard(True))


# ---------------------------------------------------------------- XPath injection
def test_xpath_injection_error_based_detected():
    c = chk.XpathInjection()
    def send(url, headers, body):
        text = "XPathException: A closing bracket expected" if ("'" in url or '"' in url or "1=1" in url) else "ok"
        return {"status": 200, "headers": {}, "text": text, "location": "", "url": url}
    base = {"status": 200, "headers": {}, "text": "ok", "location": "", "url": "http://t/?u=a"}
    f = c.run({"loc": "query", "name": "u", "value": "a"}, lambda p: ("http://t/?u=" + p, {}, None),
              send, baseline=base, rand="abc")
    assert f is not None
    assert f["check"] == "xpathi"
    assert f["severity"] == "high"


def test_xpathi_registered_in_standard_set():
    assert any(getattr(c, "key", "") == "xpathi" for c in chk.standard(True))


# ---------------------------------------------------------------- dangerous HTTP methods
def _method_send(responses):
    """Fake bound-send with a .send_method(m,u,h,b) that returns responses[method]."""
    def bound(u, h, b):
        return responses.get("GET")
    def sm(m, u, h, b):
        r = responses.get(m)
        return r(h) if callable(r) else r
    bound.send_method = sm
    return bound


def test_trace_xst_detected():
    c = chk.DangerousHttpMethods()
    resp = {"GET": {"status": 200, "headers": {}, "text": "", "url": "http://t/"},
            "TRACE": lambda h: {"status": 200, "headers": {},
                                "text": "TRACE / HTTP/1.1\n" + next(k for k in h if k.lower().startswith("x-wyrm")) + ": 1",
                                "url": "http://t/"}}
    f = c.run_request("GET", "http://t/", {}, "", _method_send(resp), {}, "abc123")
    assert f is not None
    assert f["check"] == "http-methods"
    assert f["severity"] == "medium"


def test_options_reports_risky_methods():
    c = chk.DangerousHttpMethods()
    resp = {"GET": {"status": 200, "headers": {}, "text": "", "url": "http://t/"},
            "TRACE": {"status": 405, "headers": {}, "text": "", "url": "http://t/"},
            "OPTIONS": {"status": 200, "headers": {"allow": "GET, POST, PUT, DELETE"}, "text": "", "url": "http://t/"}}
    f = c.run_request("GET", "http://t/", {}, "", _method_send(resp), {}, "abc123")
    assert f is not None
    assert "PUT" in f["evidence"]
    assert "DELETE" in f["evidence"]


def test_http_methods_quiet_when_safe():
    c = chk.DangerousHttpMethods()
    resp = {"GET": {"status": 200, "headers": {}, "text": "", "url": "http://t/"},
            "TRACE": {"status": 405, "headers": {}, "text": "", "url": "http://t/"},
            "OPTIONS": {"status": 200, "headers": {"allow": "GET, POST, HEAD"}, "text": "", "url": "http://t/"}}
    assert c.run_request("GET", "http://t/", {}, "", _method_send(resp), {}, "abc123") is None


def test_http_methods_registered():
    assert any(getattr(c, "key", "") == "http-methods" for c in chk.standard(True))


# ---------------------------------------------------------------- CSRF enforcement
def test_csrf_not_enforced_detected():
    c = chk.CsrfTokenEnforcement()
    base = {"status": 200, "headers": {}, "text": "Saved! " * 40, "url": "http://t/save"}
    def send(u, h, b):
        # server accepts the request even with the token blanked → same success page
        return {"status": 200, "headers": {}, "text": "Saved! " * 40, "url": u}
    f = c.run_request("POST", "http://t/save", {"content-type": "application/x-www-form-urlencoded"},
                      "name=bob&csrf_token=abc123", send, base, "r")
    assert f is not None
    assert f["check"] == "csrf"
    assert f["severity"] == "medium"


def test_csrf_enforced_no_finding():
    c = chk.CsrfTokenEnforcement()
    base = {"status": 200, "headers": {}, "text": "Saved! " * 40, "url": "http://t/save"}
    def send(u, h, b):
        return {"status": 403, "headers": {}, "text": "Forbidden: bad CSRF token", "url": u}
    assert c.run_request("POST", "http://t/save", {"content-type": "application/x-www-form-urlencoded"},
                         "name=bob&csrf_token=abc123", send, base, "r") is None


def test_csrf_skipped_without_token_field():
    c = chk.CsrfTokenEnforcement()
    base = {"status": 200, "headers": {}, "text": "ok", "url": "http://t/"}
    assert c.run_request("POST", "http://t/", {"content-type": "application/x-www-form-urlencoded"},
                         "name=bob&age=3", lambda u, h, b: base, base, "r") is None


def test_csrf_registered():
    assert any(getattr(c, "key", "") == "csrf" for c in chk.standard(True))


# ---------------------------------------------------------------- sensitive files
def _file_send(files):
    """bound-send whose .send_method('GET',u,..) returns a 200 with body for paths in `files`, else 404."""
    def bound(u, h, b):
        return {"status": 200, "headers": {}, "text": "", "url": u}
    def sm(m, u, h, b):
        for path, body in files.items():
            if u.endswith(path):
                return {"status": 200, "headers": {}, "text": body, "url": u}
        return {"status": 404, "headers": {}, "text": "not found", "url": u}
    bound.send_method = sm
    return bound


def test_exposed_git_detected():
    c = chk.SensitiveFiles()
    f = c.run_request("GET", "https://t/app", {}, "", _file_send({"/.git/HEAD": "ref: refs/heads/main\n"}),
                      {}, "r")
    assert f is not None
    assert f["check"] == "exposed-file"
    assert f["param"] == "/.git/HEAD"


def test_exposed_env_detected():
    c = chk.SensitiveFiles()
    f = c.run_request("GET", "https://t/", {}, "", _file_send({"/.env": "SECRET_KEY=abc\nDB_PASS=x\n"}), {}, "r")
    assert f is not None
    assert f["severity"] == "high"


def test_exposed_modern_iac_files_detected():
    c = chk.SensitiveFiles()
    f = c.run_request("GET", "https://t/", {}, "",
                      _file_send({"/terraform.tfstate": '{"terraform_version":"1.6.0","resources":[]}'}), {}, "r")
    assert f is not None
    assert f["severity"] == "high"
    assert f["param"] == "/terraform.tfstate"

    c2 = chk.SensitiveFiles()
    f2 = c2.run_request("GET", "https://t2/", {}, "",
                        _file_send({"/.npmrc": "//registry.npmjs.org/:_authToken=abc123"}), {}, "r")
    assert f2 is not None
    assert f2["param"] == "/.npmrc"


def test_no_false_positive_on_spa_catchall():
    c = chk.SensitiveFiles()
    # every path returns a 200 HTML app shell with no signature match → nothing flagged
    def bound(u, h, b): return {"status": 200, "headers": {}, "text": "<html>app</html>", "url": u}
    def sm(m, u, h, b): return {"status": 200, "headers": {}, "text": "<html>app</html>", "url": u}
    bound.send_method = sm
    assert c.run_request("GET", "https://t/", {}, "", bound, {}, "r") is None


def test_exposed_file_probes_each_origin_once():
    c = chk.SensitiveFiles()
    send = _file_send({"/.git/HEAD": "ref: refs/heads/main"})
    assert c.run_request("GET", "https://t/a", {}, "", send, {}, "r") is not None
    assert c.run_request("GET", "https://t/b", {}, "", send, {}, "r") is None   # same origin: not re-probed


def test_exposed_file_registered():
    assert any(getattr(c, "key", "") == "exposed-file" for c in chk.standard(True))


def test_catalog_lists_distinct_checks():
    cat = chk.catalog()
    assert "NoSQL injection" in cat
    assert "XPath injection" in cat
    assert "Sensitive file exposed" in cat
    assert cat.count("SQL injection") == 1          # error/blind variants collapse to one entry
    assert len(cat) == len(set(cat))
    assert len(cat) >= 15


# ---------------------------------------------------------------- passive: subdomain takeover
def test_subdomain_takeover_fingerprints():
    from wyrm.security.audit import passive
    for body in ["<Code>NoSuchBucket</Code>", "There isn't a GitHub Pages site here.", "Heroku | No such app"]:
        r = {"status": 404, "headers": {}, "text": body, "set_cookie": []}
        titles = [f["title"] for f in passive.check_response("https://sub.t/", r)]
        assert any("subdomain takeover" in t.lower() for t in titles), (body, titles)
        hit = next(f for f in passive.check_response("https://sub.t/", r) if "takeover" in f["title"].lower())
        assert hit["severity"] == "high"


def test_subdomain_takeover_no_false_positive():
    from wyrm.security.audit import passive
    r = {"status": 404, "headers": {}, "text": "<html>Page not found</html>", "set_cookie": []}
    assert not any("takeover" in f["title"].lower() for f in passive.check_response("https://t/", r))


# ---------------------------------------------------------------- JWT alg:none
def _mk_bearer_jwt(payload):
    import base64, json
    def b(d): return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return b({"alg": "HS256", "typ": "JWT"}) + "." + b(payload) + ".sIgNaTuRe"


def test_jwt_none_accepted_flagged():
    c = chk.JwtNoneAlg()
    jwt = _mk_bearer_jwt({"sub": "admin"})
    base = {"status": 200, "headers": {}, "text": "Welcome admin " * 30, "url": "http://t/me"}
    def send(u, h, b):
        # server accepts the forged alg:none token → same success page
        return {"status": 200, "headers": {}, "text": "Welcome admin " * 30, "url": u}
    f = c.run_request("GET", "http://t/me", {"Authorization": "Bearer " + jwt}, "", send, base, "r")
    assert f is not None
    assert f["check"] == "jwt-none"
    assert f["severity"] == "high"


def test_jwt_none_rejected_no_finding():
    c = chk.JwtNoneAlg()
    jwt = _mk_bearer_jwt({"sub": "admin"})
    base = {"status": 200, "headers": {}, "text": "Welcome admin " * 30, "url": "http://t/me"}
    def send(u, h, b):
        return {"status": 401, "headers": {}, "text": "Unauthorized", "url": u}
    assert c.run_request("GET", "http://t/me", {"Authorization": "Bearer " + jwt}, "", send, base, "r") is None


def test_jwt_none_skipped_without_token():
    c = chk.JwtNoneAlg()
    base = {"status": 200, "headers": {}, "text": "ok", "url": "http://t/"}
    assert c.run_request("GET", "http://t/", {}, "", lambda u, h, b: base, base, "r") is None


def test_jwt_none_registered():
    assert any(getattr(c, "key", "") == "jwt-none" for c in chk.standard(True))


# ---------------------------------------------------------------- JWT weak/known secret
def _hs_jwt(payload, secret, alg="HS256"):
    import base64, hashlib, hmac, json
    def b(raw): return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    header = b(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = b(json.dumps(payload).encode())
    sig = b(hmac.new(secret.encode(), (header + "." + body).encode(), digest).digest())
    return header + "." + body + "." + sig


def test_jwt_weak_secret_detected():
    c = chk.JwtWeakSecret()
    jwt = _hs_jwt({"sub": "admin"}, "secret")   # a secret in the known list
    f = c.run_request("GET", "http://t/me", {"Authorization": "Bearer " + jwt}, "", lambda *a: None, None, "r")
    assert f is not None
    assert f["check"] == "jwt-weak-secret"
    assert f["severity"] == "high"
    assert "secret" in f["payload"]


def test_jwt_weak_secret_in_cookie_detected():
    c = chk.JwtWeakSecret()
    jwt = _hs_jwt({"sub": "u1"}, "changeme", alg="HS512")
    f = c.run_request("GET", "http://t/", {"Cookie": "session=" + jwt}, "", lambda *a: None, None, "r")
    assert f is not None
    assert f["check"] == "jwt-weak-secret"


def test_jwt_strong_secret_no_finding():
    c = chk.JwtWeakSecret()
    jwt = _hs_jwt({"sub": "admin"}, "F3q!x8Zk2v$Lp9wR7nT1cYh6bG4dMs0")   # not in the list
    assert c.run_request("GET", "http://t/me", {"Authorization": "Bearer " + jwt}, "", lambda *a: None, None, "r") is None


def test_jwt_weak_secret_skips_rs256():
    c = chk.JwtWeakSecret()
    # an RS256 token has no shared secret to guess — must be ignored even if the sig happens to be present
    jwt = _mk_bearer_jwt({"sub": "admin"}).split(".")
    import base64, json
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    rs = hdr + "." + jwt[1] + "." + jwt[2]
    assert c.run_request("GET", "http://t/me", {"Authorization": "Bearer " + rs}, "", lambda *a: None, None, "r") is None


def test_jwt_weak_secret_registered():
    assert any(getattr(c, "key", "") == "jwt-weak-secret" for c in chk.standard(True))


# ---------------------------------------------------------------- web cache deception
def _wcd_send(css_resp, plain_resp):
    """bound-send whose .send_method('GET', u, ..) returns css_resp for a .css URL, else plain_resp."""
    def bound(u, h, b):
        return {"status": 200, "headers": {}, "text": "", "url": u}
    def sm(m, u, h, b):
        return css_resp if u.endswith(".css") else plain_resp
    bound.send_method = sm
    return bound


_WCD_PAGE = "<html>Welcome back, admin — your private dashboard</html>" * 5


def test_web_cache_deception_detected():
    c = chk.WebCacheDeception()
    base = {"status": 200, "headers": {}, "text": _WCD_PAGE, "url": "https://t/account"}
    # the .css URL serves the real page AND is cacheable; a plain bogus path 404s (not an SPA catch-all)
    css = {"status": 200, "headers": {"cache-control": "public, max-age=600"}, "text": _WCD_PAGE, "url": "https://t/account/x.css"}
    plain = {"status": 404, "headers": {}, "text": "Not found", "url": "https://t/account/x"}
    f = c.run_request("GET", "https://t/account", {}, "", _wcd_send(css, plain), base, "r1")
    assert f is not None
    assert f["check"] == "cache-deception"
    assert f["severity"] == "medium"
    assert ".css" in f["payload"]


def test_web_cache_deception_quiet_when_not_cacheable():
    c = chk.WebCacheDeception()
    base = {"status": 200, "headers": {}, "text": _WCD_PAGE, "url": "https://t/account"}
    # serves the page back, but explicitly private/no-store → no shared-cache risk
    css = {"status": 200, "headers": {"cache-control": "private, no-store"}, "text": _WCD_PAGE, "url": "https://t/account/x.css"}
    plain = {"status": 404, "headers": {}, "text": "Not found", "url": "https://t/account/x"}
    assert c.run_request("GET", "https://t/account", {}, "", _wcd_send(css, plain), base, "r2") is None


def test_web_cache_deception_quiet_on_spa_catchall():
    c = chk.WebCacheDeception()
    base = {"status": 200, "headers": {}, "text": _WCD_PAGE, "url": "https://t/account"}
    # both the .css URL and a plain bogus path return the same app shell → SPA catch-all, not deception
    hdr = {"cache-control": "public, max-age=600"}
    css = {"status": 200, "headers": hdr, "text": _WCD_PAGE, "url": "https://t/account/x.css"}
    plain = {"status": 200, "headers": hdr, "text": _WCD_PAGE, "url": "https://t/account/x"}
    assert c.run_request("GET", "https://t/account", {}, "", _wcd_send(css, plain), base, "r3") is None


def test_web_cache_deception_skips_bare_origin():
    c = chk.WebCacheDeception()
    base = {"status": 200, "headers": {}, "text": _WCD_PAGE, "url": "https://t/"}
    # no real resource path (just "/") → nothing to confuse, skip
    sent = []
    def bound(u, h, b): return base
    def sm(m, u, h, b):
        sent.append(u)
        return {"status": 404, "headers": {}, "text": "", "url": u}
    bound.send_method = sm
    assert c.run_request("GET", "https://t/", {}, "", bound, base, "r4") is None
    assert sent == []   # short-circuits before sending any probe


def test_web_cache_deception_registered():
    assert any(getattr(c, "key", "") == "cache-deception" for c in chk.standard(True))


def test_every_check_is_well_formed():
    from wyrm.security.audit import advice as _advice
    for c in chk.standard(True):
        assert getattr(c, "key", None), f"{type(c).__name__} missing key"
        assert getattr(c, "title", None), f"{type(c).__name__} missing title"
        assert getattr(c, "severity", None) in ("critical", "high", "medium", "low", "info"), type(c).__name__
        assert hasattr(c, "run") or hasattr(c, "run_request"), f"{type(c).__name__} has no run/run_request"
        tip, refs = _advice.advice(c.key)
        assert tip, f"no remediation advice for check key {c.key!r}"
        assert isinstance(refs, list), f"no remediation advice for check key {c.key!r}"


# ================================================================ advanced batch (10 features)
# ---- active: cookie injection (reflected into Set-Cookie) ----
def test_cookie_injection_detected():
    c = chk.CookieInjection()
    def send(u, h, b):
        return {"status": 200, "headers": {"set-cookie": f"pref={u.split('=')[-1]}; Path=/"}, "text": "", "url": u}
    build = lambda v: (f"http://t/p?x={v}", {}, None)
    f = c.run({"loc": "query", "name": "x", "value": "1"}, build, send, None, "abc")
    assert f is not None
    assert f["check"] == "cookie-injection"

def test_cookie_injection_clean_when_not_reflected():
    c = chk.CookieInjection()
    send = lambda u, h, b: {"status": 200, "headers": {"set-cookie": "sid=fixed; Path=/"}, "text": "", "url": u}
    build = lambda v: (f"http://t/p?x={v}", {}, None)
    assert c.run({"loc": "query", "name": "x", "value": "1"}, build, send, None, "abc") is None


# ---- active: reflected XSS (context-aware: firm only when the context-breaking chars survive unescaped) ----
def _xss_target(render):
    """Fake app that reflects the injected 'x' value through `render(value)` into a chosen HTML context."""
    def send(u, h, b):
        val = u.split("x=", 1)[-1]
        return {"status": 200, "headers": {}, "text": render(val), "url": u}
    return send

_XSS_BUILD = lambda v: (f"http://t/p?x={v}", {}, None)
_XSS_POINT = {"loc": "query", "name": "x", "value": "hi"}

def test_xss_html_text_context_firm():
    c = chk.ReflectedXSS()
    send = _xss_target(lambda v: f"<html><body><div>{v}</div></body></html>")
    f = c.run(_XSS_POINT, _XSS_BUILD, send, None, "abc")
    assert f is not None and f["check"] == "xss" and f["confidence"] == "firm"

def test_xss_double_quoted_attribute_context_firm():
    # the OLD <img>-in-body check could not see this; the quote must survive unescaped to be firm
    c = chk.ReflectedXSS()
    send = _xss_target(lambda v: f'<input type=text value="{v}">')
    f = c.run(_XSS_POINT, _XSS_BUILD, send, None, "abc")
    assert f is not None and f["confidence"] == "firm"
    assert "attribute" in f["evidence"].lower()

def test_xss_js_string_context_firm():
    c = chk.ReflectedXSS()
    send = _xss_target(lambda v: f"<script>var q='{v}';render(q);</script>")
    f = c.run(_XSS_POINT, _XSS_BUILD, send, None, "abc")
    assert f is not None and f["confidence"] == "firm"

def test_xss_encoded_reflection_stays_quiet():
    # correct output-encoding (the safe case) must NOT be reported -> false-positive guard
    import html as _html
    c = chk.ReflectedXSS()
    send = _xss_target(lambda v: f"<h2>Results: {_html.escape(v)}</h2>")
    assert c.run(_XSS_POINT, _XSS_BUILD, send, None, "abc") is None

def test_xss_not_reflected_stays_quiet():
    c = chk.ReflectedXSS()
    send = _xss_target(lambda v: "<h2>static page, nothing reflected</h2>")
    assert c.run(_XSS_POINT, _XSS_BUILD, send, None, "abc") is None

def test_xss_quote_only_breakout_is_tentative():
    # app strips angle brackets but leaves a double-quote raw: dangerous, but a full break-out can't be confirmed
    c = chk.ReflectedXSS()
    def render(v):
        v = v.replace("<", "").replace(">", "")   # strips brackets, keeps quotes
        return f'<input value="{v}">'
    f = c.run(_XSS_POINT, _XSS_BUILD, _xss_target(render), None, "abc")
    assert f is not None and f["confidence"] == "tentative"


# ---- active: induced verbose error / stack trace ----
def test_induced_error_detected():
    c = chk.InducedError()
    def send(u, h, b):
        bad = any(s in u for s in ("'\"\\", "[]", "%00", "{{"))
        return {"status": 500, "headers": {}, "url": u,
                "text": "Traceback (most recent call last): File app.py line 9" if bad else "ok"}
    build = lambda v: (f"http://t/p?x={v}", {}, None)
    base = {"status": 200, "headers": {}, "text": "ok", "url": "http://t/p?x=1"}
    f = c.run({"loc": "query", "name": "x", "value": "1"}, build, send, base, "abc")
    assert f is not None
    assert f["check"] == "verbose-error"

def test_induced_error_skips_when_baseline_already_errors():
    c = chk.InducedError()
    send = lambda u, h, b: {"status": 500, "headers": {}, "text": "Traceback (most recent call last):", "url": u}
    build = lambda v: (f"http://t/p?x={v}", {}, None)
    base = {"status": 500, "headers": {}, "text": "Traceback (most recent call last):", "url": "http://t/p?x=1"}
    assert c.run({"loc": "query", "name": "x", "value": "1"}, build, send, base, "abc") is None


# ---- active: IP-based access-control bypass via forwarded header ----
def test_ip_auth_bypass_detected():
    c = chk.ForwardedIpAuthBypass()
    base = {"status": 403, "headers": {}, "text": "Forbidden", "url": "http://t/admin"}
    def send(u, h, b):
        return {"status": 200 if any(k.lower() == "x-forwarded-for" for k in h) else 403,
                "headers": {}, "text": "ok", "url": u}
    f = c.run_request("GET", "http://t/admin", {}, "", send, base, "abc")
    assert f is not None
    assert f["check"] == "ip-auth-bypass"
    assert f["severity"] == "high"

def test_ip_auth_bypass_skips_when_not_denied():
    c = chk.ForwardedIpAuthBypass()
    base = {"status": 200, "headers": {}, "text": "ok", "url": "http://t/x"}
    assert c.run_request("GET", "http://t/x", {}, "", lambda *a: base, base, "abc") is None


# ---- active: GraphQL CSRF (executes over GET) ----
def test_graphql_csrf_detected():
    c = chk.GraphqlCsrf()
    def send(m, u, h, b):
        return {"status": 200, "headers": {}, "text": '{"data":{"__typename":"Query"}}', "url": u}
    bound = lambda u, h, b: send("GET", u, h, b)
    bound.send_method = send
    f = c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}', bound, None, "abc")
    assert f is not None
    assert f["check"] == "graphql-csrf"

def test_graphql_csrf_clean_when_get_rejected():
    c = chk.GraphqlCsrf()
    def send(m, u, h, b):
        return {"status": 400, "headers": {}, "text": '{"errors":[{"message":"GET not allowed"}]}', "url": u}
    bound = lambda u, h, b: send("GET", u, h, b)
    bound.send_method = send
    assert c.run_request("POST", "https://api.test/graphql", {}, '{"query":"{me{id}}"}', bound, None, "abc") is None


# ---- active: JSONP / XSSI ----
def test_jsonp_xssi_detected():
    c = chk.JsonpXssi()
    def send(m, u, h, b):
        if "callback=wyrmcb" in u:
            cb = u.split("callback=")[-1].split("&")[0]
            return {"status": 200, "headers": {"content-type": "application/javascript"},
                    "text": f'{cb}({{"user":"admin"}});', "url": u}
        return {"status": 200, "headers": {}, "text": "{}", "url": u}
    bound = lambda u, h, b: send("GET", u, h, b)
    bound.send_method = send
    f = c.run_request("GET", "https://api.test/data", {}, "", bound, None, "abc")
    assert f is not None
    assert f["check"] == "jsonp-xssi"

def test_jsonp_xssi_clean_plain_json():
    c = chk.JsonpXssi()
    def send(m, u, h, b):
        return {"status": 200, "headers": {"content-type": "application/json"}, "text": '{"user":"admin"}', "url": u}
    bound = lambda u, h, b: send("GET", u, h, b)
    bound.send_method = send
    assert c.run_request("GET", "https://api.test/data", {}, "", bound, None, "abc") is None


def test_new_active_checks_registered_and_have_advice():
    from wyrm.security.audit import advice
    for key in ("cookie-injection", "verbose-error", "ip-auth-bypass", "graphql-csrf", "jsonp-xssi"):
        assert any(getattr(c, "key", "") == key for c in chk.standard(True)), key
        assert advice.advice(key)[0], key


# ---- passive: reverse tabnabbing ----
def test_passive_reverse_tabnabbing():
    from wyrm.security.audit import passive
    bad = passive.check_response("https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200,
         "text": '<a target="_blank" href="https://evil.test/">x</a>'})
    assert any("Reverse tabnabbing" in f["title"] for f in bad)
    ok = passive.check_response("https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200,
         "text": '<a target="_blank" rel="noopener noreferrer" href="https://ok.test/">x</a>'})
    assert not any("Reverse tabnabbing" in f["title"] for f in ok)


# ---- passive: password field autocomplete ----
def test_passive_password_autocomplete():
    from wyrm.security.audit import passive
    bad = passive.check_response("https://app.test/login",
        {"headers": {"content-type": "text/html"}, "status": 200, "text": '<input type="password" name="p">'})
    assert any("autocomplete enabled" in f["title"] for f in bad)
    ok = passive.check_response("https://app.test/login",
        {"headers": {"content-type": "text/html"}, "status": 200,
         "text": '<input type="password" name="p" autocomplete="new-password">'})
    assert not any("autocomplete enabled" in f["title"] for f in ok)


# ---- passive: sensitive HTML comment ----
def test_passive_html_comment_secret():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200,
         "text": '<!-- aws key AKIAIOSFODNN7EXAMPLE -->'})
    assert any("Secret in HTML comment" in f["title"] and f["severity"] == "high" for f in out)

def test_passive_html_comment_keyword():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200,
         "text": '<!-- TODO: remove the internal-only debug backdoor before launch -->'})
    assert any("Sensitive developer comment" in f["title"] for f in out)


# ---- passive: broad-domain session cookie ----
def test_passive_cookie_broad_domain():
    from wyrm.security.audit import passive
    out = passive.check_response("https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200, "text": "<h1>x</h1>",
         "set_cookie": ["sessionid=abc; Domain=.example.com; Path=/"]})
    assert any("broad parent domain" in f["title"] for f in out)
    ok = passive.check_response("https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200, "text": "<h1>x</h1>",
         "set_cookie": ["sessionid=abc; Path=/"]})   # host-only, no Domain
    assert not any("broad parent domain" in f["title"] for f in ok)


# ---- passive: CORS allowed origin without Vary: Origin ----
def test_passive_cors_no_vary():
    from wyrm.security.audit import passive
    bad = passive.check_response("https://api.test/data",
        {"headers": {"content-type": "application/json", "access-control-allow-origin": "https://app.test"},
         "status": 200, "text": "{}"})
    assert any("without Vary: Origin" in f["title"] for f in bad)
    ok = passive.check_response("https://api.test/data",
        {"headers": {"content-type": "application/json", "access-control-allow-origin": "https://app.test",
                     "vary": "Origin"}, "status": 200, "text": "{}"})
    assert not any("without Vary: Origin" in f["title"] for f in ok)
