#------------------------------------------------------------------------------
# Wyrm — tests/test_csrf.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""CSRF confirmation: defense assessment + verdict + auto-submitting form / credentialed fetch PoC builders."""
from wyrm.security import csrf


def test_is_state_changing():
    assert csrf.is_state_changing("POST")
    assert csrf.is_state_changing(" patch ")
    assert not csrf.is_state_changing("GET")
    assert not csrf.is_state_changing("")


def test_body_kind_and_form_producible():
    assert csrf.body_kind("application/x-www-form-urlencoded") == "urlencoded"
    assert csrf.body_kind("") == "urlencoded"
    assert csrf.body_kind("multipart/form-data; boundary=x") == "multipart"
    assert csrf.body_kind("application/json") == "json"
    assert csrf.body_kind("application/vnd.api+json") == "json"
    assert csrf.body_kind("text/plain") == "plain"
    # only the three simple enctypes are form-producible
    assert csrf.form_producible("application/x-www-form-urlencoded")
    assert csrf.form_producible("text/plain")
    assert not csrf.form_producible("application/json")


def test_parse_params_urlencoded_and_json():
    assert csrf.parse_params("a=1&b=two", "application/x-www-form-urlencoded") == [("a", "1"), ("b", "two")]
    # json object becomes stringified top-level pairs; nested structures compact-dumped
    pj = dict(csrf.parse_params('{"amount": 10, "to": "bob", "ok": true, "meta": {"x": 1}}', "application/json"))
    assert pj["amount"] == "10" and pj["to"] == "bob" and pj["ok"] == "true"
    assert pj["meta"] == '{"x":1}'
    # unparseable / non-object json yields nothing
    assert csrf.parse_params("[1,2,3]", "application/json") == []
    assert csrf.parse_params("not json", "application/json") == []


def test_find_token_params_matches_known_names():
    params = [("csrfmiddlewaretoken", "abc"), ("amount", "5"), ("__RequestVerificationToken", "z")]
    hits = csrf.find_token_params(params)
    assert "csrfmiddlewaretoken" in hits
    assert "__RequestVerificationToken" in hits
    assert "amount" not in hits


def test_required_guard_headers():
    g = csrf.required_guard_headers({"X-Requested-With": "XMLHttpRequest", "Accept": "*/*",
                                     "Authorization": "Bearer x"})
    low = {h.lower() for h in g}
    assert "x-requested-with" in low and "authorization" in low
    assert "accept" not in low


def test_samesite_blocks():
    assert csrf.samesite_blocks("Strict")
    assert csrf.samesite_blocks("Lax")
    assert not csrf.samesite_blocks("None")
    assert not csrf.samesite_blocks("")
    # a same-site attacker page is a different scenario
    assert not csrf.samesite_blocks("Lax", cross_site=False)


def test_verdict_forgeable_plain_form():
    req = {"method": "POST", "url": "https://bank.example/transfer",
           "content_type": "application/x-www-form-urlencoded", "body": "amount=1000&to=attacker"}
    v = csrf.verdict(req)
    assert v["forgeable"] is True and v["severity"] == "high"
    assert "amount" not in v["assessment"]["token_params"]


def test_verdict_protected_by_token():
    req = {"method": "POST", "url": "https://app.example/save",
           "content_type": "application/x-www-form-urlencoded",
           "body": "csrf_token=deadbeef&name=x"}
    v = csrf.verdict(req)
    assert v["forgeable"] is False and v["severity"] == "info"
    assert v["assessment"]["token_params"] == ["csrf_token"]


def test_verdict_protected_by_guard_header_and_samesite():
    req = {"method": "POST", "url": "https://app.example/save", "content_type": "application/json",
           "body": "{}", "headers": {"X-CSRF-Token": "t"}, "samesite": "Lax"}
    v = csrf.verdict(req)
    assert v["forgeable"] is False
    assert v["assessment"]["guard_headers"]


def test_verdict_json_is_fetch_conditional():
    req = {"method": "POST", "url": "https://api.example/pay", "content_type": "application/json",
           "body": '{"amount": 10}'}
    v = csrf.verdict(req)
    assert v["forgeable"] is True and v["severity"] == "medium"
    assert "fetch" in v["label"]


def test_verdict_safe_method_not_forgeable_as_write():
    v = csrf.verdict({"method": "GET", "url": "https://x.example/", "body": ""})
    assert v["forgeable"] is False and v["severity"] == "info"


def test_build_form_poc_auto_submits_and_escapes():
    html = csrf.build_form_poc("https://bank.example/transfer",
                               [("amount", "1000"), ("to", '"><x>')], "POST",
                               "application/x-www-form-urlencoded")
    assert 'action="https://bank.example/transfer"' in html
    assert 'enctype="application/x-www-form-urlencoded"' in html
    assert 'name="amount" value="1000"' in html
    # dangerous value is HTML-escaped, not injected raw
    assert "&quot;&gt;&lt;x&gt;" in html and '"><x>' not in html
    assert "document.forms[0].submit();" in html


def test_build_form_poc_no_auto_submit():
    html = csrf.build_form_poc("https://x.example/", [("a", "b")], "POST", "", auto_submit=False)
    assert "document.forms[0].submit();" not in html


def test_build_fetch_poc_preserves_method_and_credentials():
    html = csrf.build_fetch_poc("https://api.example/pay", '{"amount":10}', "application/json", "PUT")
    assert "credentials: 'include'" in html
    assert '"PUT"' in html
    assert '"https://api.example/pay"' in html
    assert "amount" in html


def test_build_poc_chooses_form_for_urlencoded_and_fetch_for_json():
    form = csrf.build_poc({"method": "POST", "url": "https://x.example/save",
                           "content_type": "application/x-www-form-urlencoded", "body": "a=1"})
    assert form["technique"] == "html-form" and "<form" in form["html"]

    fetchp = csrf.build_poc({"method": "POST", "url": "https://x.example/api",
                             "content_type": "application/json", "body": '{"a":1}'})
    assert fetchp["technique"] == "fetch" and "fetch(" in fetchp["html"]

    # a DELETE write prefers fetch to preserve the method
    delp = csrf.build_poc({"method": "DELETE", "url": "https://x.example/item/1",
                           "content_type": "application/json", "body": "{}"})
    assert delp["technique"] == "fetch" and '"DELETE"' in delp["html"]
