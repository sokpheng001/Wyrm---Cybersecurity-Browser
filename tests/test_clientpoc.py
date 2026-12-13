#------------------------------------------------------------------------------
# Wyrm — tests/test_clientpoc.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Client-side PoC generators: exfil to the operator's own collector, read-only, clearly labelled."""
import sys

from wyrm.security import clientpoc as cp


def test_xss_exfil_poc_sends_cookie_to_collector():
    r = cp.xss_exfil_poc("https://abc.oob.wyrm.test/x", target_url="https://app.test/profile")
    assert "document.cookie" in r["js"] and "abc.oob.wyrm.test" in r["js"]
    assert "localStorage" in r["js"] and "sessionStorage" in r["js"]
    assert "proof-of-concept" in r["html"].lower()
    assert "app.test/profile" in r["html"]           # target shown, html-escaped context


def test_xss_js_string_is_quoted_safely():
    # a collector value containing a quote must not break out of the JS string literal
    r = cp.xss_exfil_poc("https://x/'+alert(1)+'")
    assert "\\'" in r["js"]                            # the single quote is escaped
    assert "'+alert(1)+'" not in r["js"]              # not left as live concatenation


def test_cors_read_poc_fetches_with_credentials():
    html = cp.cors_read_poc("https://api.test/me", "https://abc.oob.wyrm.test/c")
    assert "credentials:'include'" in html
    assert "api.test/me" in html and "abc.oob.wyrm.test" in html


def test_open_redirect_token_theft_builds_attack_url():
    u = cp.open_redirect_token_theft("https://app.test/login", "next", "https://evil.test/catch")
    assert u.startswith("https://app.test/login?next=")
    assert "https%3A%2F%2Fevil.test%2Fcatch" in u     # collector URL-encoded into the redirect param
    # an endpoint that already has a query uses & to append
    u2 = cp.open_redirect_token_theft("https://app.test/go?a=1", "url", "https://evil.test/c")
    assert "?a=1&url=" in u2


def test_postmessage_poc_frames_target_and_posts():
    html = cp.postmessage_poc("https://app.test/widget", '{"cmd":"x"}', target_origin="*")
    assert "app.test/widget" in html and "postMessage(" in html
    assert "contentWindow.postMessage" in html


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn(); print(f"PASS {fn.__name__}")
        except Exception:
            failed += 1; print(f"FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)


def test_dom_clobbering_poc_injects_named_elements():
    html = cp.dom_clobbering_poc("config", "https://evil.example/x")
    assert "id=\"config\"" in html
    assert "<form" in html and "name='url'" in html      # nested-object clobber form
    assert "evil.example" in html


def test_reverse_tabnabbing_redirects_opener():
    html = cp.reverse_tabnabbing_poc("https://evil.example/phish")
    assert "window.opener" in html and "opener.location" in html
    assert "evil.example/phish" in html


def test_cspt_payloads_vary_depth_and_encoding():
    p = cp.cspt_payloads("steal")
    assert "../../steal" in p
    assert any("..%2f" in x for x in p)
    assert any("%2e%2e%2f" in x for x in p)
    assert len(p) == len(set(p))                          # de-duplicated
