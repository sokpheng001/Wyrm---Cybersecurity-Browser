#------------------------------------------------------------------------------
# Wyrm — tests/test_openredirect.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Open-redirect confirmation: browser-accurate destination resolution + bypass payloads + sink detection."""
import sys

from wyrm.security import openredirect as orr


def test_canary_host_is_external_and_tokenised():
    c = orr.canary_host("Tok42")
    assert c == "tok42.wyrm-redirect.example"
    # non-alnum stripped; empty token still yields a host
    assert orr.canary_host("") .endswith(".wyrm-redirect.example")


def test_payloads_all_carry_the_canary():
    c = orr.canary_host("abc")
    pl = orr.payloads(c, "shop.target")
    techniques = {p["technique"] for p in pl}
    assert "scheme-relative //" in techniques and "backslash /\\" in techniques and "userinfo @" in techniques
    assert all(c in p["payload"] for p in pl)


def test_destination_host_scheme_relative_and_absolute():
    base = "https://shop.target/login?next=x"
    assert orr.destination_host("https://evil.com/a", base) == "evil.com"
    assert orr.destination_host("//evil.com/a", base) == "evil.com"
    assert orr.destination_host("///evil.com", base) == "evil.com"


def test_destination_host_browser_quirks():
    base = "https://shop.target/login"
    # backslashes fold to slashes
    assert orr.destination_host("/\\evil.com", base) == "evil.com"
    assert orr.destination_host("\\\\evil.com", base) == "evil.com"
    # single-slash scheme quirk
    assert orr.destination_host("https:/evil.com", base) == "evil.com"
    # userinfo: the host is after the last @, port stripped
    assert orr.destination_host("https://shop.target@evil.com:8080/x", base) == "evil.com"
    assert orr.destination_host("//shop.target@evil.com", base) == "evil.com"


def test_destination_host_relative_stays_on_origin():
    base = "https://shop.target/login"
    assert orr.destination_host("/account", base) == "shop.target"
    assert orr.destination_host("account?x=1", base) == "shop.target"
    assert orr.destination_host("?next=/evil", base) == "shop.target"
    assert orr.destination_host("", base) == ""


def test_classify_confirmed_offsite_and_safe():
    base = "https://shop.target/login"
    can = "abc.wyrm-redirect.example"
    hit = orr.classify(f"https://{can}/", base, can)
    assert hit["confirmed"] and hit["offsite"] and hit["dest"] == can
    # a subdomain of the canary still counts
    assert orr.classify(f"https://x.{can}/", base, can)["confirmed"] is True
    # off-site but not the canary -> not confirmed, but offsite flagged
    other = orr.classify("https://cdn.other.com/", base, can)
    assert other["confirmed"] is False and other["offsite"] is True
    # same origin -> neither
    same = orr.classify("/account", base, can)
    assert same["confirmed"] is False and same["offsite"] is False


def test_body_redirect_targets_meta_and_js():
    body = ('<html><head><meta http-equiv="refresh" content="0; url=https://evil.com/x"></head>'
            '<script>location.href = "https://evil2.com/y"; '
            'window.location.replace("https://evil3.com/z")</script>')
    t = orr.body_redirect_targets(body)
    assert "https://evil.com/x" in t and "https://evil2.com/y" in t and "https://evil3.com/z" in t
    assert orr.body_redirect_targets("") == []


def test_find_sink_prefers_location_then_refresh_then_body():
    base = "https://shop.target/go"
    can = "tok.wyrm-redirect.example"
    # Location on a 302
    s = orr.find_sink(302, {"Location": f"//{can}/p"}, "", base, can)
    assert s and s["sink"] == "Location header" and s["dest"] == can
    # Location present but 200 (no redirect status) -> not via header; fall through to body
    body = f'<meta http-equiv="refresh" content="0;url=https://{can}/b">'
    s2 = orr.find_sink(200, {}, body, base, can)
    assert s2 and s2["sink"] == "meta/JS body redirect"
    # Refresh header
    s3 = orr.find_sink(200, {"Refresh": f"0; url=https://{can}/r"}, "", base, can)
    assert s3 and s3["sink"] == "Refresh header"
    # nothing confirmed
    assert orr.find_sink(302, {"Location": "/account"}, "", base, can) is None


def test_chaining_note_calls_out_oauth_params():
    assert "OAuth" in orr.chaining_note("redirect_uri")
    assert "OAuth" in orr.chaining_note("callback")
    assert "phishing" in orr.chaining_note("next").lower()


def test_verdict_states():
    assert orr.verdict(True)["confirmed"] is True
    v = orr.verdict(False, offsite=True)
    assert v["confirmed"] is False and "not to the canary" in v["detail"]
    assert orr.verdict(False, offsite=False)["confirmed"] is False


def test_redirect_params_seed_is_reasonable():
    assert "next" in orr.REDIRECT_PARAMS and "redirect_uri" in orr.REDIRECT_PARAMS and "url" in orr.REDIRECT_PARAMS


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
