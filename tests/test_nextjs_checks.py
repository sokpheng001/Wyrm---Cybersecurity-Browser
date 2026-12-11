#------------------------------------------------------------------------------
# Wyrm — tests/test_nextjs_checks.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Modern JS meta-framework fingerprinting (passive) and the Next.js middleware auth-bypass
active check (CVE-2025-29927)."""
from wyrm.security.audit import passive
from wyrm.security.audit.checks import NextjsMiddlewareBypass


def _titles(resp, url="https://t.example/"):
    return [f["title"] for f in passive.check_response(url, resp)]


# ----------------------------------------------------------------- passive fingerprint
def test_detects_nextjs_from_body_and_header():
    resp = {"status": 200, "headers": {"content-type": "text/html", "x-powered-by": "Next.js"},
            "text": '<div id="__next"></div><script id="__NEXT_DATA__">{"buildId":"x"}</script>'
                    '<script src="/_next/static/chunks/main.js"></script>'}
    fs = passive._fingerprint_stack(resp["headers"], resp["text"])
    assert fs["found"] == ["Next.js"]
    titles = _titles(resp)
    assert "Technology stack fingerprinted" in titles


def test_meta_framework_suppresses_base_library():
    # Next.js is built on React — don't also report React as a separate stack.
    fs = passive._fingerprint_stack({}, '<div id=__next></div>__NEXT_DATA__ data-reactroot')
    assert fs["found"] == ["Next.js"]


def test_detects_other_meta_frameworks():
    cases = {
        "Nuxt": "window.__NUXT__={}",
        "SvelteKit": '<link href="/_app/immutable/x.js">',
        "Remix": "window.__remixContext = {}",
        "Gatsby": '<div id="___gatsby"></div>',
        "Astro": "<astro-island></astro-island>",
    }
    for name, body in cases.items():
        assert passive._fingerprint_stack({}, body)["found"] == [name], name


def test_angular_version_disclosure():
    resp = {"status": 200, "headers": {"content-type": "text/html"},
            "text": '<app-root ng-version="17.1.2"></app-root>'}
    fs = passive._fingerprint_stack(resp["headers"], resp["text"])
    assert fs.get("ng_version") == "17.1.2"
    assert "Angular version disclosed (ng-version)" in _titles(resp)


def test_nextjs_dev_mode_flagged():
    resp = {"status": 200, "headers": {"content-type": "text/html"},
            "text": '<div id=__next></div><script src="/_next/static/development/_buildManifest.js"></script>'}
    assert passive._fingerprint_stack(resp["headers"], resp["text"]).get("next_dev") is True
    assert "Next.js running in development mode" in _titles(resp)


def test_no_false_fingerprint_on_plain_page():
    resp = {"status": 200, "headers": {"content-type": "text/html"},
            "text": "<html><body>We use the Next.js framework in production.</body></html>"}
    # Prose mention alone must not fingerprint the stack.
    assert passive._fingerprint_stack(resp["headers"], resp["text"])["found"] == []
    assert "Technology stack fingerprinted" not in _titles(resp)


# ----------------------------------------------------------------- active CVE-2025-29927
def _baseline_nextjs_gated():
    return {"status": 307, "headers": {"x-nextjs-cache": "MISS", "location": "/login"},
            "location": "/login", "text": ""}


def test_middleware_bypass_fires_when_gate_is_skipped():
    c = NextjsMiddlewareBypass()

    def send(url, headers, body):
        if headers.get("x-middleware-subrequest"):
            return {"status": 200, "headers": {"x-powered-by": "Next.js"}, "text": "ADMIN", "url": url}
        return {"status": 307, "headers": {"location": "/login"}, "text": "", "url": url}

    f = c.run_request("GET", "https://t/admin", {}, "", send, _baseline_nextjs_gated(), "r1")
    assert f
    assert f["check"] == "nextjs-middleware-bypass"
    assert f["param"] == "x-middleware-subrequest"
    assert f["severity"] == "high"


def test_middleware_bypass_quiet_when_patched():
    c = NextjsMiddlewareBypass()

    def send(url, headers, body):   # patched: header ignored, still gated
        return {"status": 307, "headers": {"location": "/login"}, "text": "", "url": url}

    assert c.run_request("GET", "https://t/admin", {}, "", send, _baseline_nextjs_gated(), "r1") is None


def test_middleware_bypass_skips_non_nextjs():
    c = NextjsMiddlewareBypass()

    def send(url, headers, body):   # would "bypass", but the app isn't Next.js
        return {"status": 200, "headers": {}, "text": "x", "url": url}

    baseline = {"status": 403, "headers": {"server": "nginx"}, "text": "Forbidden"}
    assert c.run_request("GET", "https://t/admin", {}, "", send, baseline, "r1") is None


def test_middleware_bypass_skips_public_pages():
    c = NextjsMiddlewareBypass()

    def send(url, headers, body):
        return {"status": 200, "headers": {"x-powered-by": "Next.js"}, "text": "home", "url": url}

    baseline = {"status": 200, "headers": {"x-powered-by": "Next.js"}, "text": "home"}
    assert c.run_request("GET", "https://t/", {}, "", send, baseline, "r1") is None
