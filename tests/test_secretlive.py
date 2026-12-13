#------------------------------------------------------------------------------
# Wyrm — tests/test_secretlive.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Opt-in secret-liveness validation: the key is sent only to its own provider, read-only, and the response is
read into live/dead/unknown — so a report separates a real leak from a revoked string."""
import sys
from urllib.parse import urlsplit

from wyrm.security import secretlive as sl


def test_liveness_request_targets_only_the_providers_own_domain():
    for label in sl.supported():
        req = sl.liveness_request(label, "SECRET123")
        assert req is not None
        host = urlsplit(req["url"]).hostname or ""
        # every endpoint is on the provider's own domain, never a third party
        assert any(host.endswith(d) for d in (
            "github.com", "gitlab.com", "stripe.com", "openai.com", "anthropic.com", "groq.com",
            "huggingface.co", "sendgrid.com", "digitalocean.com", "npmjs.org", "getpostman.com",
            "replicate.com", "slack.com")), (label, host)
        # the key is substituted into the headers and appears nowhere in the URL
        assert "SECRET123" in "".join(req["headers"].values())
        assert "SECRET123" not in req["url"]


def test_unsupported_label_returns_none_and_unsupported():
    assert sl.liveness_request("Some Unknown Secret", "k") is None
    assert sl.check("Some Unknown Secret", "k", lambda *a: None) == "unsupported"


def test_interpret_live_dead_unknown_by_status():
    assert sl.interpret("GitHub token", 200) == "live"
    assert sl.interpret("GitHub token", 401) == "dead"
    assert sl.interpret("GitHub token", 503) == "unknown"


def test_interpret_body_signalled_provider_slack():
    assert sl.interpret("Slack token", 200, '{"ok":true,"user":"bot"}') == "live"
    assert sl.interpret("Slack token", 200, '{"ok":false,"error":"invalid_auth"}') == "dead"
    assert sl.interpret("Slack token", 200, "unexpected") == "unknown"


def test_alias_maps_to_the_same_endpoint():
    a = sl.liveness_request("GitHub fine-grained token", "k")
    b = sl.liveness_request("GitHub token", "k")
    assert a["url"] == b["url"]


def test_check_drives_the_http_callback():
    calls = []

    def http(method, url, headers):
        calls.append((method, url))
        return {"status": 200, "text": '{"login":"alice"}'}

    assert sl.check("GitHub token", "ghp_realkey", http) == "live"
    assert calls == [("GET", "https://api.github.com/user")]

    # a transport error degrades to 'unknown', never raises
    def boom(*a):
        raise ConnectionError("offline")
    assert sl.check("GitHub token", "k", boom) == "unknown"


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
