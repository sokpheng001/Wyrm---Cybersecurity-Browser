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
            "replicate.com", "slack.com", "figma.com", "discord.com", "doppler.com", "x.ai")), (label, host)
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


def test_new_providers_wired_and_interpreted():
    # each new validator: live on 200, dead on its rejection status, and header-based (key never in the URL)
    for label, dead in [("Figma personal access token", 403), ("Discord bot token", 401),
                        ("Doppler token", 401), ("xAI (Grok) API key", 401)]:
        req = sl.liveness_request(label, "KEY")
        assert req is not None and "KEY" not in req["url"] and "KEY" in "".join(req["headers"].values())
        assert sl.interpret(label, 200) == "live"
        assert sl.interpret(label, dead) == "dead"
    # Discord sends the bot-token scheme
    assert sl.liveness_request("Discord bot token", "K")["headers"]["Authorization"] == "Bot K"


def test_stripe_restricted_aliases_to_account_endpoint():
    a = sl.liveness_request("Stripe restricted key", "rk_live_x")
    b = sl.liveness_request("Stripe secret key", "rk_live_x")
    assert a["url"] == b["url"]
    assert sl.interpret("Stripe restricted key", 403) == "unknown"   # valid-but-scoped key is never a false 'dead'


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
