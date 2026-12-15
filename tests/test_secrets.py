#------------------------------------------------------------------------------
# Wyrm — tests/test_secrets.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""QA-H4: one shared secret detector. The three PREFIX_SECRET_SUFFIX snippets that used to slip past the generic
rule must now be found by all three call sites (Overview analyzer, Scanner/JS recon, Audit passive) with the
same name and severity."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security import jsrecon, secrets  # noqa: E402
from wyrm.security.audit import passive      # noqa: E402

SNIPPETS = [
    'var SECRET_TOKEN = "sk_test_51Hxxxx0123456789";',
    'var DB_PASSWORD = "hunter2hunter2hunter2";',
    'const API_SECRET_KEY = "abcdef0123456789abcd";',
]


def test_shared_detector_finds_each_snippet():
    for snip in SNIPPETS:
        hits = secrets.find_secrets(snip)
        assert hits, f"missed: {snip}"
        assert hits[0][0] == "Hard-coded secret"
        assert hits[0][2] == "medium"


def test_jsrecon_finds_each_snippet():
    for snip in SNIPPETS:
        hits = jsrecon.find_secrets(snip)
        assert any(n == "Hard-coded secret" and sev == "medium" for n, _s, sev in hits), f"jsrecon missed: {snip}"


def test_passive_finds_each_snippet():
    for snip in SNIPPETS:
        out = passive.check_response("https://t/app.js",
                                     {"headers": {"content-type": "application/javascript"}, "status": 200,
                                      "text": snip})
        found = [f for f in out if f["title"].startswith("Secret exposed")]
        assert found, f"passive missed: {snip}"
        assert found[0]["severity"] == "medium"


def test_name_and_severity_agree_across_tools():
    snip = SNIPPETS[0]
    shared = secrets.find_secrets(snip)[0]
    js = jsrecon.find_secrets(snip)[0]
    assert (shared[0], shared[2]) == (js[0], js[2])


def test_brand_patterns_and_placeholder_skip():
    assert secrets.find_secrets("key=AKIAIOSFODNN7EXAMPLE")[0][2] == "high"        # AWS -> high
    assert secrets.find_secrets('api_key = "changeme"') == []                       # placeholder skipped
    assert secrets.find_secrets('token: "process.env.TOKEN"') == []                 # env ref skipped


def test_modern_token_brands_detected():
    cases = {
        "glpat-" + "a" * 20: "GitLab personal access token",
        "npm_" + "b" * 36: "npm access token",
        "sk-" + "C" * 48: "OpenAI API key",
        "shpat_" + "0" * 32: "Shopify access token",
        "sq0atp-" + "d" * 22: "Square access token",
        "123456789:AA" + "e" * 32: "Telegram bot token",
    }
    for token, name in cases.items():
        hits = secrets.find_secrets(f"const k = '{token}'")
        assert hits, f"missed {name}: {token}"
        assert hits[0][0] == name, f"{token} -> {hits[0][0]!r}, expected {name!r}"


def test_newer_token_brands_detected():
    cases = {
        "sk-ant-api03-" + "A" * 90: "Anthropic API key",
        "hf_" + "b" * 36: "Hugging Face token",
        "PMAK-" + "a" * 24 + "-" + "f" * 34: "Postman API key",
        "dapi" + "0" * 32: "Databricks token",
        "dop_v1_" + "c" * 64: "DigitalOcean token",
        "pypi-" + "A" * 60: "PyPI upload token",
        "gsk_" + "A" * 52: "Groq API key",
        "xai-" + "B" * 80: "xAI (Grok) API key",
        "pplx-" + "c" * 48: "Perplexity API key",
        "r8_" + "D" * 38: "Replicate API token",
        "lsv2_pt_" + "a" * 32 + "_" + "b" * 10: "LangSmith API key",
    }
    for token, name in cases.items():
        hits = secrets.find_secrets(f"const k = '{token}'")
        assert hits, f"missed {name}: {token}"
        assert hits[0][0] == name, f"{token} -> {hits[0][0]!r}, expected {name!r}"
        assert hits[0][2] == "high"


def test_additional_provider_tokens_detected():
    cases = {
        "rk_live_" + "a" * 24: ("Stripe restricted key", "high"),
        "xapp-1-A0123ABC-456789012-" + "f" * 16: ("Slack app-level token", "high"),
        "figd_" + "A" * 43: ("Figma personal access token", "high"),
        "lin_api_" + "B" * 40: ("Linear API key", "high"),
        "dp.pt." + "C" * 42: ("Doppler token", "high"),
        "glsa_" + "0" * 32 + "_0a1b2c3d": ("Grafana service-account token", "high"),
        "https://" + "a" * 32 + "@o123456.ingest.sentry.io/4509": ("Sentry DSN", "medium"),
        # built from parts on purpose: a contiguous literal trips secret-scanning push protection
        "M" + "x" * 23 + "." + "y" * 6 + "." + "z" * 30: ("Discord bot token", "medium"),
    }
    for token, (name, sev) in cases.items():
        hits = secrets.find_secrets(f"const k = '{token}'")
        assert hits, f"missed {name}: {token}"
        assert hits[0][0] == name, f"{token} -> {hits[0][0]!r}, expected {name!r}"
        assert hits[0][2] == sev


def test_jwt_not_misread_as_discord_token():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVabc123"
    assert all(n != "Discord bot token" for n, _v, _s in secrets.find_secrets(jwt))


def test_modern_token_brands_detected_by_all_tools():
    token = "glpat-" + "a" * 20
    assert secrets.find_secrets(token)[0][0] == "GitLab personal access token"
    assert any(n == "GitLab personal access token" for n, _s, _sev in jsrecon.find_secrets(token))


def test_crypto_wallet_secrets_detected():
    # uncompressed Bitcoin WIF (51 chars, starts 5H/5J/5K)
    wif = "5H" + "u" * 49
    assert secrets.find_secrets(wif)[0][0] == "Bitcoin WIF private key"
    # BIP32 extended private key
    xprv = "xprv" + "9" * 110
    assert secrets.find_secrets(xprv)[0][0] == "Extended private key (xprv)"
    # Ethereum private key only with a nearby label
    hit = secrets.find_secrets('private_key = "0x' + "a" * 64 + '"')
    assert hit
    assert hit[0][0] == "Ethereum private key"
    assert hit[0][2] == "high"


def test_bare_64_hex_is_not_an_eth_key():
    # a plain 64-hex value with no 'private key' label is a hash, not a wallet key → must NOT be flagged
    digest = "b" * 64
    assert not any(n == "Ethereum private key" for n, *_ in secrets.find_secrets(f"sha256 = {digest}"))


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
