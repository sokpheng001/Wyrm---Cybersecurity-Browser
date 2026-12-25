#------------------------------------------------------------------------------
# Wyrm — tests/test_cors.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""CORS misconfiguration prober: forged-origin generation and ACAO/ACAC classification."""
from wyrm.security import cors


def test_probe_origins_cover_the_classic_bypasses():
    origins = cors.probe_origins("https://app.target.com/api/me")
    labels = {o["label"] for o in origins}
    assert "Arbitrary origin" in labels and "Null origin" in labels
    assert "Your domain as a prefix" in labels and "Arbitrary subdomain" in labels
    assert "Insecure (http) origin" in labels            # only for https targets
    by_label = {o["label"]: o["origin"] for o in origins}
    assert by_label["Null origin"] == "null"
    assert by_label["Your domain as a prefix"].startswith("https://app.target.com.")
    assert by_label["Arbitrary subdomain"].endswith(".target.com")
    assert by_label["Insecure (http) origin"] == "http://app.target.com"


def test_http_target_has_no_downgrade_probe_and_empty_host_is_empty():
    assert all(o["label"] != "Insecure (http) origin" for o in cors.probe_origins("http://x.test/"))
    assert cors.probe_origins("not a url") == []


def test_reflected_origin_with_credentials_is_critical():
    sent = "https://" + cors.ATTACKER
    r = cors.classify(sent, {"Access-Control-Allow-Origin": sent, "Access-Control-Allow-Credentials": "true"})
    assert r["severity"] == "critical" and r["reflected"] is True


def test_reflected_origin_without_credentials_is_medium():
    sent = "https://" + cors.ATTACKER
    r = cors.classify(sent, {"Access-Control-Allow-Origin": sent})
    assert r["severity"] == "medium" and r["acac"] is False


def test_null_origin_with_credentials_is_high():
    r = cors.classify("null", {"access-control-allow-origin": "null", "access-control-allow-credentials": "TRUE"})
    assert r["severity"] == "high"                         # header-name case and value case are ignored


def test_wildcard_variants():
    assert cors.classify("https://x", {"Access-Control-Allow-Origin": "*"})["severity"] == "low"
    both = cors.classify("https://x", {"Access-Control-Allow-Origin": "*",
                                       "Access-Control-Allow-Credentials": "true"})
    assert both["severity"] == "medium"


def test_pinned_and_absent_are_safe():
    pinned = cors.classify("https://" + cors.ATTACKER, {"Access-Control-Allow-Origin": "https://trusted.target.com"})
    assert pinned["severity"] == "safe" and pinned["reflected"] is False
    assert cors.classify("https://x", {})["severity"] == "safe"


def test_preflight_credentialed_write_is_critical():
    sent = "https://" + cors.ATTACKER
    r = cors.classify_preflight(sent, {"Access-Control-Allow-Origin": sent,
                                       "Access-Control-Allow-Credentials": "true",
                                       "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE"})
    assert r["severity"] == "critical" and r["preflight"] is True and r["acam"]


def test_preflight_reflected_creds_but_method_not_allowed_is_high():
    sent = "https://" + cors.ATTACKER
    r = cors.classify_preflight(sent, {"Access-Control-Allow-Origin": sent,
                                       "Access-Control-Allow-Credentials": "true",
                                       "Access-Control-Allow-Methods": "GET, HEAD"}, req_method="PUT")
    assert r["severity"] == "high"


def test_preflight_wildcard_and_pinned_and_absent():
    assert cors.classify_preflight("https://x", {"Access-Control-Allow-Origin": "*",
                                                 "Access-Control-Allow-Methods": "*"})["severity"] == "low"
    pinned = cors.classify_preflight("https://" + cors.ATTACKER,
                                     {"Access-Control-Allow-Origin": "https://trusted.example"})
    assert pinned["severity"] == "safe"
    assert cors.classify_preflight("https://x", {})["severity"] == "safe"


def test_preflight_star_method_counts_as_allowed():
    sent = "https://" + cors.ATTACKER
    r = cors.classify_preflight(sent, {"Access-Control-Allow-Origin": sent,
                                       "Access-Control-Allow-Credentials": "true",
                                       "Access-Control-Allow-Methods": "*"}, req_method="PATCH")
    assert r["severity"] == "critical"


def test_verdict_picks_the_worst_probe():
    results = [
        {"origin": "null", "label": "Null origin", "result": cors.classify("null", {})},
        {"origin": "https://a", "label": "Arbitrary origin",
         "result": cors.classify("https://a", {"Access-Control-Allow-Origin": "https://a",
                                               "Access-Control-Allow-Credentials": "true"})},
    ]
    v = cors.verdict(results)
    assert v["vulnerable"] is True and v["severity"] == "critical"
    assert v["worst"]["label"] == "Arbitrary origin"
    # all-safe -> not vulnerable
    safe = cors.verdict([{"origin": "null", "label": "Null origin", "result": cors.classify("null", {})}])
    assert safe["vulnerable"] is False and safe["severity"] == "safe"


if __name__ == "__main__":
    import sys
    import pytest
    sys.exit(pytest.main([__file__, "-q"]))
