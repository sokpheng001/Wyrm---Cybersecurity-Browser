#------------------------------------------------------------------------------
# Wyrm — tests/test_mailsec.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Email spoofing posture: SPF/DMARC/DKIM/MTA-STS findings from monkeypatched DNS answers (fully offline)."""
import pytest

from wyrm.security import mailsec


def _dns(records):
    """records: {(name, type): [values]}. Returns a fake doh.query."""
    def q(name, rtype, proxies=None, verify=True):
        return list(records.get((name.rstrip("."), rtype.upper()), []))
    return q


def _run(monkeypatch, domain, records):
    monkeypatch.setattr(mailsec.doh, "query", _dns(records))
    return [f["title"] for f in mailsec.run(domain)["findings"]]


def test_domain_parsing():
    assert mailsec._domain("https://www.Example.com/path") == "example.com"
    assert mailsec._domain("example.com") == "example.com"
    with pytest.raises(ValueError):
        mailsec._domain("not a domain")


def test_no_spf_no_dmarc(monkeypatch):
    titles = _run(monkeypatch, "spoofable.test", {("spoofable.test", "MX"): ["10 mail.spoofable.test."]})
    assert "No SPF record" in titles
    assert "No DMARC record" in titles


def test_permissive_spf_and_monitor_dmarc(monkeypatch):
    rec = {
        ("weak.test", "TXT"): ["v=spf1 include:_spf.example.com +all"],
        ("_dmarc.weak.test", "TXT"): ["v=DMARC1; p=none; rua=mailto:r@weak.test"],
        ("weak.test", "MX"): ["10 mail.weak.test."],
    }
    titles = _run(monkeypatch, "weak.test", rec)
    assert "SPF allows all senders (+all)" in titles
    assert "DMARC policy is p=none (monitor only)" in titles


def test_strong_posture_has_no_spf_or_dmarc_findings(monkeypatch):
    rec = {
        ("strong.test", "TXT"): ["v=spf1 include:_spf.example.com -all"],
        ("_dmarc.strong.test", "TXT"): ["v=DMARC1; p=reject; pct=100; rua=mailto:r@strong.test"],
        ("default._domainkey.strong.test", "TXT"): ["v=DKIM1; k=rsa; p=MIGf..."],
        ("strong.test", "MX"): ["10 mail.strong.test."],
        ("_mta-sts.strong.test", "TXT"): ["v=STSv1; id=1"],
        ("_smtp._tls.strong.test", "TXT"): ["v=TLSRPTv1; rua=mailto:t@strong.test"],
    }
    titles = _run(monkeypatch, "strong.test", rec)
    assert not any(t.startswith("SPF") for t in titles)
    assert not any(t.startswith("DMARC policy") or t == "No DMARC record" for t in titles)
    assert "DKIM key published" in titles


def test_multiple_spf_is_flagged(monkeypatch):
    rec = {("multi.test", "TXT"): ["v=spf1 -all", "v=spf1 include:x -all"]}
    titles = _run(monkeypatch, "multi.test", rec)
    assert "Multiple SPF records" in titles


def test_meta_is_passive():
    assert mailsec.META["active"] is False
    assert mailsec.META["takes"] == "domain"
