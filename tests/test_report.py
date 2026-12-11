#------------------------------------------------------------------------------
# Wyrm — tests/test_report.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Engagement report export: HTML/Markdown/CSV smoke tests, and the SARIF 2.1.0 export in detail."""
import json

from wyrm.security import report
from wyrm.security.store import Engagement

ENG = Engagement(id=1, name="Acme pentest", scope=["acme.test", "*.acme.test"], notes="Q4 assessment")
FINDINGS = [
    {"title": "Reflected XSS", "severity": "high", "url": "https://acme.test/search?q=x",
     "created": "2026-12-01", "description": "q is reflected unescaped.", "evidence": "<script>alert(1)</script>"},
    {"title": "Missing HSTS", "severity": "low", "url": "https://acme.test/",
     "created": "2026-12-01", "description": "No Strict-Transport-Security header.", "evidence": ""},
    {"title": "Reflected XSS", "severity": "high", "url": "https://acme.test/p?name=y",
     "created": "2026-12-01", "description": "name is reflected.", "evidence": ""},
]


def test_text_exports_do_not_crash_and_mention_findings():
    for fn in (report.to_html, report.to_markdown, report.to_csv, report.to_json):
        out = fn(ENG, FINDINGS)
        assert isinstance(out, str)
        assert "Reflected XSS" in out


def test_remediation_included_when_finding_has_check_key():
    scan = [{"title": "Reflected XSS", "severity": "high", "url": "https://acme.test/s?q=x",
             "created": "2026-12-01", "description": "", "evidence": "", "check": "xss"}]
    md = report.to_markdown(ENG, scan)
    assert "**Remediation**" in md
    assert "output-encode" in md
    assert "**References**" in md
    assert "owasp.org" in md
    html = report.to_html(ENG, scan)
    assert "Remediation" in html
    assert "owasp.org" in html
    data = json.loads(report.to_json(ENG, scan))
    f0 = data["findings"][0]
    assert f0.get("remediation")
    assert isinstance(f0.get("references"), list)
    assert f0["references"]


def test_remediation_absent_for_manual_finding():
    # a finding with no check key (manually added) gets no remediation section
    md = report.to_markdown(ENG, [FINDINGS[1]])
    assert "**Remediation**" not in md
    assert "remediation" not in json.loads(report.to_json(ENG, [FINDINGS[1]]))["findings"][0]


def test_sarif_is_valid_json_and_well_formed():
    doc = json.loads(report.to_sarif(ENG, FINDINGS))
    assert doc["version"] == "2.1.0"
    assert "$schema" in doc
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Wyrm"
    assert len(run["results"]) == len(FINDINGS)
    assert run["properties"]["engagement"] == "Acme pentest"


def test_sarif_severity_maps_to_levels():
    run = json.loads(report.to_sarif(ENG, FINDINGS))["runs"][0]
    levels = [r["level"] for r in run["results"]]
    assert levels[0] == "error"
    assert levels[1] == "note"   # high -> error, low -> note


def test_sarif_dedupes_rules_but_keeps_all_results():
    run = json.loads(report.to_sarif(ENG, FINDINGS))["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == ["reflected-xss", "missing-hsts"]   # two distinct titles -> two rules
    assert len(set(rule_ids)) == len(rule_ids)             # no duplicate rules
    # every result's ruleIndex points at a real rule
    for res in run["results"]:
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]


def test_sarif_location_and_message_carry_url_and_evidence():
    run = json.loads(report.to_sarif(ENG, FINDINGS))["runs"][0]
    first = run["results"][0]
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://acme.test/search?q=x"
    assert "<script>alert(1)</script>" in first["message"]["text"]


def test_sarif_empty_findings_is_still_valid():
    doc = json.loads(report.to_sarif(ENG, []))
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []
