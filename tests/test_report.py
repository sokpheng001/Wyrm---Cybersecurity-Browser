#------------------------------------------------------------------------------
# Wyrm — tests/test_report.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Engagement report export: HTML/Markdown/CSV smoke tests, and the SARIF 2.1.0 export in detail."""
import json

import pytest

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


def test_report_is_client_ready_with_cover_summary_and_rating_key():
    for fn in (report.to_html, report.to_markdown):
        out = fn(ENG, FINDINGS)
        assert "CONFIDENTIAL" in out                       # classification on the cover
        assert "Executive summary" in out
        assert "Methodology" in out
        assert "Severity rating" in out                     # the rating key (defines each level)
        assert "point-in-time" in out                       # the disclaimer
        # the executive risk line summarises the counts (2 high, 1 low here)
        assert "2 high" in out and "1 low" in out
        # the assessment window is derived from the findings' dates
        assert "2026-12-01" in out


def test_risk_line_handles_empty_and_clean_results():
    assert "No findings" in report._risk_line({s: 0 for s in report.SEVERITIES})
    clean = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 2}
    line = report._risk_line(clean)
    assert "2 info" in line and "No material security issues" in line
    # singular grammar for a single finding
    assert "1 finding (" in report._risk_line({"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0})


def test_priority_rollup_lists_critical_and_high_first():
    # both reports surface a priority list naming the high findings, and skip the low one
    for fn in (report.to_html, report.to_markdown):
        out = fn(ENG, FINDINGS)
        assert "Priority findings" in out
    # the helper picks only critical/high, in report order
    prio = report._priority_findings(FINDINGS)
    assert [f["severity"] for f in prio] == ["high", "high"]
    # a clean engagement (no critical/high) shows no priority block
    low_only = [{"title": "Missing HSTS", "severity": "low", "url": "", "created": "2026-12-01",
                 "description": "", "evidence": ""}]
    assert "Priority findings" not in report.to_markdown(ENG, low_only)


def test_retest_checklist_present_with_an_item_per_finding():
    md = report.to_markdown(ENG, FINDINGS)
    assert "Retest checklist" in md
    assert md.count("| \u2610 |") == len(FINDINGS)      # one unchecked box per finding
    html = report.to_html(ENG, FINDINGS)
    assert "Retest checklist" in html and "retest" in html
    # no checklist when there are no findings
    assert "Retest checklist" not in report.to_markdown(ENG, [])


def test_poc_segments_split_http_request_and_response():
    exchange = ("POST /login HTTP/1.1\r\nHost: acme.test\r\n\r\nuser=a&pass=b\n\n"
                "HTTP/1.1 302 Found\r\nLocation: /home\r\n")
    segs = report._poc_segments(exchange)
    assert [s[0] for s in segs] == ["Request", "Response"]
    assert "POST /login" in segs[0][1] and "302 Found" in segs[1][1]
    assert report._is_poc(exchange)
    # plain evidence is one unlabelled block and is not treated as a PoC
    plain = report._poc_segments("<script>alert(1)</script>")
    assert plain == [("", "<script>alert(1)</script>")]
    assert not report._is_poc("<script>alert(1)</script>")
    assert report._poc_segments("") == []


def test_poc_evidence_labelled_in_both_reports():
    f = [{"title": "SQLi", "severity": "critical", "url": "https://acme.test/x", "created": "2026-12-02",
          "description": "boolean oracle", "evidence": "GET /x?id=1 HTTP/1.1\nHost: acme.test\n\nHTTP/1.1 500 Error"}]
    for fn in (report.to_html, report.to_markdown):
        out = fn(ENG, f)
        assert "Proof of concept" in out


def test_window_from_finding_dates():
    assert report._window([]) == ""
    assert report._window([{"created": "2026-12-05"}]) == "2026-12-05"
    assert report._window(FINDINGS) == "2026-12-01"   # all three share the same date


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


def test_pdf_export_writes_a_valid_pdf(tmp_path):
    """The one-click PDF export renders the HTML report to a real PDF file off-screen."""
    pytest.importorskip("PySide6.QtWebEngineCore")
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication
    from wyrm.ui.pdfexport import html_to_pdf

    app = QApplication.instance() or QApplication([])
    out = tmp_path / "r.pdf"
    result = {}

    def done(ok, info):
        result["ok"], result["info"] = ok, info
        app.quit()

    html_to_pdf(report.to_html(ENG, FINDINGS), str(out), done)
    QTimer.singleShot(30000, app.quit)   # safety net so the test can't hang
    app.exec()

    assert result.get("ok") is True, result
    assert out.exists() and out.read_bytes()[:5] == b"%PDF-"
