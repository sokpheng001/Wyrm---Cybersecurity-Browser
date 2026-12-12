"""Blue-team defense: prioritised hardening report + asset exposure (pure, offline)."""
from wyrm.security import defense


def _issue(cat, title, sev, detail=""):
    return {"category": cat, "title": title, "severity": sev, "detail": detail}


def test_remediation_prioritises_exploited_now():
    issues = [_issue("Security headers", "Missing X-Frame-Options", "medium"),
              _issue("TLS", "Weak ciphers", "high")]
    cves = [{"id": "CVE-2024-1", "severity": "critical", "epss": 0.02, "kev": None, "affects": ["nginx 1.18"]},
            {"id": "CVE-2024-2", "severity": "high", "epss": 0.9,
             "kev": {"cveID": "CVE-2024-2"}, "affects": ["nginx 1.18"], "summary": "rce"}]
    items = defense.remediation(issues, cves)
    # the KEV CVE must be first (exploited now), ahead of the critical-but-quiet CVE and the high TLS issue
    assert items[0]["title"].startswith("CVE-2024-2")
    assert items[0]["exploited_now"] is True
    assert "CISA KEV" in items[0]["why"]


def test_remediation_skips_info_and_adds_fixes():
    items = defense.remediation([_issue("Content-Security-Policy", "CSP looks strong", "info"),
                                 _issue("Cookies", "No HttpOnly", "low")])
    assert len(items) == 1                       # info dropped
    assert items[0]["category"] == "Cookies"
    assert "HttpOnly" in items[0]["fix"]


def test_title_specific_fix_wins():
    items = defense.remediation([_issue("Page", "No clickjacking protection", "medium")])
    assert "frame-ancestors" in items[0]["fix"]


def test_report_splits_fix_now_and_harden():
    analysis = {"grade": "C", "issues": [_issue("Security headers", "Missing HSTS", "medium"),
                                         _issue("TLS", "TLS 1.0 enabled", "high")]}
    stack = {"cves": [{"id": "CVE-x", "severity": "high", "kev": {"cveID": "CVE-x"}, "affects": ["a 1"]}]}
    r = defense.report(analysis, stack)
    assert r["grade"] == "C"
    assert r["exploited_now"] == 1
    assert any(x["severity"] == "high" for x in r["fix_now"])
    assert all(x["severity"] in ("low", "medium") and not x["exploited_now"] for x in r["harden"])


def test_report_empty():
    r = defense.report()
    assert r["total"] == 0 and r["fix_now"] == [] and r["grade"] == "–"


def test_exposure_counts_trending():
    stack = {"cves": [
        {"id": "CVE-a", "kev": {"cveID": "CVE-a", "dateAdded": "2020-01-01"}, "epss": 0.1},
        {"id": "CVE-b", "kev": None, "epss": 0.8},
        {"id": "CVE-c", "kev": None, "epss": 0.01},
    ]}
    e = defense.exposure(stack)
    assert e["total_cves"] == 3
    assert e["trending_count"] == 2      # KEV one + high-EPSS one
    assert e["kev"] == 1
    assert e["headline"]
