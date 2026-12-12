"""OWASP Top 10 coverage matrix + the online 'newer edition' heads-up (network mocked)."""
import pytest

from wyrm.security import standards


def test_assess_pass_fail_nottested_manual():
    tested, failed = standards.signals_from(
        active_findings=[{"check": "sqli", "title": "SQLi", "severity": "high"}],
        active_ran=["sqli", "ssrf"],
        passive_categories={"TLS": [{"severity": "medium", "title": "weak TLS"}]},
        cve_stack_ran=True, cve_count=2)
    m = standards.assess(tested, failed)
    by = {r["id"]: r for r in m["requirements"]}
    assert by["A03"]["status"] == "fail"        # sqli finding
    assert by["A10"]["status"] == "pass"        # ssrf ran, clean
    assert by["A02"]["status"] == "fail"        # passive:TLS had a medium issue
    assert by["A06"]["status"] == "fail"        # cve-stack found CVEs
    assert by["A04"]["status"] == "manual"      # Insecure Design — can't automate
    assert by["A09"]["status"] == "manual"


def test_manual_excluded_from_coverage_and_never_passed():
    m = standards.assess(tested=(), failed={})     # nothing tested
    assert m["coverage_pct"] == 0
    assert m["passed"] == 0
    assert m["manual"] == 2                          # A04 + A09
    assert all(r["status"] != "pass" for r in m["requirements"] if r["id"] in ("A04", "A09"))


def test_signals_from_untested_when_nothing_ran():
    tested, failed = standards.signals_from(active_ran=[], passive_categories={}, cve_stack_ran=False)
    m = standards.assess(tested, failed)
    assert next(r for r in m["requirements"] if r["id"] == "A03")["status"] == "not_tested"


def test_edition_metadata():
    assert standards.latest_edition() == "owasp-top-10-2021"
    assert standards.shipped_year() == 2021
    assert "A01" in {r.id for r in standards.requirements()}


def test_check_for_new_edition_detects_newer(monkeypatch):
    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return [{"name": "2017", "type": "dir"}, {"name": "2021", "type": "dir"},
                                {"name": "2025", "type": "dir"}, {"name": "docs", "type": "file"}]
    monkeypatch.setattr("requests.get", lambda *a, **k: R())
    res = standards.check_for_new_edition()
    assert res["newer"] is True and res["latest_year"] == 2025 and res["shipped_year"] == 2021


def test_check_for_new_edition_up_to_date(monkeypatch):
    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return [{"name": "2021", "type": "dir"}]
    monkeypatch.setattr("requests.get", lambda *a, **k: R())
    assert standards.check_for_new_edition()["newer"] is False


def test_check_for_new_edition_handles_rate_limit(monkeypatch):
    class R:
        status_code = 403
        def raise_for_status(self): pass
        def json(self): return []
    monkeypatch.setattr("requests.get", lambda *a, **k: R())
    assert "error" in standards.check_for_new_edition()


def test_check_for_new_edition_handles_network_error(monkeypatch):
    def boom(*a, **k): raise OSError("no net")
    monkeypatch.setattr("requests.get", boom)
    assert "error" in standards.check_for_new_edition()
