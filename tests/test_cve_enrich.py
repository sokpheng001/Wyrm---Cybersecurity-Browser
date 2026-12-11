#------------------------------------------------------------------------------
# Wyrm — tests/test_cve_enrich.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""enrich_stack: automatic, whole-stack CVE lookup across OSV ecosystems + NVD, ranked by KEV -> EPSS -> CVSS.

Network is mocked throughout — these tests cover the routing, de-duplication, "affects" tracking, NVD throttle
cap and partial-failure behaviour, not the live feeds."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security import intel, secsearch  # noqa: E402


def _no_enrich(monkeypatch):
    # neutralise the live KEV/EPSS enrich so ranking is deterministic and offline
    def fake_enrich(cves, errors):
        for c in cves:
            c.setdefault("kev", None)
            c.setdefault("epss", None)
            c.setdefault("percentile", None)
        cves.sort(key=lambda c: (c["kev"] is None, -(c.get("epss") or 0), -(c.get("score") or 0)))
        return cves
    monkeypatch.setattr(secsearch, "_enrich", fake_enrich)


def test_osv_ecosystem_is_chosen_for_mapped_components(monkeypatch):
    _no_enrich(monkeypatch)
    calls = {}

    def fake_osv(pkg, ver, ecosystem="npm"):
        calls[pkg] = ecosystem
        return [{"id": "CVE-2020-0001", "summary": "x", "severity": "high", "score": 7.5}]

    def fake_nvd(name, ver):
        raise AssertionError("NVD should not be called for a mapped library")

    monkeypatch.setattr(intel, "cves_osv", fake_osv)
    monkeypatch.setattr(intel, "cves_nvd", fake_nvd)

    res = intel.enrich_stack([{"name": "Django", "version": "3.1.0"},
                              {"name": "jQuery", "version": "1.12.4"}], throttle=False)
    # Django -> PyPI, jQuery -> npm
    assert calls["django"] == "PyPI"
    assert calls["jquery"] == "npm"
    assert {c["source"] for c in res["components"]} == {"PyPI", "npm"}


def test_unmapped_component_falls_back_to_nvd(monkeypatch):
    _no_enrich(monkeypatch)

    monkeypatch.setattr(intel, "cves_osv", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no OSV")))
    monkeypatch.setattr(intel, "cves_nvd",
                        lambda name, ver: [{"id": "CVE-2021-23017", "summary": "nginx", "severity": "high", "score": 7.7}])

    res = intel.enrich_stack([{"name": "nginx", "version": "1.18.0"}], throttle=False)
    assert res["components"][0]["source"] == "NVD"
    assert res["cves"][0]["id"] == "CVE-2021-23017"


def test_duplicate_cve_across_components_is_merged_with_affects(monkeypatch):
    _no_enrich(monkeypatch)

    def fake_osv(pkg, ver, ecosystem="npm"):
        return [{"id": "CVE-2020-11022", "summary": "jQuery XSS", "severity": "medium", "score": 6.1}]

    monkeypatch.setattr(intel, "cves_osv", fake_osv)
    res = intel.enrich_stack([{"name": "jquery", "version": "1.12.4"},
                              {"name": "jquery-ui", "version": "1.12.1"}], throttle=False)
    # the same CVE from two components collapses to one row listing both
    ids = [c["id"] for c in res["cves"]]
    assert ids.count("CVE-2020-11022") == 1
    affects = res["cves"][0]["affects"]
    assert "jquery 1.12.4" in affects and "jquery-ui 1.12.1" in affects


def test_ranking_puts_kev_then_epss_then_cvss_first(monkeypatch):
    # use the real _enrich but mock its KEV/EPSS feeds
    monkeypatch.setattr(secsearch, "kev_catalog", lambda: {"CVE-0000-KEV": {"cveID": "CVE-0000-KEV"}})
    monkeypatch.setattr(secsearch, "epss",
                        lambda ids: {"CVE-0000-EPSS": {"epss": 0.9, "percentile": 0.99}})

    def fake_osv(pkg, ver, ecosystem="npm"):
        return [{"id": "CVE-0000-LOW", "severity": "low", "score": 2.0},
                {"id": "CVE-0000-EPSS", "severity": "medium", "score": 5.0},
                {"id": "CVE-0000-KEV", "severity": "high", "score": 7.0}]

    monkeypatch.setattr(intel, "cves_osv", fake_osv)
    res = intel.enrich_stack([{"name": "lodash", "version": "4.17.0"}], throttle=False)
    order = [c["id"] for c in res["cves"]]
    assert order[0] == "CVE-0000-KEV"       # known-exploited wins
    assert order[1] == "CVE-0000-EPSS"      # then highest exploit probability
    assert order[2] == "CVE-0000-LOW"       # lowest last


def test_one_component_failing_does_not_sink_the_rest(monkeypatch):
    _no_enrich(monkeypatch)

    def fake_osv(pkg, ver, ecosystem="npm"):
        if pkg == "flask":
            raise RuntimeError("boom")
        return [{"id": "CVE-2020-0002", "severity": "high", "score": 8.0}]

    monkeypatch.setattr(intel, "cves_osv", fake_osv)
    res = intel.enrich_stack([{"name": "flask", "version": "1.0"},
                              {"name": "django", "version": "3.1.0"}], throttle=False)
    assert any("flask" in e for e in res["errors"])
    assert any(c.get("error") for c in res["components"])
    assert res["cves"] and res["cves"][0]["id"] == "CVE-2020-0002"


def test_components_without_a_version_are_skipped(monkeypatch):
    _no_enrich(monkeypatch)
    monkeypatch.setattr(intel, "cves_osv", lambda *a, **k: [])
    monkeypatch.setattr(intel, "cves_nvd", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no version")))
    res = intel.enrich_stack([{"name": "nginx", "version": ""}, {"name": "", "version": "1.0"}], throttle=False)
    assert res["components"] == [] and res["cves"] == []


def test_nvd_cap_limits_unmapped_lookups(monkeypatch):
    _no_enrich(monkeypatch)
    seen = {"n": 0}

    def fake_nvd(name, ver):
        seen["n"] += 1
        return []

    monkeypatch.setattr(intel, "cves_nvd", fake_nvd)
    techs = [{"name": f"server{i}", "version": "1.0"} for i in range(5)]
    intel.enrich_stack(techs, throttle=False, nvd_cap=2)
    assert seen["n"] == 2       # only the first two unmapped components hit NVD; the rest are marked skipped
