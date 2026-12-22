#------------------------------------------------------------------------------
# Wyrm — tests/test_finding_triage.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Finding triage: consolidation of duplicate/site-wide findings, priority scoring, and the needs-review tier."""
from wyrm.security.audit import triage


def _f(check, sev, conf="firm", title=None, loc="query", param="q", url="https://t.example/a"):
    return {"check": check, "title": title or check, "severity": sev, "confidence": conf,
            "loc": loc, "param": param, "url": url}


def test_sitewide_passive_collapses_across_urls():
    # "Missing security headers" on five pages -> one finding, dups=5, with a sample of URLs.
    fs = [_f("missing-headers", "medium", conf="", title="Missing security headers", loc="", param="",
             url=f"https://t.example/page{i}") for i in range(5)]
    out = triage.consolidate(fs)
    assert len(out) == 1
    assert out[0]["_dups"] == 5
    assert len(out[0]["_urls"]) == 5


def test_same_active_bug_rescanned_collapses():
    a = _f("sqli", "high", url="https://t.example/item?id=1")
    b = _f("sqli", "high", url="https://t.example/item?id=1")   # same place, re-found
    out = triage.consolidate([a, b])
    assert len(out) == 1 and out[0]["_dups"] == 2


def test_distinct_injection_points_stay_separate():
    a = _f("sqli", "high", param="id")
    b = _f("sqli", "high", param="name")
    assert len(triage.consolidate([a, b])) == 2


def test_strongest_representative_kept():
    weak = _f("xss", "high", conf="tentative")
    firm = _f("xss", "high", conf="firm")
    out = triage.consolidate([weak, firm])
    assert len(out) == 1
    assert out[0]["confidence"] == "firm"      # the firmer instance represents the group
    assert out[0]["_dups"] == 2


def test_priority_orders_severity_then_confidence():
    assert triage.priority(_f("a", "critical")) > triage.priority(_f("a", "high"))
    assert triage.priority(_f("a", "high", conf="firm")) > triage.priority(_f("a", "high", conf="tentative"))
    # a tentative critical still outranks a firm low — it deserves human eyes first
    assert triage.priority(_f("a", "critical", conf="tentative")) > triage.priority(_f("a", "low", conf="firm"))


def test_needs_review_flags_tentative_only():
    assert triage.needs_review(_f("a", "high", conf="tentative")) is True
    assert triage.needs_review(_f("a", "high", conf="firm")) is False


def test_triage_sorts_and_annotates():
    fs = [
        _f("low-firm", "low", conf="firm", param="p1"),
        _f("crit-firm", "critical", conf="firm", param="p2"),
        _f("high-tent", "high", conf="tentative", param="p3"),
    ]
    out = triage.triage(fs)
    assert [f["check"] for f in out] == ["crit-firm", "high-tent", "low-firm"]
    assert all("_priority" in f and "_review" in f and "_dups" in f for f in out)
    assert out[1]["_review"] is True       # the tentative high is flagged for review


def test_summary_counts_noise_removed():
    fs = [_f("missing-headers", "medium", conf="", title="Missing security headers", loc="", param="",
             url=f"https://t.example/p{i}") for i in range(4)]
    fs.append(_f("xss", "high", conf="tentative"))
    s = triage.summarize(fs)
    assert s["raw"] == 5
    assert s["unique"] == 2
    assert s["collapsed"] == 3
    assert s["review"] == 1


def test_originals_not_mutated():
    f = _f("sqli", "high")
    triage.triage([f])
    assert "_priority" not in f and "_dups" not in f   # triage copies; the caller's dicts stay clean
