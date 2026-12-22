#------------------------------------------------------------------------------
# Wyrm — wyrm/security/audit/triage.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Finding triage — the signal-to-noise layer over raw scanner output.

A scan (especially a crawl of a whole site) emits the same issue many times: "Missing security headers" on every
page, the same SQLi re-found on a re-scan, one bug reported at several URLs. Dumped as-is, that noise is what makes
a scanner unusable on a real target. This module, with pure/testable functions and no I/O:

  * consolidate(findings)  — collapse duplicates into one representative per issue, counting how many times it was
                             seen and listing the affected URLs (site-wide advisories collapse across URLs; an
                             active bug keeps its exact location);
  * priority(finding)      — a single sortable score (severity first, confidence second) so the most important and
                             most-trustworthy issues rise to the top;
  * needs_review(finding)  — flags tentative-confidence findings a human should verify before reporting (the
                             practical "might be a false positive" signal — we never silently drop a finding);
  * triage(findings)       — consolidate + score + annotate + sort, ready for the UI or the report.

Annotations added to each returned finding dict (originals are not mutated): `_priority` (int), `_review` (bool),
`_dups` (int, how many raw findings collapsed into it), `_urls` (sample of affected URLs, capped)."""
from __future__ import annotations

from urllib.parse import urlsplit

# Severity dominates the score; confidence is a smaller tie-breaker so a tentative critical still outranks a firm
# low (it deserves a human's eyes first), while firm beats tentative at the same severity.
_SEV_WEIGHT = {"critical": 500, "high": 400, "medium": 300, "low": 200, "info": 100}
_CONF_WEIGHT = {"certain": 30, "firm": 30, "tentative": 10}
_CONF_DEFAULT = 15   # passive findings often carry no confidence: sit between firm and tentative

_URL_SAMPLE_CAP = 10


def _sev(f) -> str:
    return str(f.get("severity") or "info").lower()


def _conf(f) -> str:
    return str(f.get("confidence") or "").lower()


def priority(f) -> int:
    """Sortable importance score; higher = show first."""
    return _SEV_WEIGHT.get(_sev(f), 100) + _CONF_WEIGHT.get(_conf(f), _CONF_DEFAULT)


def needs_review(f) -> bool:
    """A tentative-confidence finding is the one a tester should verify by hand before trusting/reporting it —
    the honest, non-destructive form of 'this might be a false positive'."""
    return _conf(f) == "tentative"


def _host_path(url: str) -> str:
    try:
        s = urlsplit(url or "")
        return (s.hostname or "") + (s.path or "")
    except ValueError:
        return url or ""


def _dedup_key(f) -> tuple:
    """What makes two findings 'the same issue'. A site-wide advisory (info severity, or no specific parameter) is
    the same issue wherever it appears, so it collapses across URLs. An active bug is tied to its exact location
    (check + location + parameter + host/path), so two genuinely different injection points stay separate."""
    check = f.get("check") or f.get("title", "")
    title = f.get("title", "")
    if _sev(f) == "info" or not f.get("param"):
        return (check, title)
    return (check, title, f.get("loc", ""), f.get("param", ""), _host_path(f.get("url", "")))


def consolidate(findings) -> list[dict]:
    """Collapse duplicate findings. Each returned dict is a copy of the strongest representative of its group, with
    `_dups` (how many collapsed in) and `_urls` (a capped sample of the affected URLs). Order follows first
    appearance; sorting is triage()'s job."""
    groups: dict[tuple, dict] = {}
    order: list[tuple] = []
    for f in findings:
        k = _dedup_key(f)
        url = f.get("url", "")
        if k not in groups:
            g = dict(f)
            g["_dups"] = 1
            g["_urls"] = [url] if url else []
            groups[k] = g
            order.append(k)
            continue
        g = groups[k]
        g["_dups"] += 1
        if url and url not in g["_urls"] and len(g["_urls"]) < _URL_SAMPLE_CAP:
            g["_urls"].append(url)
        if priority(f) > priority(g):   # keep the strongest-confidence/severity instance as the representative
            dups, urls = g["_dups"], g["_urls"]
            g.clear()
            g.update(f)
            g["_dups"] = dups
            g["_urls"] = urls
    return [groups[k] for k in order]


def triage(findings) -> list[dict]:
    """Consolidate, score, annotate and sort. Returns most-important-first; within equal importance, trustworthy
    (firm) before needs-review (tentative), then the most-repeated issues. Input findings are not mutated."""
    out = consolidate(findings)
    for f in out:
        f["_priority"] = priority(f)
        f["_review"] = needs_review(f)
    out.sort(key=lambda f: (-f["_priority"], 1 if f["_review"] else 0, -f.get("_dups", 1)))
    return out


def summarize(findings) -> dict:
    """Quick totals for a status line: counts by severity, how many need review, and how much noise was removed."""
    raw = len(findings)
    tri = triage(findings)
    by_sev: dict[str, int] = {}
    review = 0
    for f in tri:
        by_sev[_sev(f)] = by_sev.get(_sev(f), 0) + 1
        review += 1 if f["_review"] else 0
    return {"raw": raw, "unique": len(tri), "collapsed": raw - len(tri), "review": review, "by_severity": by_sev}
