"""Trending-exploit detection — which of a target's CVEs are being exploited *right now*.

"Trending" is not a hand-maintained list that goes stale the week after it's written; it's derived
from two live threat-intel feeds Wyrm already pulls, plus nuclei's community templates (auto-updated
every 6 h):

  * **CISA KEV** — the Known Exploited Vulnerabilities catalogue. A CVE lands on it only once CISA has
    evidence it is being exploited in the wild. Membership, the date it was added, and whether it is
    tied to ransomware campaigns all come straight from CISA.
  * **EPSS** (FIRST.org) — a model, re-scored daily, giving the probability a CVE will be exploited in
    the next 30 days. A high EPSS means attackers are actively weaponising it even if CISA hasn't
    catalogued it yet — the leading edge, ahead of KEV.

:func:`classify` takes the enriched CVE dicts produced by ``secsearch._enrich`` / ``intel.enrich_stack``
(each already carries ``kev``, ``epss``, ``percentile``, ``score``) and returns the subset that counts
as actively-exploited / trending, each with a plain-language reason and ranked most-urgent first.

Pure: no network, no I/O — fully testable offline. The feeds are fetched upstream; this module only
interprets what they returned.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field

# A CVE counts as trending when either feed flags it:
EPSS_HOT = 0.50          # EPSS probability ≥ 50% — attackers are actively weaponising it
EPSS_PERCENTILE = 0.95   # …or more likely to be exploited than 95% of all CVEs
KEV_RECENT_DAYS = 30     # a KEV entry added within this window is called out as "newly weaponised"


@dataclass
class Trending:
    """One trending CVE: the original enriched dict, why it's trending, and a sort rank."""
    cve: dict
    reasons: list[str] = field(default_factory=list)
    rank: float = 0.0

    @property
    def id(self) -> str:
        return str(self.cve.get("id", ""))

    @property
    def why(self) -> str:
        return "; ".join(self.reasons)


def _parse_date(s: str) -> _dt.date | None:
    try:
        return _dt.date.fromisoformat((s or "")[:10])
    except (ValueError, TypeError):
        return None


def why_trending(cve: dict, *, now: _dt.date | None = None) -> tuple[list[str], float]:
    """Return (reasons, rank) for one enriched CVE. Empty reasons => not trending.

    rank is a positive urgency score (higher = act sooner); it layers KEV over ransomware-use over
    recency over raw EPSS so the list leads with what is both confirmed-exploited and spreading."""
    now = now or _dt.date.today()
    reasons: list[str] = []
    rank = 0.0

    kev = cve.get("kev")
    if isinstance(kev, dict):
        rank += 1000.0
        reasons.append("On CISA KEV — confirmed exploited in the wild")
        if (kev.get("knownRansomwareCampaignUse") or "").strip().lower() == "known":
            rank += 500.0
            reasons.append("used in known ransomware campaigns")
        added = _parse_date(kev.get("dateAdded", ""))
        if added is not None and (now - added).days <= KEV_RECENT_DAYS:
            rank += 200.0
            reasons.append(f"newly weaponised — added to KEV {added.isoformat()}")

    epss = cve.get("epss")
    pct = cve.get("percentile")
    if isinstance(epss, (int, float)) and epss >= EPSS_HOT:
        rank += 100.0 + epss * 100.0
        reasons.append(f"high exploit probability — EPSS {round(epss * 100)}% (next 30 days)")
    elif isinstance(pct, (int, float)) and pct >= EPSS_PERCENTILE:
        rank += 50.0 + pct * 50.0
        reasons.append(f"top {max(1, round((1 - pct) * 100))}% most likely to be exploited "
                       f"(EPSS percentile {round(pct * 100)})")

    return reasons, rank


def classify(cves: list[dict], *, now: _dt.date | None = None) -> list[Trending]:
    """From enriched CVE dicts, return only the trending ones, most-urgent first."""
    out: list[Trending] = []
    for c in cves or []:
        reasons, rank = why_trending(c, now=now)
        if reasons:
            out.append(Trending(cve=c, reasons=reasons, rank=rank))
    out.sort(key=lambda t: (-t.rank, -(t.cve.get("epss") or 0), -(t.cve.get("score") or 0)))
    return out


def summarize(trending: list[Trending]) -> str:
    """One-line headline for the trending subset, or '' when nothing is trending."""
    if not trending:
        return ""
    kev = sum(1 for t in trending if isinstance(t.cve.get("kev"), dict))
    rank = sum(1 for t in trending if "ransomware" in t.why)
    bits = [f"{len(trending)} actively-exploited / trending"]
    if kev:
        bits.append(f"{kev} on CISA KEV")
    if rank:
        bits.append(f"{rank} used in ransomware")
    return " · ".join(bits)
