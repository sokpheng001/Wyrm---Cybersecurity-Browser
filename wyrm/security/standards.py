#------------------------------------------------------------------------------
# Wyrm — wyrm/security/standards.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Standard Test: measure a target against a recognised security standard and report *coverage*, not just findings.

Point tools answer "what bugs did you find?". A pentester or auditor also needs "what did we test, against which
standard, and what's left?". This module maps Wyrm's own checks (the active audit in audit/checks.py, the passive
Overview analysis, and the whole-stack CVE scan) onto the OWASP Top 10 (2021) categories, then turns a run's
results into a coverage + compliance matrix: per category, whether it was tested, whether it passed or failed,
and — honestly — which categories Wyrm can't test automatically and need manual review.

    assess(tested, failed)      -> the matrix (pure; takes normalised signals, does no I/O)
    signals_from(...)           -> build (tested, failed) from a real audit + Overview + CVE run
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Requirement:
    id: str
    title: str
    signals: tuple          # coverage sources: active-check keys, "passive:<Overview category>", or special signals
    manual: bool = False    # Wyrm can't test this from outside — flagged for manual review, never silently "passed"
    guidance: str = ""      # what the tester should do (always, but especially for the manual categories)


# A "signal" is one thing that provides coverage:
#   * an active-check key exactly as in audit/checks.py (e.g. "xss", "sqli", "ssrf")
#   * "passive:<category>" — a category from the Overview passive analysis (e.g. "passive:TLS")
#   * "cve-stack" — the whole-stack CVE scan (intel.enrich_stack) having run
OWASP_TOP_10_2021: tuple = (
    Requirement("A01", "Broken Access Control",
                ("cors", "traversal", "ip-auth-bypass", "nextjs-middleware-bypass", "http-methods", "graphql-csrf",
                 "passive:CORS"),
                guidance="Also test IDOR/BOLA and vertical/horizontal privilege escalation by hand in an "
                         "authenticated session — those are context-specific and can't be fully automated."),
    Requirement("A02", "Cryptographic Failures",
                ("passive:TLS", "passive:Cookies", "tlsaudit", "passive:Page"),
                guidance="Confirm strong TLS, cookie Secure/HttpOnly/SameSite flags, HTTPS-only, and that no "
                         "sensitive data is sent or stored in the clear."),
    Requirement("A03", "Injection",
                ("xss", "sqli", "nosqli", "ldapi", "xpathi", "ssti", "cmdi", "crlf", "host-header",
                 "cookie-injection"),
                guidance="Covers reflected/stored XSS, SQL/NoSQL/LDAP/XPath, SSTI, OS command and header injection."),
    Requirement("A04", "Insecure Design", (), manual=True,
                guidance="Design-level weaknesses — missing rate limits, flawed workflows, weak trust boundaries — "
                         "need manual threat modelling. Wyrm can't test these automatically."),
    Requirement("A05", "Security Misconfiguration",
                ("passive:Security headers", "passive:Content-Security-Policy", "exposed-file", "http-methods",
                 "verbose-error", "passive:Information disclosure", "cors"),
                guidance="Review security headers, CSP, exposed files/VCS, verbose errors and default configs."),
    Requirement("A06", "Vulnerable and Outdated Components",
                ("cve-stack", "passive:Technologies", "nextjs-middleware-bypass"),
                guidance="Run ‘Scan stack for CVEs’ on the detected technologies; patch or replace anything with "
                         "known CVEs (ranked here by CISA KEV, EPSS and CVSS)."),
    Requirement("A07", "Identification and Authentication Failures",
                ("jwt-none", "jwt-weak-secret", "csrf", "passive:Cookies"),
                guidance="Also test password policy, brute-force/credential-stuffing protection, session "
                         "fixation/rotation and MFA by hand."),
    Requirement("A08", "Software and Data Integrity Failures",
                ("passive:Content-Security-Policy", "nextjs-middleware-bypass", "web-cache-poisoning",
                 "cache-deception"),
                guidance="Check Subresource Integrity on third-party scripts, update/CI integrity and insecure "
                         "deserialization."),
    Requirement("A09", "Security Logging and Monitoring Failures", (), manual=True,
                guidance="Detection and response can't be observed from outside — review logging, alerting and "
                         "incident response with the operations team."),
    Requirement("A10", "Server-Side Request Forgery (SSRF)",
                ("ssrf",),
                guidance="Covers SSRF against internal services, cloud metadata and the network perimeter."),
)

STANDARDS = {"owasp-top-10-2021": ("OWASP Top 10 (2021)", OWASP_TOP_10_2021)}
# Each shipped edition's publication year. The mapping of categories to Wyrm's own checks is intrinsic to Wyrm
# (only Wyrm knows which checks cover which category), so it lives here in code, not behind a live fetch — and it
# is *versioned*: a new OWASP edition is a normal shipped release. check_for_new_edition() pings OWASP's published
# source to tell you when a newer edition exists than the one shipped, so the mapping never silently falls behind.
EDITION_YEARS = {"owasp-top-10-2021": 2021}
DEFAULT_STANDARD = "owasp-top-10-2021"


def latest_edition() -> str:
    """The newest shipped edition key (by publication year)."""
    return max(EDITION_YEARS, key=EDITION_YEARS.get)


def shipped_year() -> int:
    return max(EDITION_YEARS.values())


def check_for_new_edition(proxies=None, verify=True, timeout: float = 10) -> dict:
    """Heads-up only: ask OWASP's published source whether a newer Top 10 edition exists than the one Wyrm ships.

    Deliberately does NOT drive the assessment — a coverage report must stay reproducible, so it is computed from
    the edition shipped in the app, never from a value a server returned this minute. This just lets the user know
    it is time to add a newer edition's mapping. Returns {shipped_year, latest_year, newer, editions, source} or
    {error}."""
    import re
    import requests
    url = "https://api.github.com/repos/OWASP/Top10/contents"
    try:
        r = requests.get(url, headers={"User-Agent": "Wyrm", "Accept": "application/vnd.github+json"},
                         timeout=timeout, proxies=proxies, verify=verify)
        if r.status_code == 403:
            return {"error": "GitHub rate limit reached — try again later."}
        r.raise_for_status()
        years = sorted({int(m.group()) for e in r.json() if e.get("type") == "dir"
                        for m in [re.fullmatch(r"20\d{2}", e.get("name", ""))] if m})
    except Exception as e:  # noqa: BLE001
        return {"error": f"Couldn't reach OWASP's repository: {e}"}
    if not years:
        return {"error": "Couldn't read the list of editions from OWASP."}
    latest = max(years)
    return {"shipped_year": shipped_year(), "latest_year": latest, "newer": latest > shipped_year(),
            "editions": years, "source": "https://github.com/OWASP/Top10"}


def requirements(standard: str = DEFAULT_STANDARD) -> tuple:
    return STANDARDS.get(standard, STANDARDS[DEFAULT_STANDARD])[1]


def signal_index(standard: str = "owasp-top-10-2021") -> dict:
    """signal id -> list of requirement ids it contributes coverage to (a signal may map to several)."""
    idx: dict = {}
    for r in requirements(standard):
        for s in r.signals:
            idx.setdefault(s, []).append(r.id)
    return idx


def assess(tested, failed: dict | None = None, standard: str = "owasp-top-10-2021") -> dict:
    """Build the coverage + compliance matrix.

    tested : iterable of signal ids that were actually evaluated this run.
    failed : {signal id -> [finding dicts]} for signals that found a problem (a subset of tested).

    Returns {standard, requirements:[{id,title,status,tested,findings,guidance}], coverage_pct,
             passed, failed, not_tested, manual}. status is pass | fail | not_tested | manual.
    Manual categories are never counted as passed and never counted in coverage — they're called out honestly."""
    tested = set(tested or ())
    failed = failed or {}
    rows, cov_num, cov_den = [], 0, 0
    n_pass = n_fail = n_untested = n_manual = 0
    name, reqs = STANDARDS.get(standard, STANDARDS["owasp-top-10-2021"])
    for r in reqs:
        if r.manual:
            rows.append({"id": r.id, "title": r.title, "status": "manual", "tested": [], "findings": [],
                         "guidance": r.guidance})
            n_manual += 1
            continue
        mapped = set(r.signals)
        got = sorted(mapped & tested)
        fails = [f for s in r.signals for f in failed.get(s, [])]
        cov_den += 1
        if got:
            cov_num += 1
        if fails:
            status, n_fail = "fail", n_fail + 1
        elif got:
            status, n_pass = "pass", n_pass + 1
        else:
            status, n_untested = "not_tested", n_untested + 1
        rows.append({"id": r.id, "title": r.title, "status": status, "tested": got, "findings": fails,
                     "guidance": r.guidance})
    return {"standard": name, "requirements": rows, "coverage_pct": round(100 * cov_num / cov_den) if cov_den else 0,
            "passed": n_pass, "failed": n_fail, "not_tested": n_untested, "manual": n_manual}


def signals_from(active_findings=None, active_ran=None, passive_categories=None,
                 cve_stack_ran: bool = False, cve_count: int = 0, standard: str = "owasp-top-10-2021") -> tuple:
    """Turn a real run into (tested, failed) for assess().

    active_findings : findings from the active audit — dicts with a "check"/"key" and "title"/"severity".
    active_ran      : check keys that were actually executed (default: every key the standard references).
    passive_categories : {category: issues} or iterable of categories the Overview passive analysis produced.
    cve_stack_ran / cve_count : did the whole-stack CVE scan run, and how many CVEs it found.
    """
    known = set(signal_index(standard))
    # which active checks ran: caller's list, else assume the full standard set was attempted
    tested = set()
    if active_ran is not None:
        tested |= {k for k in active_ran}
    else:
        tested |= {s for s in known if not s.startswith("passive:") and s != "cve-stack"}
    failed: dict = {}
    for f in (active_findings or []):
        key = f.get("check") or f.get("key")
        if key:
            tested.add(key)
            failed.setdefault(key, []).append(f)
    for cat in (passive_categories or ()):
        sig = f"passive:{cat}"
        tested.add(sig)
        issues = passive_categories[cat] if isinstance(passive_categories, dict) else None
        bad = [i for i in (issues or []) if str(i.get("severity", "")).lower() in ("low", "medium", "high", "critical")]
        if bad:
            failed.setdefault(sig, []).extend(bad)
    if cve_stack_ran:
        tested.add("cve-stack")
        if cve_count:
            failed.setdefault("cve-stack", []).append(
                {"title": f"{cve_count} known CVE(s) in detected components", "severity": "high"})
    return tested, failed
