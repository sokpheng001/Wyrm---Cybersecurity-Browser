#------------------------------------------------------------------------------
# Wyrm — wyrm/security/defense.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Blue-team defense: the *other* half of the tool. Where the red-team side proves what's exploitable, this turns
the same data Wyrm already gathers — the passive Overview analysis and the whole-stack CVE scan — into a
**defender's** answer: *what do I fix, and in what order?*

Two pure jobs, both testable offline (the network scans are done by the panel; this only interprets results):

  * :func:`remediation` / :func:`report` — a prioritised hardening list. Every passive issue and every stack CVE
    becomes a fix item with concrete guidance, ordered so the things **being exploited right now** (on CISA KEV /
    high EPSS) rise to the top, then by severity.
  * :func:`exposure` — for the asset monitor: which of an asset's components are on the live trending-exploit
    feeds, so a defender learns "your stack is being attacked in the wild" the moment it is.
"""
from __future__ import annotations

# Concrete remediation per passive-analysis category (analyzer.issue category -> how to fix it).
FIXES = {
    "Content-Security-Policy": "Add a strict Content-Security-Policy (e.g. default-src 'self'; object-src 'none'; "
                               "base-uri 'none'; frame-ancestors 'none') and drop 'unsafe-inline'/'unsafe-eval'.",
    "Security headers": "Set the missing security headers: X-Content-Type-Options: nosniff, a frame-ancestors / "
                        "X-Frame-Options policy, Referrer-Policy, Strict-Transport-Security and Permissions-Policy.",
    "Cookies": "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies and scope them to the "
               "narrowest path/domain they need.",
    "TLS": "Disable TLS 1.0/1.1 and weak ciphers, enable TLS 1.2+/1.3, turn on HSTS with includeSubDomains (and "
           "preload), and fix any certificate/chain/expiry problems.",
    "Page": "Serve every resource over HTTPS, remove mixed content, and keep sensitive data out of the HTML and "
            "comments.",
    "CORS": "Restrict Access-Control-Allow-Origin to an explicit allowlist; never pair a wildcard or reflected "
            "origin with Access-Control-Allow-Credentials: true.",
    "Information disclosure": "Strip version banners, stack traces and internal paths from responses and return "
                             "generic error pages.",
    "Technologies": "Keep every component patched to a supported version and remove software you don't use.",
    "Authentication flow": "Use the authorization-code flow with PKCE, a state parameter and an exact https "
                           "redirect_uri; sign and validate SAML assertions; keep tokens out of URLs.",
    "JavaScript: possible secrets": "Rotate the leaked credential now and move it server-side — never ship secrets "
                                    "in client-side JavaScript.",
    "JavaScript: endpoints": "Review the exposed endpoints: enforce authorization server-side on each and don't "
                             "rely on them being hidden.",
}
_DEFAULT_FIX = "Review the finding detail and remediate; confirm the fix and re-scan."

# A few title-specific overrides where the category fix is too generic.
_TITLE_FIXES = {
    "No clickjacking protection": "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), or "
                                  "X-Frame-Options: DENY, so the page can't be framed.",
    "Password form submits over HTTP": "Serve the login form and its target over HTTPS only, and set HSTS.",
    "Form submits to an HTTP URL": "Point the form action at an https:// URL and serve the page over HTTPS.",
    "POST form without a visible CSRF token": "Add an anti-CSRF token (or SameSite cookies + origin checks) to "
                                              "state-changing POST requests.",
}

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _fix_for(issue: dict) -> str:
    return _TITLE_FIXES.get(issue.get("title", ""), FIXES.get(issue.get("category", ""), _DEFAULT_FIX))


def remediation(issues=None, stack_cves=None) -> list[dict]:
    """Turn passive issues + stack CVEs into a prioritised fix list.

    issues     : analyzer.analyze()['issues'] — dicts with category/title/severity/detail.
    stack_cves : intel.enrich_stack()['cves'] — dicts with id/severity/kev/epss/affects.

    Returns a list of {title, severity, category, why, fix, exploited_now}, most urgent first. 'exploited_now'
    is True for a CVE on CISA KEV or with high EPSS — those sort above everything else."""
    items: list[dict] = []
    for i in issues or []:
        sev = (i.get("severity") or "info").lower()
        if sev == "info":                      # info notes aren't remediation work (e.g. "CSP looks strong")
            continue
        items.append({"title": i.get("title", ""), "severity": sev, "category": i.get("category", ""),
                      "why": i.get("detail", "") or i.get("evidence", ""), "fix": _fix_for(i),
                      "exploited_now": False})
    for c in stack_cves or []:
        kev = bool(c.get("kev"))
        epss = c.get("epss")
        hot = kev or (isinstance(epss, (int, float)) and epss >= 0.5)
        affects = ", ".join(c.get("affects", [])) or "a detected component"
        why = f"{affects}: {str(c.get('summary', ''))[:160]}".strip().rstrip(":")
        if kev:
            why += "  [on CISA KEV — exploited in the wild]"
        elif isinstance(epss, (int, float)) and epss >= 0.5:
            why += f"  [EPSS {round(epss * 100)}% — likely to be exploited]"
        items.append({"title": f"{c.get('id', 'CVE')} in {affects}", "severity": (c.get("severity") or "high").lower(),
                      "category": "Vulnerable component", "why": why,
                      "fix": "Upgrade or replace the affected component to a fixed version; if you can't patch "
                             "immediately, apply a virtual patch / WAF rule and restrict exposure.",
                      "exploited_now": hot})
    items.sort(key=lambda x: (not x["exploited_now"], _SEV_RANK.get(x["severity"], 4)))
    return items


def report(analysis: dict | None = None, stack: dict | None = None) -> dict:
    """A defender's hardening report: grade + 'fix first' (exploited-now or critical/high) vs 'then harden'.

    analysis : the analyzer.analyze() result (uses its 'issues' and 'grade').
    stack    : the intel.enrich_stack() result (uses its 'cves')."""
    analysis = analysis or {}
    items = remediation(analysis.get("issues", []), (stack or {}).get("cves", []))
    fix_now = [x for x in items if x["exploited_now"] or x["severity"] in ("critical", "high")]
    harden = [x for x in items if x not in fix_now]
    return {"grade": analysis.get("grade", "–"), "items": items, "fix_now": fix_now, "harden": harden,
            "exploited_now": sum(1 for x in items if x["exploited_now"]), "total": len(items)}


def exposure(stack: dict | None = None) -> dict:
    """For the asset monitor: which components are being exploited right now. Reuses the trending classifier."""
    from . import trending
    cves = (stack or {}).get("cves", [])
    hot = trending.classify(cves)
    return {"trending": hot, "trending_count": len(hot),
            "kev": sum(1 for t in hot if isinstance(t.cve.get("kev"), dict)),
            "total_cves": len(cves), "headline": trending.summarize(hot)}
