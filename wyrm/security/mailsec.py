#------------------------------------------------------------------------------
# Wyrm — wyrm/security/mailsec.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Developer: Kim (email anti-spoofing posture)
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Email spoofing posture for a domain (SPF / DMARC / DKIM / MTA-STS) — read-only public DNS lookups.

A domain with no SPF/DMARC (or a permissive policy) can be spoofed in phishing. For a domain this reports:
  * SPF — missing, a soft/neutral "all" (~all / ?all / +all) instead of -all, more than one SPF record, or an
    obvious over-10-lookup risk;
  * DMARC — missing, p=none (monitor only), pct below 100, or no aggregate-report address;
  * DKIM — whether any common selector publishes a key (informational: selectors are site-specific);
  * MTA-STS / TLS-RPT — present or not (informational), and whether the domain has MX at all.

It only queries public DNS (over HTTPS), so it is passive and not scope-gated. It never sends email.
"""
from __future__ import annotations

from . import doh

META = {"key": "mailsec", "name": "Email spoofing posture",
        "desc": "SPF / DMARC / DKIM / MTA-STS checks for a domain (read-only DNS)",
        "active": False, "takes": "domain"}

_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail", "smtp")


def _domain(target: str) -> str:
    raw = (target or "").strip().strip("'\"").rstrip("/")
    if not raw:
        raise ValueError("Enter a domain (for example example.com).")
    if "://" in raw:
        from urllib.parse import urlsplit
        raw = urlsplit(raw).hostname or ""
    raw = raw.split("/")[0].split(":")[0].strip("[]").rstrip(".").lower()
    if raw.startswith("www."):
        raw = raw[4:]
    if "." not in raw or " " in raw:
        raise ValueError(f"“{target}” is not a domain name.")
    return raw


def _txt(name: str, proxies, verify) -> list[str]:
    return doh.query(name, "TXT", proxies, verify)


def _spf_findings(domain, proxies, verify) -> list:
    records = [t for t in _txt(domain, proxies, verify) if t.lower().startswith("v=spf1")]
    if not records:
        return [{"title": "No SPF record", "severity": "medium",
                 "detail": "The domain publishes no SPF record, so receivers can't tell which servers may send "
                           "mail as it. Publish a v=spf1 record ending in -all.", "evidence": ""}]
    out = []
    if len(records) > 1:
        out.append({"title": "Multiple SPF records", "severity": "medium",
                    "detail": "More than one SPF record is published; RFC 7208 says this is invalid and receivers "
                              "may ignore SPF entirely. Merge them into one.", "evidence": " | ".join(records)})
    spf = records[0]
    low = spf.lower()
    if "+all" in low:
        out.append({"title": "SPF allows all senders (+all)", "severity": "high",
                    "detail": "The SPF record ends in +all, which authorises every server to send as this domain "
                              "— no protection at all. Use -all.", "evidence": spf})
    elif low.rstrip().endswith("?all") or "?all" in low:
        out.append({"title": "SPF is neutral (?all)", "severity": "low",
                    "detail": "The SPF record ends in ?all (neutral), so spoofed mail isn't marked as failing. "
                              "Use -all once you're confident of your senders.", "evidence": spf})
    elif "~all" in low:
        out.append({"title": "SPF is soft-fail (~all)", "severity": "low",
                    "detail": "The SPF record ends in ~all (soft-fail); spoofed mail is accepted but marked. "
                              "Move to -all (hard-fail) once senders are verified.", "evidence": spf})
    elif "-all" not in low:
        out.append({"title": "SPF has no 'all' mechanism", "severity": "low",
                    "detail": "The SPF record has no explicit all mechanism, so its default (neutral) applies. "
                              "End it with -all.", "evidence": spf})
    lookups = sum(low.count(k + ":") for k in ("include", "a", "mx", "exists", "redirect")) + low.count("ptr")
    if lookups > 10:
        out.append({"title": "SPF may exceed 10 DNS lookups", "severity": "low",
                    "detail": f"The record references about {lookups} mechanisms that each cost a DNS lookup; over "
                              "10 makes SPF fail (permerror). Flatten includes.", "evidence": spf})
    return out


def _dmarc_findings(domain, proxies, verify) -> list:
    records = [t for t in _txt("_dmarc." + domain, proxies, verify) if t.lower().startswith("v=dmarc1")]
    if not records:
        return [{"title": "No DMARC record", "severity": "medium",
                 "detail": "No _dmarc record, so even with SPF/DKIM a receiver has no policy telling it to reject "
                           "spoofed mail. Publish v=DMARC1 with p=quarantine or p=reject.", "evidence": ""}]
    rec = records[0]
    tags = {}
    for part in rec.split(";"):
        if "=" in part:
            k, _, v = part.strip().partition("=")
            tags[k.strip().lower()] = v.strip().lower()
    out = []
    policy = tags.get("p", "none")
    if policy == "none":
        out.append({"title": "DMARC policy is p=none (monitor only)", "severity": "medium",
                    "detail": "DMARC is in monitor mode, so spoofed mail is still delivered. Move to "
                              "p=quarantine, then p=reject, once reports look clean.", "evidence": rec})
    pct = tags.get("pct", "100")
    if pct.isdigit() and int(pct) < 100:
        out.append({"title": f"DMARC applies to only {pct}% of mail", "severity": "low",
                    "detail": f"pct={pct} means the policy covers part of your mail; raise it to 100.",
                    "evidence": rec})
    if "rua" not in tags:
        out.append({"title": "DMARC has no aggregate-report address", "severity": "info",
                    "detail": "No rua= address, so you receive no DMARC reports and can't see who sends as your "
                              "domain. Add rua=mailto:...", "evidence": rec})
    return out


def _dkim_finding(domain, proxies, verify) -> list:
    found = []
    for sel in _DKIM_SELECTORS:
        recs = [t for t in _txt(f"{sel}._domainkey.{domain}", proxies, verify)
                if "v=dkim1" in t.lower() or "p=" in t.lower()]
        if recs:
            found.append(sel)
    if found:
        return [{"title": "DKIM key published", "severity": "info",
                 "detail": f"Found a DKIM key on selector(s): {', '.join(found)}. (Selectors are site-specific, so "
                           "others may exist.)", "evidence": ", ".join(found)}]
    return [{"title": "No DKIM key on common selectors", "severity": "info",
             "detail": "No DKIM key was found on the usual selectors (default, google, selector1/2, …). DKIM may "
                       "still exist on a custom selector; this check can't enumerate them.", "evidence": ""}]


def _misc_findings(domain, proxies, verify) -> list:
    out = []
    mx = doh.query(domain, "MX", proxies, verify)
    if not mx:
        out.append({"title": "No MX records", "severity": "info",
                    "detail": "The domain has no mail servers (MX). If it never sends or receives mail, publish an "
                              "SPF record of 'v=spf1 -all' to make that explicit.", "evidence": ""})
    if not _txt("_mta-sts." + domain, proxies, verify):
        out.append({"title": "No MTA-STS policy", "severity": "info",
                    "detail": "No MTA-STS record, so a network attacker could downgrade inbound mail delivery from "
                              "TLS. Consider publishing MTA-STS.", "evidence": ""})
    if not _txt("_smtp._tls." + domain, proxies, verify):
        out.append({"title": "No TLS-RPT policy", "severity": "info",
                    "detail": "No TLS-RPT (_smtp._tls) record, so you get no reports of TLS delivery failures.",
                    "evidence": ""})
    return out


def run(target, proxies=None, verify=True, should_stop=None, progress=None) -> dict:
    domain = _domain(target)
    findings = []
    steps = (_spf_findings, _dmarc_findings, _dkim_finding, _misc_findings)
    for i, fn in enumerate(steps):
        if should_stop and should_stop():
            break
        if progress:
            progress(int(i * 100 / len(steps)))
        findings.extend(fn(domain, proxies, verify))
    if progress:
        progress(100)
    for f in findings:
        f.setdefault("url", "")
    highest = next((s for s in ("critical", "high", "medium", "low")
                    if any(f["severity"] == s for f in findings)), "")
    summary = (f"Email posture for {domain}: {len(findings)} note(s)"
               + (f", highest {highest}." if highest else ", no spoofing weaknesses."))
    return {"target": domain, "findings": findings, "summary": summary}
