#------------------------------------------------------------------------------
# Wyrm — wyrm/security/chain.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Attack-chain narration.

A pentest report lands hardest when separate confirmed primitives are shown as ONE path to real impact — e.g.
*info leak → IDOR → privilege escalation → account takeover*. This stitches an ordered list of confirmed steps into
a single narrated proof and computes the chain's overall severity (a chain that reaches account takeover or RCE is
critical, even if each individual step was 'only' high).

Pure text generation over the data the operator confirmed — no I/O.
"""
from __future__ import annotations

_SEV_ORDER = ["info", "low", "medium", "high", "critical"]
# phrases that mean the chain's end state is a full compromise (escalate a multi-step chain to critical)
_ESCALATORS = ("account takeover", "ato", "rce", "remote code execution", "full compromise",
               "admin access", "administrator", "credential theft", "data exfiltration", "arbitrary file")


def chain_severity(steps: list[dict]) -> str:
    """Overall severity of the chain: the highest step severity, escalated to 'critical' when a chain of 2+ steps
    ends in account takeover / RCE / full compromise. Each step may carry ``severity`` (defaults to 'high')."""
    if not steps:
        return "info"
    best = 0
    for s in steps:
        sv = (s.get("severity") or "high").lower()
        if sv in _SEV_ORDER:
            best = max(best, _SEV_ORDER.index(sv))
    text = " ".join((f"{s.get('title', '')} {s.get('impact', '')}").lower() for s in steps)
    if len(steps) >= 2 and any(k in text for k in _ESCALATORS):
        best = max(best, _SEV_ORDER.index("critical"))
    return _SEV_ORDER[best]


def narrate_chain(steps: list[dict], title: str = "Chained attack path") -> str:
    """Render an ordered list of confirmed steps into a Markdown narrative for the report. Each step is
    ``{"title", "impact", "severity"?, "evidence"?}``. Returns a heading, the overall severity, the end impact, and
    the numbered steps showing how each primitive enabled the next."""
    if not steps:
        return ""
    final = steps[-1].get("impact") or steps[-1].get("title") or "impact"
    lines = [
        f"# {title}",
        "",
        f"**Overall severity: {chain_severity(steps).upper()}**",
        "",
        f"By chaining {len(steps)} confirmed issue(s), an attacker reaches: **{final}**.",
        "",
        "## Steps",
        "",
    ]
    for i, s in enumerate(steps, 1):
        impact = s.get("impact", "")
        lines.append(f"{i}. **{s.get('title', '(step)')}**" + (f" — {impact}" if impact else ""))
        if s.get("evidence"):
            lines.append(f"   - Evidence: {s['evidence']}")
    return "\n".join(lines) + "\n"
