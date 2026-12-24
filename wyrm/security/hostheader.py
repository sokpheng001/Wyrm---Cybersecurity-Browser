#------------------------------------------------------------------------------
# Wyrm — wyrm/security/hostheader.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Host-header injection — PROOF that a spoofed Host reaches a security-sensitive sink.

If an application builds absolute URLs or cookies from the incoming ``Host`` (or an ``X-Forwarded-Host`` a cache
or load balancer honours), an attacker who sets that header to their own domain can poison password-reset links
(the reset email points at the attacker), open redirects, and cached absolute links. This promotes a *suspected*
reflection to a classified proof: Wyrm sends the request with each host header set to a unique canary and reports
**where** the canary came back — a ``Location`` redirect, a ``Set-Cookie``, another response header, or an
absolute link in the body — ranked by how dangerous that sink is.

Pure logic here (sink detection + severity); the panel sends the requests, scope-gated and non-destructive (it
only reflects a canary host, it never triggers a real password reset or poisons a shared cache).
"""
from __future__ import annotations

from . import cachepoison

__all__ = [
    "HOST_HEADERS", "canary", "find_sinks", "SINK_RANK", "verdict", "send",
]

send = cachepoison.send  # one network surface shared with the cache tools: GET → {status, text, headers}

# Request headers an app or a fronting proxy may trust as the request's authority. ``Host`` is the real one;
# the rest are commonly honoured when a reverse proxy rewrites Host, which is why they bypass naive fixes.
HOST_HEADERS = ["Host", "X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "Forwarded"]

# Sink kind → (severity, human label). A spoofed host in a redirect or cookie is directly exploitable; in a body
# link it is the classic password-reset-poisoning primitive; in another header it is context-dependent.
SINK_RANK = {
    "redirect": (3, "Location redirect — open-redirect / reset-link poisoning"),
    "set-cookie": (3, "Set-Cookie — cookie scoped to an attacker host"),
    "body-link": (2, "absolute link in body — password-reset-link poisoning"),
    "header": (1, "reflected in a response header"),
    "body": (1, "reflected in the body"),
}


def canary(token: str) -> str:
    """A unique attacker-host marker to set the host header to."""
    return f"wyrm{token}host.example"


def _context(body: str, mark: str, pad: int = 40) -> str:
    i = body.find(mark)
    if i < 0:
        return ""
    start = max(0, i - pad)
    end = min(len(body), i + len(mark) + pad)
    return ("…" if start else "") + body[start:end].replace("\n", " ") + ("…" if end < len(body) else "")


def find_sinks(resp: dict, mark: str) -> list[dict]:
    """Return ``[{kind, where, detail}, …]`` for every place the canary host reflected in the response."""
    sinks: list[dict] = []
    headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    loc = headers.get("location", "")
    if mark in loc:
        sinks.append({"kind": "redirect", "where": "Location", "detail": f"Location: {loc}"})
    for k, v in headers.items():
        if k == "location" or mark not in v:
            continue
        kind = "set-cookie" if k == "set-cookie" else "header"
        sinks.append({"kind": kind, "where": k, "detail": f"{k}: {v}"})
    body = str(resp.get("text", "") or "")
    if mark in body:
        ctx = _context(body, mark)
        # An absolute link built from the host (…//<canary>…) is the reset-poisoning primitive; plain text is weaker.
        kind = "body-link" if (f"//{mark}" in body or f"://{mark}" in body) else "body"
        sinks.append({"kind": kind, "where": "body", "detail": ctx})
    return sinks


def verdict(resp: dict, mark: str, via_header: str) -> dict:
    """Classify one host-header probe. Returns {vulnerable, severity, worst, sinks, detail, header}."""
    sinks = find_sinks(resp, mark)
    if not sinks:
        return {"vulnerable": False, "severity": 0, "worst": "", "sinks": [], "header": via_header,
                "detail": f"The canary host set via {via_header} was not reflected — no sink via this header."}
    worst = max(sinks, key=lambda s: SINK_RANK.get(s["kind"], (0, ""))[0])
    sev, label = SINK_RANK.get(worst["kind"], (1, "reflected"))
    return {"vulnerable": True, "severity": sev, "worst": worst["kind"], "sinks": sinks, "header": via_header,
            "detail": f"Spoofed host via {via_header} reached a sensitive sink: {label}."}
