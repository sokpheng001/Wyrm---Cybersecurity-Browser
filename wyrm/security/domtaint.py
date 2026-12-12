#------------------------------------------------------------------------------
# Wyrm — wyrm/security/domtaint.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Browser-native client-side attack-surface engine.

Wyrm *is* a browser, so it can look at the DOM the way an attacker's payload would — something a proxy
can only guess at. This module turns the report produced by the injected ``taint.js`` into findings:

  * DOM-based XSS — a tainted SOURCE (location.hash/search, window.name, document.referrer, postMessage
    data, cookies) reaching a dangerous SINK (innerHTML, document.write, eval, setTimeout(string), …) in
    the same script. Heuristic (same-script co-occurrence), so a flow is a *lead*, not proof.
  * postMessage handlers with no origin check — the classic cross-window takeover bug.
  * Prototype pollution — probe URLs (``__proto__[...]``) to visit, then a tiny confirm snippet.
  * Client-side path traversal (CSPT) — JS endpoints whose path looks built from a URL parameter.

Pure stdlib, no network, no PySide6 — the panel injects ``TAINT_JS`` / ``PROTO_CHECK_JS`` and feeds the
JSON back to :func:`classify`. Authorized testing only."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

# The injected collectors (read once, at import).
TAINT_JS = Path(__file__).with_name("taint.js").read_text(encoding="utf-8")

# Confirms a prototype-pollution probe landed: after visiting a probe URL, run this and check it returns True.
PROTO_CHECK_JS = "(function(){try{return ({}).test==='polluted'||Object.prototype.test==='polluted';}catch(e){return false;}})();"

# Tainted sources an attacker controls, with a severity weight (how directly attacker-controlled).
SOURCES: dict[str, dict] = {
    "location.hash":     {"desc": "URL fragment — attacker-controlled, never sent to the server", "weight": 3},
    "location.search":   {"desc": "URL query string — attacker-controlled", "weight": 3},
    "location.href":     {"desc": "Full URL — attacker-controlled", "weight": 2},
    "document.referrer": {"desc": "Referrer header — attacker can set via a linking page", "weight": 2},
    "window.name":       {"desc": "Cross-page window name — survives navigation, attacker-set", "weight": 3},
    "document.cookie":   {"desc": "Cookies — tainted if any are attacker-influenced", "weight": 1},
    "postMessage":       {"desc": "postMessage data — attacker-controlled from another window", "weight": 3},
}

# Dangerous sinks that turn tainted data into script execution / navigation, with a severity weight.
SINKS: dict[str, dict] = {
    "innerHTML":                        {"desc": "HTML injection → DOM XSS", "weight": 3},
    "document.write":                   {"desc": "HTML/script injection → DOM XSS", "weight": 3},
    "eval":                             {"desc": "Arbitrary JS execution", "weight": 3},
    "setTimeout(string)":               {"desc": "String-to-code execution", "weight": 3},
    "Function()":                       {"desc": "Arbitrary JS execution", "weight": 3},
    "insertAdjacentHTML":               {"desc": "HTML injection → DOM XSS", "weight": 3},
    "jQuery.html()":                    {"desc": "HTML injection → DOM XSS", "weight": 3},
    "jQuery sink":                      {"desc": "HTML injection via jQuery DOM insertion", "weight": 2},
    "range.createContextualFragment":   {"desc": "HTML injection → DOM XSS", "weight": 2},
    "location assignment":              {"desc": "Open redirect / javascript: navigation", "weight": 2},
}

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _sev(weight: int) -> str:
    return "high" if weight >= 5 else "medium" if weight >= 3 else "low"


def classify(report: dict) -> list[dict]:
    """Turn a taint.js report into ranked findings.

    Each finding: {type, title, severity, source, sink, evidence, advice}. Flows become DOM-XSS leads;
    an origin-less postMessage handler is high; sinks with no matching source are a low 'surface' note."""
    report = report or {}
    out: list[dict] = []
    seen: set = set()

    present_sources = set(report.get("sources") or [])
    flows = report.get("flows") or []
    sinks_seen = {s.get("type") for s in (report.get("sinks") or []) if isinstance(s, dict)}

    # --- DOM-XSS flows (source present in a script that also has a sink) -----------------
    for fl in flows:
        if not isinstance(fl, dict):
            continue
        src, sink = fl.get("source", ""), fl.get("sink", "")
        key = ("flow", src, sink)
        if key in seen:
            continue
        seen.add(key)
        w = SOURCES.get(src, {}).get("weight", 1) + SINKS.get(sink, {}).get("weight", 1)
        # a flow from an attacker-controlled source into a code/HTML sink is the real DOM-XSS case
        sev = "high" if w >= 5 else "medium"
        out.append({
            "type": "dom-xss",
            "title": f"DOM XSS (potential): {src} → {sink}",
            "severity": sev,
            "source": src,
            "sink": sink,
            "evidence": f"Script #{fl.get('script_index', '?')} reads {src} and writes to {sink} "
                        f"({SINKS.get(sink, {}).get('desc', 'dangerous sink')}).",
            "advice": "Confirm by driving the source (e.g. a crafted #fragment) and watching the sink; "
                      "fix by encoding/validating before the sink or using textContent / safe DOM APIs.",
        })

    # --- postMessage without origin check -----------------------------------------------
    pm = report.get("postmessage") or {}
    if pm.get("handlers") and pm.get("missing_origin_check"):
        snip = (pm.get("snippets") or [""])[0]
        out.append({
            "type": "postmessage-origin",
            "title": "postMessage handler without an origin check",
            "severity": "high",
            "source": "postMessage",
            "sink": "",
            "evidence": f"{pm.get('handlers')} message handler(s); at least one has no event.origin check. {snip}".strip(),
            "advice": "Validate event.origin against an allow-list at the top of every message handler before "
                      "trusting event.data.",
        })
    elif pm.get("handlers"):
        out.append({
            "type": "postmessage",
            "title": f"{pm.get('handlers')} postMessage handler(s) registered",
            "severity": "info",
            "source": "postMessage",
            "sink": "",
            "evidence": "Message handlers present; origin checks appear in place (verify manually).",
            "advice": "Review each handler for an origin allow-list and safe handling of event.data.",
        })

    # --- dangerous sinks present but no matching source flow ----------------------------
    flow_sinks = {fl.get("sink") for fl in flows if isinstance(fl, dict)}
    for st in sinks_seen:
        if st in flow_sinks:
            continue
        key = ("sink", st)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "type": "dangerous-sink",
            "title": f"Dangerous sink present: {st}",
            "severity": "low",
            "source": "",
            "sink": st,
            "evidence": f"{SINKS.get(st, {}).get('desc', 'dangerous sink')} used in page script "
                        "(no tainted source co-located — surface, not a confirmed flow).",
            "advice": "Make sure no attacker-controlled data can reach it.",
        })

    # --- notes from the collector (reflection-at-load, etc.) ----------------------------
    for note in (report.get("notes") or []):
        if "reflected" in str(note).lower():
            out.append({
                "type": "reflection",
                "title": "URL value reflected into the DOM at load",
                "severity": "medium",
                "source": "location",
                "sink": "",
                "evidence": str(note),
                "advice": "Reflected URL data is a DOM-XSS precursor — check the reflection context and encoding.",
            })

    out.sort(key=lambda f: (_SEV_RANK.get(f.get("severity", "info"), 9), f.get("title", "")))
    # keep present_sources referenced so an all-sink page still reports its surface context
    if present_sources and not out:
        out.append({
            "type": "surface", "title": "Client-side sources present, no dangerous flow found",
            "severity": "info", "source": ", ".join(sorted(present_sources)), "sink": "",
            "evidence": "Tainted sources exist but no co-located dangerous sink was seen in inline scripts.",
            "advice": "External scripts aren't visible to this heuristic — review bundled JS manually.",
        })
    return out


def summarize(findings: list[dict]) -> str:
    """One-line headline for the client-side scan, or '' when nothing was found."""
    findings = findings or []
    if not findings:
        return ""
    xss = sum(1 for f in findings if f.get("type") == "dom-xss")
    pm = sum(1 for f in findings if f.get("type") == "postmessage-origin")
    hi = sum(1 for f in findings if f.get("severity") == "high")
    bits = [f"{len(findings)} client-side finding{'' if len(findings) == 1 else 's'}"]
    if hi:
        bits.append(f"{hi} high")
    if xss:
        bits.append(f"{xss} potential DOM XSS")
    if pm:
        bits.append(f"{pm} unchecked postMessage")
    return " · ".join(bits)


def proto_pollution_urls(url: str) -> list[str]:
    """Client-side prototype-pollution probe URLs for a page. Visit each, then run PROTO_CHECK_JS: if it
    returns True, Object.prototype was polluted through the URL parser. Pure — generates, never requests."""
    if not url:
        return []
    parts = urlsplit(url)
    payloads = [
        "__proto__[test]=polluted",
        "__proto__.test=polluted",
        "constructor[prototype][test]=polluted",
        "constructor.prototype.test=polluted",
    ]
    out: list[str] = []
    for p in payloads:
        q = (parts.query + "&" + p) if parts.query else p
        out.append(urlunsplit((parts.scheme, parts.netloc, parts.path, q, parts.fragment)))
    # fragment-based variants (hash routers parse these)
    for p in payloads:
        out.append(urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, p)))
    # de-dup, preserve order
    seen, uniq = set(), []
    for u in out:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq


# Endpoints whose path segment is clearly built from a variable / URL parameter — CSPT candidates.
_CSPT_PARAM = re.compile(
    r"""(['"`])\s*/[^'"`]*\1\s*\+            # "/api/" + something
      | \+\s*(['"`])\s*/                      # something + "/..."
      | /\$\{[^}]+\}                          # /`${id}`
      | /:[A-Za-z_]\w*                        # /:id  express-style
      | [?&](path|file|url|redirect|next|dest|folder|dir|template|page|doc)=   # path-ish param
    """,
    re.VERBOSE,
)


def cspt_candidates(endpoints: list[str]) -> list[str]:
    """From observed JS endpoints (jsrecon output), return those that look like client-side path-traversal
    candidates — a request path built from a URL parameter or variable. Heuristic filter, pure."""
    out: list[str] = []
    seen: set = set()
    for ep in endpoints or []:
        s = str(ep)
        if s in seen:
            continue
        if _CSPT_PARAM.search(s):
            seen.add(s)
            out.append(s)
    return out
