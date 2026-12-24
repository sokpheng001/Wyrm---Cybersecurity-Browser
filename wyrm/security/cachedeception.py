#------------------------------------------------------------------------------
# Wyrm — wyrm/security/cachedeception.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Web cache deception — PROOF that a private, authenticated page gets cached under an attacker-chosen path.

Web cache deception (Omer Gil, 2017) works when a cache keys on a path's *extension* while the origin ignores a
bogus suffix: a victim is lured to ``/account/anything.css``; the origin serves their private ``/account`` page,
the cache sees a ``.css`` static asset and stores it, and the attacker then fetches the same URL to read the
victim's data. This promotes a *suspected* deception to a confirmation using the single-tester methodology — you
play both roles:

  1. Fetch the sensitive page **with** your session; confirm a **marker** (a string only an authenticated user
     sees — your username, email, account id) is present. That's the private data a leak would expose.
  2. Craft a deception URL by appending a bogus, cacheable-looking suffix carrying a **unique token**
     (``/account/<token>.css``) so the probe only ever caches *its own* key, never a path a real victim shares.
  3. Fetch the crafted URL **with** your session. If the origin still returns the marker, it *swallowed* the
     suffix — the first precondition.
  4. Fetch the *same* crafted URL **without** any session. If the marker still comes back, a shared cache served
     one user's private page to an unauthenticated request — deception is confirmed.

Pure logic here (URL crafting + response classification); the panel sends the requests, scope-gated. Cacheability
is judged with :mod:`wyrm.security.cachepoison` helpers so both tools agree on what "cacheable" means.
"""
from __future__ import annotations

from difflib import SequenceMatcher
from urllib.parse import urlsplit, urlunsplit

from . import cachepoison

__all__ = [
    "DECEPTION_STYLES", "deception_urls", "swallowed", "marker_leaked", "verdict",
    "is_cacheable", "cache_state", "send",
]

# Re-export so the panel has one import surface and the two cache tools stay consistent.
is_cacheable = cachepoison.is_cacheable
cache_state = cachepoison.cache_state
send = cachepoison.send

# How to graft a bogus, static-looking suffix onto the path. Each takes the original path and a unique token and
# returns the crafted path; the origin may ignore the suffix (serving the real page) while the cache keys on the
# apparent extension. The token keeps every probe on its own cache key, so a real victim's path is never filled.
DECEPTION_STYLES = [
    ("path /token.css", lambda p, t: f"{p.rstrip('/')}/{t}.css"),
    ("path /token.js", lambda p, t: f"{p.rstrip('/')}/{t}.js"),
    ("encoded %2f token.css", lambda p, t: f"{p.rstrip('/')}%2f{t}.css"),
    ("path param ;token.css", lambda p, t: f"{p.rstrip('/')};{t}.css"),
    ("newline %0a token.css", lambda p, t: f"{p.rstrip('/')}%0a{t}.css"),
]


def deception_urls(url: str, token: str) -> list[tuple[str, str]]:
    """Return ``[(style_label, crafted_url), …]`` — the original path grafted with each cacheable-looking suffix."""
    parts = urlsplit(url)
    path = parts.path or "/"
    out = []
    for label, make in DECEPTION_STYLES:
        crafted = urlunsplit((parts.scheme, parts.netloc, make(path, token), parts.query, ""))
        out.append((label, crafted))
    return out


def swallowed(baseline_body: str, deception_body: str, marker: str = "", min_ratio: float = 0.9) -> bool:
    """Did the origin ignore the bogus suffix and serve the real page? True if the marker is present, or the
    deception body closely matches the authenticated baseline (so the suffix changed the URL but not the content)."""
    b = str(baseline_body or "")
    d = str(deception_body or "")
    if marker and marker in d:
        return True
    if not b or not d:
        return False
    return SequenceMatcher(None, b, d).ratio() >= min_ratio


def marker_leaked(anon_body: str, marker: str) -> bool:
    """Did the session-less fetch return the authenticated-only marker? That's the private data leaking from cache."""
    return bool(marker) and marker in str(anon_body or "")


def verdict(baseline: dict, authed_deception: dict, anon_deception: dict, marker: str) -> dict:
    """Classify a single deception style. Returns {confirmed, swallowed, cacheable, leaked, detail}.
      * baseline — the sensitive page fetched with the session (must contain ``marker``);
      * authed_deception — the crafted URL fetched with the session;
      * anon_deception — the *same* crafted URL fetched with no session."""
    sw = swallowed(baseline.get("text", ""), authed_deception.get("text", ""), marker)
    cacheable = is_cacheable(authed_deception.get("headers", {}))
    leaked = marker_leaked(anon_deception.get("text", ""), marker)
    if sw and leaked:
        return {"confirmed": True, "swallowed": True, "cacheable": cacheable, "leaked": True,
                "detail": "A session-less request to the crafted URL received the authenticated marker — a shared "
                          "cache served one user's private page to an unauthenticated request. Deception confirmed."}
    if sw and cacheable and not leaked:
        return {"confirmed": False, "swallowed": True, "cacheable": True, "leaked": False,
                "detail": "The origin served the private page despite the bogus suffix AND the response is "
                          "cacheable, but the session-less fetch didn't get it — the cache may key on the full path "
                          "or the Cookie, or the entry expired. Retry or try another style."}
    if sw and not cacheable:
        return {"confirmed": False, "swallowed": True, "cacheable": False, "leaked": leaked,
                "detail": "The origin ignored the suffix (served the private page), but the response isn't marked "
                          "cacheable — not a deception primitive unless a cache tier not visible here stores it."}
    return {"confirmed": False, "swallowed": False, "cacheable": cacheable, "leaked": leaked,
            "detail": "The origin did NOT serve the private page for this suffix (the marker was absent or the "
                      "content differed) — this style isn't swallowed by the origin."}
