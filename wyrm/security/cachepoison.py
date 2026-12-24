#------------------------------------------------------------------------------
# Wyrm — wyrm/security/cachepoison.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Web cache poisoning — PROOF that an unkeyed-header reflection persists in a cacheable response.

A scan flags a *suspected* primitive (an unkeyed request header reflected into a cacheable response). This
promotes it to a report-grade confirmation using the standard safe methodology (PortSwigger):

  1. Add a unique **cache buster** to the URL (``?cb=<token>``) so we only ever poison *our own* cache key —
     never the live page a real user would hit.
  2. Send the request on that busted URL with an **unkeyed header** carrying a unique canary marker.
  3. Re-fetch the *same* busted URL **without** the header. If the canary comes back, a shared cache stored
     our poisoned response and served it to a request that never sent the header — poisoning is confirmed.

Pure logic here (URL building + response classification); the panel sends the two requests, scope-gated.
Because every probe is cache-busted, the technique does not poison the cache entry real visitors share.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

__all__ = [
    "UNKEYED_HEADERS", "canary", "header_value", "cache_buster",
    "is_cacheable", "cache_state", "reflected", "verdict", "send",
]

# Unkeyed request headers a shared cache typically ignores when forming its key, but an origin may still
# honour (reflect into links, redirects, Host-dependent content). host-style headers take a hostname value;
# the URL-style ones (X-Original-URL / X-Rewrite-URL) take a path, but the canary marker is detectable either way.
UNKEYED_HEADERS = [
    "X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto", "X-Forwarded-Port",
    "X-Forwarded-Server", "X-Host", "X-Forwarded-For", "X-Original-URL", "X-Rewrite-URL", "Forwarded",
]


def canary(token: str) -> str:
    """The unique marker injected via the header — a host-like string so it reflects naturally into links."""
    return f"wyrm{token}cache.example"


def header_value(header: str, mark: str) -> str:
    """Shape the canary for the header: a bare host for host/forwarded headers, a path for the URL-rewrite ones."""
    if header in ("X-Original-URL", "X-Rewrite-URL"):
        return f"/{mark}"
    if header == "Forwarded":
        return f"host={mark}"
    return mark


def cache_buster(url: str, token: str) -> str:
    """Append a unique ``cb=<token>`` query parameter so the probe poisons its own isolated cache key."""
    parts = urlsplit(url)
    add = f"cb={token}"
    newq = f"{parts.query}&{add}" if parts.query else add
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", newq, parts.fragment))


def _lower(headers) -> dict:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def is_cacheable(headers) -> bool:
    """True when response headers say a shared cache may store it (public/max-age>0/Age/CDN cache markers)."""
    H = _lower(headers)
    cc = H.get("cache-control", "").lower()
    if "no-store" in cc or "private" in cc:
        return False
    if "public" in cc:
        return True
    m = re.search(r"max-age=(\d+)", cc)
    if m and int(m.group(1)) > 0:
        return True
    if H.get("age") is not None:
        return True
    xc = H.get("x-cache", "").lower()
    if "hit" in xc or "miss" in xc:
        return True
    if H.get("cf-cache-status") or H.get("x-cache-hits") or H.get("x-served-by"):
        return True
    return False


def cache_state(headers) -> str:
    """Best-effort read of whether this response came from cache: 'hit', 'miss', or 'unknown'."""
    H = _lower(headers)
    for key in ("x-cache", "cf-cache-status", "x-cache-status", "x-drupal-cache", "cache-status"):
        val = H.get(key, "").lower()
        if "hit" in val:
            return "hit"
        if "miss" in val:
            return "miss"
    age = H.get("age")
    if age is not None:
        try:
            if int(age) > 0:
                return "hit"
        except ValueError:
            pass
    return "unknown"


def reflected(resp, mark: str) -> bool:
    """Whether the canary marker appears in the response body or any response header value."""
    if not resp or not mark:
        return False
    if mark in str(resp.get("text", "") or ""):
        return True
    return any(mark in str(v) for v in _lower(resp.get("headers", {})).values())


def verdict(poison_resp: dict, victim_resp: dict, mark: str) -> dict:
    """Classify the two-request proof. Returns {confirmed, reflected, cacheable, served, detail}.
      * poison_resp — the response to the request that *sent* the unkeyed header (on the busted URL);
      * victim_resp — the response to the follow-up on the *same* busted URL with *no* header."""
    refl = reflected(poison_resp, mark)
    cacheable = is_cacheable(poison_resp.get("headers", {}))
    served = reflected(victim_resp, mark)
    if refl and served:
        return {"confirmed": True, "reflected": True, "cacheable": cacheable, "served": True,
                "detail": "The cache served the poisoned response to a follow-up request that did NOT send the "
                          "header — web cache poisoning is confirmed on this cache-busted key."}
    if refl and not cacheable:
        return {"confirmed": False, "reflected": True, "cacheable": False, "served": served,
                "detail": "The header is reflected but the response isn't marked cacheable — a reflection, not a "
                          "confirmed poisoning primitive (a cache tier not visible here could still store it)."}
    if refl and cacheable and not served:
        return {"confirmed": False, "reflected": True, "cacheable": True, "served": False,
                "detail": "Reflected into a cacheable response, but the follow-up didn't receive the poisoned copy "
                          "— the cache key may include this header, or the entry expired. Retry or try another header."}
    return {"confirmed": False, "reflected": False, "cacheable": cacheable, "served": served,
            "detail": "The header was not reflected — no poisoning via this header."}


def send(url: str, extra_headers: dict | None = None, verify: bool = True, timeout: float = 15) -> dict:
    """GET ``url`` (no redirects) and return {status, text, headers} — the panel's network primitive.
    ``headers`` is the response header map (needed to judge cacheability); ``text`` is the decoded body."""
    import requests  # local import keeps the pure-logic functions importable without the dependency

    r = requests.get(url, headers=extra_headers or None, timeout=timeout, verify=verify, allow_redirects=False)
    ctype = r.headers.get("content-type", "")
    text = r.text[:200000] if ("text" in ctype or "json" in ctype or "xml" in ctype
                               or "javascript" in ctype or not ctype) else ""
    return {"status": r.status_code, "text": text, "headers": dict(r.headers)}
