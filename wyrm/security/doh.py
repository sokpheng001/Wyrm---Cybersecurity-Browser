#------------------------------------------------------------------------------
# Wyrm — wyrm/security/doh.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Developer: Kim (DNS-over-HTTPS resolver helper)
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Tiny DNS-over-HTTPS resolver used by the email-posture and subdomain-takeover tools.

Querying DNS over HTTPS (Cloudflare, with Google as a fallback) means these checks work the same in the frozen
app on any OS without a system resolver library, and they go out over the user's configured proxy. Read-only:
it only looks up public DNS records. One small helper so tests can monkeypatch a single function.
"""
from __future__ import annotations

_PROVIDERS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
_TIMEOUT = 8


def query(name: str, rtype: str, proxies=None, verify=True) -> list[str]:
    """Return the record data strings for `name`/`rtype` (e.g. "TXT", "CNAME", "MX"), or [] on any failure.
    TXT records are returned with surrounding quotes stripped and split segments joined."""
    import requests
    name = (name or "").strip().rstrip(".")
    if not name:
        return []
    headers = {"accept": "application/dns-json", "User-Agent": "Wyrm (DNS)"}
    for base in _PROVIDERS:
        try:
            r = requests.get(base, params={"name": name, "type": rtype}, headers=headers,
                             timeout=_TIMEOUT, proxies=proxies, verify=verify)
            if not r.ok:
                continue
            data = r.json()
        except (requests.RequestException, ValueError):
            continue
        out = []
        for ans in data.get("Answer", []) or []:
            val = (ans.get("data") or "").strip()
            if not val:
                continue
            if rtype.upper() == "TXT":
                val = _join_txt(val)
            out.append(val)
        return out
    return []


def _join_txt(raw: str) -> str:
    """DoH returns a TXT record as one or more quoted strings; join them and drop the quotes."""
    parts = []
    for seg in raw.split('" "'):
        parts.append(seg.strip().strip('"'))
    return "".join(parts)


def cname_chain(name: str, proxies=None, verify=True, max_depth: int = 10) -> list[str]:
    """Follow CNAMEs from `name`, returning the chain of targets (not including `name`), outermost first."""
    chain, seen, cur = [], set(), name
    for _ in range(max_depth):
        cur = (cur or "").strip().rstrip(".").lower()
        if not cur or cur in seen:
            break
        seen.add(cur)
        targets = query(cur, "CNAME", proxies, verify)
        if not targets:
            break
        nxt = targets[0].strip().rstrip(".").lower()
        chain.append(nxt)
        cur = nxt
    return chain
