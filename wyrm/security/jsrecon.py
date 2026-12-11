#------------------------------------------------------------------------------
# Wyrm — wyrm/security/jsrecon.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""JavaScript recon for the open page: pull endpoints / API paths and leaked secrets out of its scripts.

Works on the page you have open (like LinkFinder + SecretFinder): the browser already fetched every script, so
Wyrm scans the inline scripts and the external script bodies it downloads. Findings:
  - endpoints: URLs, API paths, and interesting words (admin, token, upload, graphql, ...) in paths
  - secrets:   API keys / tokens with a known shape (AWS, Google, GitHub, Stripe, JWT, Slack, private keys, ...)

Only scripts from the page's own origin and its subdomains are downloaded, so recon stays on the target.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

# Secret patterns (name, regex, severity). Shapes are specific so false positives stay low.
# Secret detection lives in the shared wyrm/security/secrets.py (QA-H4); find_secrets() below delegates to it.

# Endpoints: full URLs, and quoted paths / API routes. Deliberately close to LinkFinder's regex, but split into
# a linear-time quoted-string scan plus simple per-string checks, so hostile JS can't trigger catastrophic regex
# backtracking (ReDoS). A quoted string ("…" or '…', either quote may close it) is an endpoint when it is:
#   - an absolute URL:  scheme:// or //, then a host (up to the first '/') with a '.' + 2 letters after 1+ chars
#   - a relative path:  /, ../ or ./ then 2+ chars of _REL_BODY, not ending in ':'
#   - a file path:      word/word.ext (php, asp, aspx, jsp, json, js, action, html, do, xml) [+ ?query or #frag]
#   - an API route:     word/word with a last segment of 3+ chars [+ ?query]
_QUOTED = re.compile(r"""["']([^"']*)(?=["'])""")
_ABS_PREFIX = re.compile(r"(?:[a-zA-Z]{1,10}://|//)([^/]*)")
_HOST_TLD = re.compile(r"(?s).\.[a-zA-Z]{2}")
_REL_PREFIX = re.compile(r"/|\.\./|\./")
_REL_BODY = re.compile(r"[^\"'><,;|*()%$^\s]+")
_PATH_CHARS = re.compile(r"[a-zA-Z0-9_\-/]+")
_FILE_EXT = re.compile(r"(?:php|asp|aspx|jsp|json|js|action|html|do|xml)(?:[?#].*)?", re.S)


def _is_endpoint(seg: str) -> bool:
    """Does one quoted string (without its quotes) look like a URL / path / API route? See the table above."""
    m = _ABS_PREFIX.match(seg)
    if m and _HOST_TLD.search(m.group(1)):
        return True
    m = _REL_PREFIX.match(seg)
    if m:
        rest = seg[m.end():]
        if len(rest) >= 2 and rest[-1] != ":" and _REL_BODY.fullmatch(rest):
            return True
    dot = seg.find(".")
    if dot > 0:
        path = seg[:dot]
        if "/" in path[1:-1] and _PATH_CHARS.fullmatch(path) and _FILE_EXT.fullmatch(seg, dot + 1):
            return True
    q = seg.find("?")
    path = seg if q < 0 else seg[:q]
    slash = path.rfind("/")
    return slash >= 1 and len(path) - slash - 1 >= 3 and bool(_PATH_CHARS.fullmatch(path))


def _quoted_endpoints(text: str):
    """Yield each quoted string that is an endpoint, scanning quotes left to right like the old single regex did:
    a matched string consumes its closing quote, an unmatched one leaves it to open the next string."""
    skip_until = -1
    for m in _QUOTED.finditer(text):
        if m.start() < skip_until:
            continue   # this quote closed the previous endpoint
        if _is_endpoint(m.group(1)):
            yield m.group(1)
            skip_until = m.end() + 1

# Words that make an endpoint worth a closer look (shown first).
_INTERESTING = re.compile(r"(?i)\b(admin|internal|debug|token|secret|key|passwd|password|upload|delete|graphql|"
                          r"api[_-]?key|private|config|backup|\.git|swagger|actuator|/v\d+/|oauth|sso|jwt|redirect)")

_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".css",
             ".mp4", ".webm", ".mp3")

# MIME types and other "word/word" noise that the relative-path regex catches but aren't endpoints.
_MIME_RE = re.compile(r"^(?:text|application|image|audio|video|multipart|font|model|message)/[\w.+-]+$", re.I)


def _same_scope(url: str, base_host: str) -> bool:
    try:
        h = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return bool(h) and (h == base_host or h.endswith("." + base_host) or base_host.endswith("." + h))


def find_secrets(text: str) -> list[tuple[str, str, str]]:
    """[(name, matched snippet, severity)] for secrets in one blob of script text. Delegates to the shared
    detector (QA-H4) so every tool agrees on names and severities."""
    from . import secrets as _secrets
    out, seen = [], set()
    for name, matched, sev, _s, _e in _secrets.find_secrets(text):
        snippet = matched if len(matched) < 120 else matched[:117] + "…"
        key = (name, snippet)
        if key not in seen:
            seen.add(key)
            out.append((name, snippet, sev))
    return out


def find_endpoints(text: str, base_url: str) -> list[str]:
    """Absolute + relative endpoints referenced in one blob of script text."""
    out = set()
    for ep in _quoted_endpoints(text):
        if not ep or len(ep) > 400 or ep in ("//", "/"):
            continue
        low = ep.lower().split("?")[0]
        if low.endswith(_SKIP_EXT) or _MIME_RE.match(ep):
            continue
        out.add(ep)
    return sorted(out)


def rank_endpoints(endpoints: set[str], base_url: str) -> list[tuple[str, str, bool]]:
    """[(absolute_url, shown, interesting)] sorted interesting-first then alphabetically."""
    rows = []
    for ep in endpoints:
        try:
            absolute = urljoin(base_url, ep) if not ep.startswith(("http://", "https://", "//")) else ep
        except ValueError:
            absolute = ep
        rows.append((absolute, ep, bool(_INTERESTING.search(ep))))
    rows.sort(key=lambda r: (not r[2], r[1].lower()))
    return rows


def scripts_to_fetch(script_srcs: list[str], base_url: str) -> list[str]:
    """External scripts worth downloading: same scope as the page, not images/styles."""
    base_host = (urlparse(base_url).hostname or "").lower()
    out = []
    seen = set()
    for s in script_srcs:
        if not s or s in seen or s.lower().split("?")[0].endswith(_SKIP_EXT):
            continue
        if _same_scope(s, base_host):
            seen.add(s)
            out.append(s)
    return out
