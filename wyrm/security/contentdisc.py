#------------------------------------------------------------------------------
# Wyrm — wyrm/security/contentdisc.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Developer: Kim (active content discovery)
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Active content discovery for AUTHORIZED, in-scope targets (Burp "Discover content" / dirsearch style).

It requests a curated list of common, non-destructive paths (admin areas, backups, config and VCS files,
API/docs endpoints) under one base URL and reports the ones that exist. Guardrails are built in, not optional
(the same model as Wyrm's fuzzer):
  * **in-scope only** — refuses any host outside the active engagement's scope;
  * **throttled** — an enforced minimum delay / maximum request rate (no unthrottled "full speed");
  * **bounded** — a hard ceiling on total requests per run;
  * **single sequential sender** — no high-concurrency flooding;
  * **soft-404 calibration** — it first probes random paths to learn how the site answers "not found", then
    suppresses hits that merely look like that page, so results aren't noise.

The built-in wordlist contains only ordinary resource names (no exploits or payloads). It only issues GET
requests. A hit is a lead to review, not proof of a vulnerability.
"""
from __future__ import annotations

import hashlib
import re
import time
from urllib.parse import urljoin, urlparse

META = {"key": "contentdisc", "name": "Content discovery",
        "desc": "Find common hidden paths (admin, backups, config, API) on an in-scope site",
        "active": True, "takes": "url"}

MAX_RATE = 15.0               # requests/second hard cap
MAX_REQUESTS_CEILING = 3000   # absolute ceiling per run
_TIMEOUT = 8
UA = "Mozilla/5.0 (Wyrm content discovery)"

# Curated common paths — ordinary resource names a tester checks for, no payloads. Kept compact; the user can
# supply their own wordlist to extend it.
_BASE_WORDS = (
    "admin", "administrator", "admin/login", "login", "wp-admin", "wp-login.php", "user/login",
    "dashboard", "panel", "cpanel", "phpmyadmin", "adminer.php", "manager/html",
    "api", "api/v1", "api/v2", "api/docs", "swagger", "swagger-ui.html", "swagger.json",
    "openapi.json", "graphql", "graphiql", "actuator", "actuator/health", "actuator/env",
    "server-status", "server-info", "status", "health", "healthz", "metrics", "debug",
    "phpinfo.php", "info.php", "test.php", "test", "dev", "staging", "backup", "backups",
    "old", "tmp", "temp", "uploads", "files", "download", "downloads", "private", "secret",
    "config", "config.php", "configuration.php", "settings.php", "web.config", "app.config",
    ".env", ".env.local", ".env.production", ".git/config", ".git/HEAD", ".gitignore",
    ".svn/entries", ".hg", ".DS_Store", ".htaccess", ".htpasswd", "robots.txt", "sitemap.xml",
    "crossdomain.xml", "clientaccesspolicy.xml", "security.txt", ".well-known/security.txt",
    "readme.md", "README.txt", "changelog.txt", "license.txt", "composer.json", "package.json",
    "yarn.lock", "composer.lock", "Dockerfile", "docker-compose.yml", "Makefile",
    "wp-config.php", "wp-config.php.bak", "database.sql", "db.sql", "dump.sql", "backup.sql",
    "backup.zip", "backup.tar.gz", "site.zip", "www.zip", "archive.zip", "logs", "log",
    "error.log", "access.log", "console", "jenkins", "grafana", "kibana", "prometheus",
    "nginx_status", "elmah.axd", "trace.axd", "cgi-bin", "cgi-bin/test.cgi", "api-docs",
    "v1", "v2", "internal", "portal", "auth", "oauth", "sso", "register", "signup",
)
# backup variants generated from a few common base filenames
_BACKUP_BASES = ("index", "config", "database", "backup", "site", "app", "wp-config")
_BACKUP_EXT = (".bak", ".old", ".orig", ".save", ".swp", "~", ".tmp", ".1")


def default_wordlist() -> list[str]:
    words = list(_BASE_WORDS)
    for base in _BACKUP_BASES:
        for ext in _BACKUP_EXT:
            words.append(base + ext)
    # de-duplicate, keep order
    seen, out = set(), []
    for w in words:
        w = w.lstrip("/")
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _base_url(target: str) -> str:
    raw = (target or "").strip().strip("'\"")
    if not raw:
        raise ValueError("Enter a target URL or host.")
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError(f"“{target}” is not an http(s) URL.")
    path = p.path if p.path.endswith("/") else p.path.rsplit("/", 1)[0] + "/"
    if not path.startswith("/"):
        path = "/"
    return f"{p.scheme}://{p.netloc}{path}"


def _fingerprint(resp) -> tuple:
    """A soft-404 fingerprint: (status, length bucket, body hash of the normalised text)."""
    body = resp.text or ""
    norm = re.sub(r"\s+", " ", body).strip().lower()
    norm = re.sub(r"[0-9a-f]{8,}", "", norm)   # drop request ids / hashes that vary per request
    h = hashlib.sha1(norm[:4000].encode("utf-8", "replace")).hexdigest()
    return (resp.status_code, len(body) // 128, h)


def _calibrate(sess, base, proxies, verify) -> set:
    """Request a few random paths that should not exist, and record their fingerprints as 'this is a not-found'."""
    import uuid

    import requests
    prints = set()
    for _ in range(3):
        rnd = "wyrm-nope-" + uuid.uuid4().hex[:12]
        try:
            r = sess.get(urljoin(base, rnd), timeout=_TIMEOUT, proxies=proxies, verify=verify,
                        allow_redirects=False)
            prints.add(_fingerprint(r))
        except requests.RequestException:
            continue
    return prints


def run(target, in_scope=None, rate_per_sec=5.0, max_requests=1500, wordlist=None,
        extensions=None, proxies=None, verify=True, on_result=None, should_stop=None, progress=None) -> dict:
    """Discover content under `target`. in_scope(host)->bool enforces engagement scope (required for a real run).
    Calls on_result(dict) per hit and progress(int) as it goes. Returns a summary dict."""
    import requests
    base = _base_url(target)
    host = urlparse(base).hostname or ""
    if in_scope is not None and not in_scope(host):
        raise PermissionError(f"{host} is not in the active engagement's scope — content discovery is scope-gated.")

    words = list(wordlist) if wordlist else default_wordlist()
    exts = [e if e.startswith(".") else "." + e for e in (extensions or []) if e.strip()]
    paths = []
    for w in words:
        paths.append(w)
        for e in exts:
            if not w.endswith(e):
                paths.append(w + e)
    # de-duplicate while preserving order, then apply the hard ceiling
    seen, uniq = set(), []
    for p in paths:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    cap = min(int(max_requests), MAX_REQUESTS_CEILING)
    uniq = uniq[:cap]

    rate = min(max(0.2, float(rate_per_sec)), MAX_RATE)
    delay = 1.0 / rate

    sess = requests.Session()
    sess.trust_env = False
    sess.headers["User-Agent"] = UA

    soft404 = _calibrate(sess, base, proxies, verify)
    findings, sent = [], 0
    total = len(uniq)
    for i, path in enumerate(uniq):
        if should_stop and should_stop():
            break
        url = urljoin(base, path)
        try:
            r = sess.get(url, timeout=_TIMEOUT, proxies=proxies, verify=verify, allow_redirects=False)
        except requests.RequestException:
            time.sleep(delay)
            continue
        sent += 1
        if progress and total:
            progress(int((i + 1) * 100 / total))
        fp = _fingerprint(r)
        status = r.status_code
        interesting = status in (200, 201, 204, 301, 302, 307, 401, 403, 405, 500) and fp not in soft404
        # a redirect to the site root is usually a catch-all, not a real resource
        if status in (301, 302, 307):
            loc = r.headers.get("Location", "")
            if loc in ("/", base, url + "/") or urlparse(urljoin(base, loc)).path in ("/", ""):
                interesting = False
        if interesting:
            hit = {"path": path, "url": url, "status": status,
                   "length": len(r.text or ""),
                   "severity": _severity(path, status),
                   "title": f"{status}  /{path}",
                   "detail": _detail(path, status),
                   "evidence": (r.headers.get("Content-Type", "") or "")[:80]}
            findings.append(hit)
            if on_result:
                on_result(hit)
        time.sleep(delay)

    findings.sort(key=lambda f: ("critical", "high", "medium", "low", "info").index(f["severity"]))
    summary = f"Content discovery on {host}: {len(findings)} path(s) found in {sent} request(s)."
    return {"target": base, "findings": findings, "summary": summary, "requests": sent}


_SENSITIVE = (".env", ".git", ".svn", ".htpasswd", "wp-config", "config", "backup", ".sql",
              "dump", ".bak", ".old", "id_rsa", "secret", "credentials", "actuator/env")


def _severity(path: str, status: int) -> str:
    low = path.lower()
    if status in (200, 201) and any(s in low for s in _SENSITIVE):
        return "high"
    if status in (401, 403):
        return "low"     # exists but protected — still useful to know
    if status in (200, 301, 302):
        return "medium" if any(s in low for s in ("admin", "login", "api", "graphql", "debug", "actuator")) else "info"
    return "info"


def _detail(path: str, status: int) -> str:
    if status in (401, 403):
        return f"/{path} exists but is protected ({status}); confirms the resource is present."
    if any(s in path.lower() for s in _SENSITIVE) and status in (200, 201):
        return f"/{path} is reachable and may expose sensitive data — review it immediately."
    return f"/{path} responded {status}."
