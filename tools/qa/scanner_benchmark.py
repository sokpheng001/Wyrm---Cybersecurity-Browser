#------------------------------------------------------------------------------
# Wyrm — tools/qa/scanner_benchmark.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Benchmark Wyrm's active+passive scanner against a deliberately-vulnerable AND safe local target (benchlab).

For each vulnerability class we scan a /vuln route (the check SHOULD fire -> true positive) and a /safe route
(the check should stay quiet -> any fire is a false positive). The scorecard reports, per check:
    TP  detected on the vulnerable route   (good)
    FN  missed on the vulnerable route     (a gap — the scanner should have caught it)
    FP  fired on the safe route            (noise — the worst kind for a pro)
Run:  python tools/qa/scanner_benchmark.py          (prints a markdown scorecard; exit 1 if any FP or FN)
"""
from __future__ import annotations

import http.client
import pathlib
import socket
import struct
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "qa"))

import benchlab  # noqa: E402
from wyrm.security.audit import checks as checks_mod, engine  # noqa: E402

WEAK_JWT = benchlab.WEAK_JWT


def _make_send(base):
    host = urllib.parse.urlsplit(base).netloc

    # A full scan opens hundreds of short-lived connections; benchlab closes each one (no keep-alive). On Windows
    # the client-side ports then pile up in TIME_WAIT and later probes start timing out (which looks like false
    # negatives). We force an abortive close (SO_LINGER 0 -> RST) so each port is freed at once, keeping the
    # benchmark deterministic no matter how many checks run.
    _LINGER = struct.pack("ii", 1, 0)

    def send(method, url, headers, body):
        parts = urllib.parse.urlsplit(url)
        path = parts.path + (("?" + parts.query) if parts.query else "")
        conn = http.client.HTTPConnection(host, timeout=8)
        try:
            h = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "content-length")}
            conn.connect()
            conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER)
            conn.request(method, path, body=(body or None), headers=h)
            r = conn.getresponse()
            raw = r.read()
            lower = {k.lower(): v for k, v in r.getheaders()}
            return {"status": r.status, "headers": lower, "text": raw.decode("utf-8", "replace"),
                    "location": lower.get("location", ""), "url": url}
        except Exception:   # noqa: BLE001 — a dead/timed-out probe is just "no response"
            return None
        finally:
            conn.close()
    return send


# Each case: (label, expected, vuln-request, safe-request-or-None)
#   expected = ("active", "<check-key>")  or  ("passive", "<title substring>")
#   a request = (method, path, headers, body)
def _cases(base):
    g = lambda path, **h: ("GET", path, h, "")
    jwt_hdr = {"Authorization": f"Bearer {WEAK_JWT}"}
    none_jwt = ".".join([
        __import__("base64").urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode(),
        __import__("base64").urlsafe_b64encode(b'{"sub":"admin"}').rstrip(b"=").decode(), ""])
    return [
        ("reflected XSS", ("active", "xss"), g("/vuln/xss?q=hello"), g("/safe/xss?q=hello")),
        ("SQL injection (error)", ("active", "sqli"), g("/vuln/sqli?id=1"), g("/safe/sqli?id=1")),
        ("SSTI", ("active", "ssti"), g("/vuln/ssti?name=x"), g("/safe/ssti?name=x")),
        ("path traversal", ("active", "traversal"), g("/vuln/file?path=readme"), g("/safe/file?path=readme")),
        ("open redirect", ("active", "open-redirect"), g("/vuln/redirect?next=/home"), g("/safe/redirect?next=/home")),
        ("CRLF / header injection", ("active", "crlf"), g("/vuln/setlang?lang=en"), g("/safe/setlang?lang=en")),
        ("CORS misconfiguration", ("active", "cors"), g("/vuln/api"), g("/safe/api")),
        ("host-header injection", ("active", "host-header"), g("/vuln/pwreset"), g("/safe/pwreset")),
        ("cookie injection", ("active", "cookie-injection"), g("/vuln/setpref?theme=light"), g("/safe/setpref?theme=light")),
        ("verbose error (induced)", ("active", "verbose-error"), g("/vuln/calc?n=1"), g("/safe/calc?n=1")),
        ("IP-based ACL bypass", ("active", "ip-auth-bypass"), g("/vuln/admin"), g("/safe/admin")),
        ("JSONP / XSSI", ("active", "jsonp-xssi"), g("/vuln/jsonp?x=1"), g("/safe/jsonp?x=1")),
        ("GraphQL introspection", ("active", "graphql-introspection"), ("POST", "/graphql", {}, '{"query":"{a}"}'), None),
        ("GraphQL batching", ("active", "graphql-batching"), ("POST", "/graphql", {}, '{"query":"{a}"}'), None),
        ("GraphQL suggestions", ("active", "graphql-suggestions"), ("POST", "/graphql", {}, '{"query":"{a}"}'), None),
        ("GraphQL CSRF (GET)", ("active", "graphql-csrf"), ("POST", "/graphql", {}, '{"query":"{a}"}'), None),
        ("JWT alg:none", ("active", "jwt-none"), ("GET", "/safe/page", {"Authorization": f"Bearer {none_jwt}"}, ""), None),
        ("JWT weak secret", ("active", "jwt-weak-secret"), ("GET", "/safe/page", jwt_hdr, ""), None),
        ("sensitive file (.git)", ("active", "exposed-file"), g("/vuln/xss?q=1"), None),  # check probes /.git etc itself
        ("dangerous HTTP method (TRACE)", ("active", "http-methods"), g("/vuln/page"), g("/safe/page")),
        ("LLM prompt injection", ("active", "llm-injection"),
         ("POST", "/vuln/chat", {"Content-Type": "application/json"}, '{"prompt":"hello"}'),
         ("POST", "/safe/chat", {"Content-Type": "application/json"}, '{"prompt":"hello"}')),
        ("LLM insecure output (LLM02)", ("active", "llm-output"),
         ("POST", "/vuln/chat", {"Content-Type": "application/json"}, '{"prompt":"hello"}'),
         ("POST", "/safe/chat", {"Content-Type": "application/json"}, '{"prompt":"hello"}')),
        ("LLM system-prompt leak (LLM07)", ("active", "llm-system-prompt-leak"),
         ("POST", "/vuln/chat", {"Content-Type": "application/json"}, '{"prompt":"hello"}'),
         ("POST", "/safe/chat", {"Content-Type": "application/json"}, '{"prompt":"hello"}')),
        # passive: the weak page vs the hardened page
        ("passive: missing security headers", ("passive", "Missing"), g("/vuln/page"), g("/safe/page")),
        ("passive: version disclosure", ("passive", "version disclosure"), g("/vuln/page"), g("/safe/page")),
        ("passive: weak cookie flags", ("passive", "without"), g("/vuln/page"), g("/safe/page")),
        ("passive: CSP bypassable host", ("passive", "gadget host"), g("/vuln/page"), g("/safe/page")),
        ("passive: secrets in HTML comment", ("passive", "comment"), g("/vuln/page"), g("/safe/page")),
        ("passive: reverse tabnabbing", ("passive", "tabnabbing"), g("/vuln/page"), g("/safe/page")),
    ]


def _scan(base, req):
    method, path, headers, body = req
    send = _make_send(base)
    request = {"method": method, "url": base + path, "headers": headers, "body": body}
    # Fresh check instances per scan: some checks hold per-instance state (e.g. SensitiveFiles probes an origin
    # only once), so sharing a single ALL_CHECKS list across scans would hide detections after the first.
    return engine.scan(request, send, checks=checks_mod.standard(True), passive=True, max_requests=400)


def _hit(findings, expected):
    kind, needle = expected
    if kind == "active":
        return any(f.get("check") == needle for f in findings)
    return any(needle.lower() in f.get("title", "").lower() for f in findings)


def run_benchmark():
    """Run every case against a fresh benchlab instance. Returns (rows, tp, fn, fp).
    Each row is (label, check_key, detected_on_vuln, clean_on_safe, false_positive)."""
    base, httpd = benchlab.serve(0)
    rows, tp, fn, fp = [], 0, 0, 0
    try:
        for label, expected, vuln, safe in _cases(base):
            vf = _scan(base, vuln)
            got = _hit(vf, expected)
            tp += got
            fn += (not got)
            fired_safe = False
            if safe is not None:
                sf = _scan(base, safe)
                fired_safe = _hit(sf, expected)
                fp += fired_safe
            rows.append((label, expected[1], got, (safe is not None and not fired_safe), fired_safe))
    finally:
        httpd.shutdown()
    return rows, tp, fn, fp


def main():
    rows, tp, fn, fp = run_benchmark()
    n = len(rows)
    lines = ["# Wyrm scanner benchmark", "",
             f"Target: deliberately-vulnerable + safe local fixture (benchlab). Cases: {n}.", "",
             f"- **Detected (TP):** {tp}/{n}", f"- **Missed (FN):** {fn}", f"- **False positives (FP):** {fp}", "",
             "| Case | Check | Detected (vuln) | False positive (safe) |",
             "|---|---|:--:|:--:|"]
    for label, key, got, clean, fpv in rows:
        lines.append(f"| {label} | `{key}` | {'yes' if got else 'NO (FN)'} | "
                     f"{'FP' if fpv else 'none'} |")
    report = "\n".join(lines)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:   # noqa: BLE001
        pass
    print(report)
    out = ROOT / "tools" / "qa" / "scanner_benchmark_report.md"
    out.write_text(report + "\n", encoding="utf-8")
    print("\nWrote", out)
    return 0 if (fn == 0 and fp == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
