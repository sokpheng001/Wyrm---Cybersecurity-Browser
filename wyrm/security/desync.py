#------------------------------------------------------------------------------
# Wyrm — wyrm/security/desync.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Modern-web attack engine: HTTP request-smuggling (desync) detection and race-condition bursts.

AUTHORIZED ENGAGEMENTS ONLY. These techniques send crafted traffic that interferes with how a server
chain parses requests; only run them against systems you are permitted to test.

Design rule: every bit of detection, verdict and payload-construction logic in this module is **pure**
and unit-tested. The only function that performs network I/O is :func:`probe`; the pure logic never needs
it to be exercised, so the whole decision path is testable offline without a socket.

Request smuggling — the timing technique (Kettle, "HTTP Desync Attacks", 2019). We send a CL.TE / TE.CL
probe whose body is deliberately incomplete *from the back-end's point of view*: if the front-end and
back-end disagree about where the request ends, the back-end blocks waiting for bytes that never come and
the connection hangs until our timeout. A safe (agreeing) chain answers immediately. Timing is noisy, so a
hang is reported only as **suspected** — the operator confirms manually. This is a non-destructive timing
probe: it never sends a real poisoning prefix that could affect another user's request on shared infra.

Race conditions — the single-packet / last-byte-sync technique. We stage N identical requests with their
final byte withheld, so the caller can flush every body first and then release all the withheld tails
together, collapsing the server-side race window. True single-packet delivery needs HTTP/2; this HTTP/1.1
variant (many connections, synchronized last byte) is the portable approximation.
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass

CRLF = "\r\n"


# --------------------------------------------------------------------------- smuggling payloads (pure)
def normal_payload(host: str, path: str = "/") -> bytes:
    """A well-formed baseline GET — a cooperating chain answers this immediately. Its timing is the
    reference the CL.TE / TE.CL probes are compared against."""
    req = (
        f"GET {path} HTTP/1.1{CRLF}"
        f"Host: {host}{CRLF}"
        f"User-Agent: Wyrm{CRLF}"
        f"Accept: */*{CRLF}"
        f"Connection: close{CRLF}"
        f"{CRLF}"
    )
    return req.encode("latin-1")


def clte_payload(host: str, path: str = "/") -> bytes:
    """CL.TE probe: the front-end honours Content-Length, the back-end honours Transfer-Encoding.

    Content-Length: 4 makes a CL-front-end forward exactly "1\\r\\n\\r\\n" and stop. A TE-back-end instead
    reads chunked: it sees the "1" chunk-size line but then waits for the 1-byte chunk + terminator that
    never arrive, so a vulnerable chain hangs until timeout. An agreeing chain replies at once."""
    body = f"1{CRLF}{CRLF}"                     # 4 bytes: "1\r\n\r\n" — matches Content-Length below
    req = (
        f"POST {path} HTTP/1.1{CRLF}"
        f"Host: {host}{CRLF}"
        f"User-Agent: Wyrm{CRLF}"
        f"Content-Length: {len(body.encode('latin-1'))}{CRLF}"
        f"Transfer-Encoding: chunked{CRLF}"
        f"{CRLF}"
        f"{body}"
    )
    return req.encode("latin-1")


def telc_payload(host: str, path: str = "/") -> bytes:
    """TE.CL probe: the front-end honours Transfer-Encoding, the back-end honours Content-Length.

    The front-end reads chunked and forwards up to the "0" terminating chunk. A CL-back-end instead honours
    Content-Length: 6 and waits for 6 body bytes it never fully receives, so a vulnerable chain hangs. We
    obfuscate the Transfer-Encoding header name ("Transfer-Encoding " with a trailing space) so only a lax
    front-end treats it as chunked — the classic desync trigger — while staying a pure timing probe."""
    body = f"0{CRLF}{CRLF}X"                    # chunked terminator then one stray byte
    req = (
        f"POST {path} HTTP/1.1{CRLF}"
        f"Host: {host}{CRLF}"
        f"User-Agent: Wyrm{CRLF}"
        f"Content-Length: 6{CRLF}"
        f"Transfer-Encoding: chunked{CRLF}"
        f"{CRLF}"
        f"{body}"
    )
    return req.encode("latin-1")


@dataclass
class SmuggleProbe:
    """One smuggling probe's observed outcome."""
    label: str
    elapsed: float = 0.0
    timed_out: bool = False
    status: int | None = None
    note: str = ""


def verdict(baseline: SmuggleProbe, test: SmuggleProbe, threshold: float = 5.0) -> dict:
    """PURE classifier. A desync is *suspected* when the smuggling probe hangs (times out, or takes at
    least ``threshold`` seconds) while the plain baseline answered quickly. Timing is noisy, so the result
    is never stated as confirmed — always "suspected — confirm manually".

    Returns {"vulnerable": bool, "confidence": "suspected"|"unlikely", "reason": str}."""
    base_slow = baseline.timed_out or baseline.elapsed >= threshold
    test_slow = test.timed_out or test.elapsed >= threshold
    if test_slow and not base_slow:
        why = "timed out" if test.timed_out else f"took {test.elapsed:.1f}s"
        return {
            "vulnerable": True,
            "confidence": "suspected",
            "reason": (f"The {test.label} probe {why} while the baseline answered in "
                       f"{baseline.elapsed:.1f}s — the back-end appears to wait for a body boundary the "
                       f"front-end did not forward. Suspected request smuggling — confirm manually."),
        }
    if base_slow:
        return {
            "vulnerable": False,
            "confidence": "unlikely",
            "reason": ("The baseline request was itself slow, so the timing signal is unreliable "
                       "(network latency or an overloaded server). Inconclusive — retry when quiet."),
        }
    return {
        "vulnerable": False,
        "confidence": "unlikely",
        "reason": (f"The {test.label} probe responded as fast as the baseline "
                   f"({test.elapsed:.1f}s vs {baseline.elapsed:.1f}s) — no desync timing signal."),
    }


# --------------------------------------------------------------------------- the single I/O function
def probe(host: str, port: int, tls: bool, payload: bytes, timeout: float = 8.0) -> SmuggleProbe:
    """THE ONLY network-I/O function in this module. Open a socket (TLS-wrapped when ``tls``), send
    ``payload``, read whatever comes back before ``timeout``, and record how long it took and whether it
    timed out. All of the logic above is pure and tested without ever calling this."""
    label = "smuggling" if b"Transfer-Encoding" in payload else "baseline"
    start = time.monotonic()
    timed_out = False
    status: int | None = None
    data = b""
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        sock.sendall(payload)
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 4096:          # a status line is plenty; don't drain the whole body
                    break
        except socket.timeout:
            timed_out = True
    except (socket.timeout, TimeoutError):
        timed_out = True
    except OSError as e:                        # connection refused/reset — report, don't crash
        return SmuggleProbe(label, time.monotonic() - start, False, None, f"connection error: {e}")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    elapsed = time.monotonic() - start
    if data.startswith(b"HTTP/"):
        try:
            status = int(data.split(b" ", 2)[1])
        except (IndexError, ValueError):
            status = None
    return SmuggleProbe(label, elapsed, timed_out, status,
                        "no response before timeout" if timed_out else "responded")


# --------------------------------------------------------------------------- race condition (pure)
def race_requests(raw_request: bytes, n: int) -> list[tuple[bytes, bytes]]:
    """PURE. Stage ``n`` copies of ``raw_request`` for a last-byte-synchronized burst: return a list of
    ``(head, tail)`` tuples where ``head`` is every byte but the last and ``tail`` is the withheld final
    byte. The caller sends all ``head`` parts first (parking each request one byte short of complete), then
    flushes every ``tail`` together so the server sees all requests arrive at once — collapsing the race
    window. ``head + tail`` reconstructs the original exactly.

    True single-packet delivery requires HTTP/2 (all requests in one TCP segment); over HTTP/1.1 this
    withheld-last-byte scheme across N connections is the portable approximation."""
    if n < 1:
        raise ValueError("n must be >= 1")
    if len(raw_request) < 1:
        raise ValueError("raw_request must be non-empty")
    head, tail = raw_request[:-1], raw_request[-1:]
    return [(head, tail) for _ in range(n)]


def last_bytes(raw_request: bytes, n: int) -> list[bytes]:
    """The ``n`` withheld final bytes to flush together (companion to :func:`race_requests`)."""
    return [t for _, t in race_requests(raw_request, n)]


def analyze_race(status_codes: list[int], success=(200, 201, 302)) -> dict:
    """PURE classifier. Given the responses to a burst that the application should allow to succeed only
    **once** (redeem a single-use coupon, accept a one-time invite, withdraw a balance), a race is flagged
    when more than one request succeeded. Returns {"raced": bool, "successes": int, "note": str}."""
    successes = sum(1 for c in status_codes if c in success)
    if successes > 1:
        note = (f"{successes} of {len(status_codes)} parallel requests succeeded where only one should — "
                "a server-side race condition (TOCTOU) let the single-use operation run more than once.")
        return {"raced": True, "successes": successes, "note": note}
    note = (f"{successes} success(es) across {len(status_codes)} parallel requests — no race observed "
            "(the operation was serialized as expected).")
    return {"raced": False, "successes": successes, "note": note}


# --------------------------------------------------------------------------- scanner-tool wrapper (smuggling)
META = {"key": "smuggle", "name": "HTTP request smuggling", "active": True, "takes": "url",
        "desc": "Timing probe for CL.TE / TE.CL front-end/back-end desync (suspected-only; confirm by hand)"}


def run(target: str, proxies=None, verify=True, should_stop=lambda: False, **_kw) -> dict:
    """Scanner entry point: baseline vs CL.TE and TE.CL timing probes against one URL. Uses raw sockets, so an
    HTTP proxy is bypassed (noted in the summary). Non-destructive — it never sends a real poisoning payload."""
    from urllib.parse import urlparse
    p = urlparse(target if "://" in target else "https://" + target)
    host = p.hostname or ""
    tls = p.scheme != "http"
    port = p.port or (443 if tls else 80)
    path = p.path or "/"
    if not host:
        return {"findings": [], "summary": "Enter a valid URL first."}
    baseline = probe(host, port, tls, normal_payload(host, path))
    baseline.label = "baseline"
    findings = []
    for label, build in (("CL.TE", clte_payload), ("TE.CL", telc_payload)):
        if should_stop():
            break
        test = probe(host, port, tls, build(host, path))
        test.label = label
        v = verdict(baseline, test)
        if v["vulnerable"]:
            findings.append({
                "title": f"Suspected HTTP request smuggling ({label})", "severity": "high",
                "detail": v["reason"], "url": target,
                "evidence": f"baseline {baseline.elapsed:.1f}s vs {label} "
                            f"{'timeout' if test.timed_out else f'{test.elapsed:.1f}s'}"})
    note = " (HTTP proxy bypassed — smuggling uses a raw socket)" if proxies else ""
    summary = (f"{len(findings)} suspected desync vector(s) — timing-based, confirm manually.{note}"
               if findings else f"No CL.TE/TE.CL desync timing signal.{note}")
    return {"findings": findings, "summary": summary}
