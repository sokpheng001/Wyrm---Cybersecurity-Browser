#------------------------------------------------------------------------------
# Wyrm — wyrm/security/smuggle.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""HTTP request-smuggling (desync) confirmation — guided and NON-DESTRUCTIVE.

Scanners flag a *suspected* CL.TE / TE.CL desync; this promotes it to report-grade with a **timing** confirmation
that never poisons another user. The technique (Kettle): send a request where the front-end and back-end disagree
on where the body ends, so the back-end hangs waiting for bytes the front-end won't forward. A large, reliable
delay on the probe — but not on a control request — confirms the desync, from a single self-request.

This builds the raw requests and classifies the timing; it sends nothing itself (the panel does, scope-gated). It
deliberately does NOT build a victim-poisoning payload — only the self-contained timeout probe.
"""
from __future__ import annotations


def te_obfuscations() -> list[str]:
    """Transfer-Encoding header forms that one proxy honours and another doesn't — the root cause of CL.TE/TE.CL.
    Each is a full header line to try in place of a plain ``Transfer-Encoding: chunked``."""
    return [
        "Transfer-Encoding: chunked",
        "Transfer-Encoding : chunked",          # space before colon
        "Transfer-Encoding:\tchunked",          # tab
        "Transfer-Encoding: xchunked",          # value prefix
        "Transfer-Encoding:  chunked",          # double space
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: x",   # duplicated header
        "X: x\r\nTransfer-Encoding: chunked",   # folded-in via a preceding header
    ]


def clte_timeout_probe(host: str, path: str = "/", te: str = "Transfer-Encoding: chunked") -> str:
    """Raw HTTP/1.1 **CL.TE** timeout probe: the front-end uses Content-Length (reads the whole body and forwards
    it), the back-end uses Transfer-Encoding and waits for a chunk that never arrives → it hangs. Benign: the only
    effect is a delay on this one self-request."""
    body = "1\r\nZ\r\nQ"                     # a 1-byte chunk then 'Q' with NO terminating 0-chunk -> TE back-end waits
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Length: {len(body)}\r\n{te}\r\n\r\n{body}")


def tecl_timeout_probe(host: str, path: str = "/", te: str = "Transfer-Encoding: chunked") -> str:
    """Raw HTTP/1.1 **TE.CL** timeout probe: the front-end uses Transfer-Encoding (sees the 0-chunk, request done),
    the back-end uses Content-Length and waits for more bytes than arrive → it hangs. Benign (delay only)."""
    body = "0\r\n\r\nX"                      # TE front-end stops at the 0-chunk; CL back-end still wants more
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Length: {len(body) + 8}\r\n{te}\r\n\r\n{body}")


def control_request(host: str, path: str = "/") -> str:
    """A well-formed request with matching framing — the timing baseline the probe is compared against."""
    body = "0\r\n\r\n"
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Length: {len(body)}\r\nTransfer-Encoding: chunked\r\n\r\n{body}")


def desync_suspected(control_ms: float, probe_ms: float, threshold_ms: float = 5000.0) -> bool:
    """A desync is suspected when the probe took dramatically longer than the control (the back-end hung waiting for
    body bytes the front-end didn't forward). Requires a clear margin over a threshold to avoid flagging ordinary
    latency jitter."""
    return (probe_ms - control_ms) >= threshold_ms
