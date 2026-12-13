#------------------------------------------------------------------------------
# Wyrm — wyrm/security/deser.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Insecure-deserialization sink detection.

The first step of a deserialization finding is spotting a serialized object crossing the wire — a cookie, a hidden
field, a header, a body. This identifies the blob (raw or base64) and the platform, so the panel knows which
gadget-chain family (ysoserial / phpggc / ysoserial.net) a *benign* proof would use. Detection only — building and
firing a gadget is a separate, opt-in, OOB-confirmed step; we never deserialize or execute anything here.

Pure and fully unit-tested: :func:`detect_serialized` takes bytes or a string and returns the format or None.
"""
from __future__ import annotations

import base64
import re

_PHP_RE = re.compile(r'^(O:\d+:"|a:\d+:\{|s:\d+:"|b:[01];|i:\d+;)')


def _probe(raw: bytes):
    """Identify a serialized blob from its magic bytes / structure. Returns (format, description) or None."""
    if raw[:2] == b"\xac\xed":                       # Java object stream magic (0xACED)
        return ("java", "serialized Java object stream (readObject sink)")
    if raw[:9] == b"\x00\x01\x00\x00\x00\xff\xff\xff\xff" or raw[:4] == b"\x00\x01\x00\x00":
        return ("dotnet", ".NET BinaryFormatter / serialization stream")
    if raw[:1] == b"\x80" and raw[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
        return ("python_pickle", "Python pickle (protocol 2–5)")
    if raw[:2] == b"\x04\x08":                        # Ruby Marshal version 4.8
        return ("ruby_marshal", "Ruby Marshal stream")
    try:
        s = raw.decode("latin-1")
    except Exception:  # noqa: BLE001
        s = ""
    if _PHP_RE.match(s):
        return ("php", "PHP serialized data (unserialize sink)")
    if "_$$ND_FUNC$$_" in s:
        return ("nodejs", "Node.js node-serialize function (RCE on unserialize)")
    return None


def detect_serialized(value) -> dict | None:
    """Identify a serialized-object blob and the likely platform — the sink an insecure-deserialization gadget
    would land in. Accepts raw ``bytes`` or a ``str`` (also tries base64-decoding a string). Returns
    ``{"format", "desc", "encoded"}`` (encoded = 'raw' or 'base64'), or None if it isn't a recognised blob."""
    if value is None:
        return None
    raw = value.encode("latin-1", "ignore") if isinstance(value, str) else bytes(value)
    if not raw:
        return None
    hit = _probe(raw)
    if hit:
        return {"format": hit[0], "desc": hit[1], "encoded": "raw"}
    if isinstance(value, str):                        # a serialized blob is usually base64 on the wire
        try:
            dec = base64.b64decode(value.strip(), validate=False)
        except Exception:  # noqa: BLE001
            dec = b""
        hit = _probe(dec) if dec else None
        if hit:
            return {"format": hit[0], "desc": hit[1], "encoded": "base64"}
    return None
