#------------------------------------------------------------------------------
# Wyrm — wyrm/security/audit/points.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Insertion points: parse a request into the places a payload can go, each with a builder that rebuilds the
request with a given value. Covers URL query params, dynamic URL path segments, form and JSON body fields,
cookies, and a safe set of headers. Each point is (meta, build) where meta = {"loc", "name", "value"} and
build(payload) -> (url, headers, body).
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

# headers worth fuzzing (reflected into pages / used by apps); fuzzed only, never structural headers like Host
SAFE_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "Origin")

# GraphQL JSON bodies carry the whole query document in a top-level "query"/"operationName" field; fuzzing those
# as if they were data values just produces noise (and can break the query so every check sees an error page). The
# real user-controlled inputs live under "variables", which are fuzzed normally.
_GRAPHQL_SKIP_TOP = {"query", "operationName"}


def _is_form(headers: dict) -> bool:
    ct = _ct(headers)
    return "application/x-www-form-urlencoded" in ct


def _is_json(headers: dict) -> bool:
    return "application/json" in _ct(headers)


def _ct(headers: dict) -> str:
    return _ct_raw(headers).lower()


def _ct_raw(headers: dict) -> str:
    """Original-case Content-Type (the multipart boundary is case-sensitive, so it must not be lower-cased)."""
    for k, v in headers.items():
        if k.lower() == "content-type":
            return str(v)
    return ""


def _multipart_boundary(headers: dict):
    ct = _ct_raw(headers)
    if "multipart/form-data" not in ct.lower():
        return None
    m = re.search(r'boundary=("?)([^";,]+)\1', ct)
    return m.group(2).strip() if m else None


def _parse_multipart(body: str, boundary: str) -> list[dict]:
    """Split a multipart/form-data body into its parts. Each part -> {name, value, is_file, header_block}.
    File parts (those with a filename) are kept for faithful rebuilds but are not offered as fuzz points."""
    parts: list[dict] = []
    for seg in body.split("--" + boundary):
        seg = seg.lstrip("\r\n")
        if not seg or seg.startswith("--"):   # preamble / closing delimiter
            continue
        hb, sep, val = seg.partition("\r\n\r\n")
        if not sep:
            continue
        if val.endswith("\r\n"):
            val = val[:-2]
        name_m = re.search(r'name="([^"]*)"', hb)
        parts.append({"name": name_m.group(1) if name_m else "", "value": val,
                      "is_file": 'filename="' in hb, "header_block": hb})
    return parts


def _build_multipart(parts: list[dict], boundary: str) -> str:
    out = []
    for p in parts:
        out.append("--" + boundary + "\r\n" + p["header_block"] + "\r\n\r\n" + p["value"] + "\r\n")
    out.append("--" + boundary + "--\r\n")
    return "".join(out)


def insertion_points(method: str, url: str, headers: dict, body) -> list[tuple]:
    """Return [(meta, build), …]. build(payload) -> (url, headers, body) with that one spot set to payload."""
    headers = dict(headers or {})
    body = body if isinstance(body, str) else (body.decode("utf-8", "replace") if body else "")
    points: list[tuple] = []

    # ---- URL query parameters
    parts = urlsplit(url)
    q = parse_qsl(parts.query, keep_blank_values=True)
    for i, (k, v) in enumerate(q):
        def build(payload, i=i):
            nq = list(q)
            nq[i] = (nq[i][0], payload)
            return urlunsplit(parts._replace(query=urlencode(nq))), dict(headers), body
        points.append(({"loc": "query", "name": k, "value": v}, build))

    # ---- URL path segments (REST-style ids / filenames). Only likely-dynamic segments are fuzzed — one with a
    # digit, a dot (extension), or the last segment — so static segments like /api/ or /v1/ aren't wasted on.
    segs = parts.path.split("/")
    last = max((i for i, s in enumerate(segs) if s), default=-1)
    for i, seg in enumerate(segs):
        if not seg or not (any(ch.isdigit() for ch in seg) or "." in seg or i == last):
            continue

        def build(payload, i=i):
            ns = list(segs)
            ns[i] = quote(payload, safe="/")   # keep '/' so path-traversal payloads work; encode the rest
            return urlunsplit(parts._replace(path="/".join(ns))), dict(headers), body
        points.append(({"loc": "path", "name": f"segment[{i}]", "value": seg}, build))

    # ---- form body
    if _is_form(headers) and body:
        fb = parse_qsl(body, keep_blank_values=True)
        for i, (k, v) in enumerate(fb):
            def build(payload, i=i):
                nb = list(fb)
                nb[i] = (nb[i][0], payload)
                return url, dict(headers), urlencode(nb)
            points.append(({"loc": "body-form", "name": k, "value": v}, build))

    # ---- JSON body (string/number leaves, dotted paths)
    if _is_json(headers) and body:
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        if doc is not None:
            for path, val in _json_leaves(doc):
                # skip the GraphQL query document itself (noise); its "variables" subtree is still fuzzed
                if path and path[0] in _GRAPHQL_SKIP_TOP:
                    continue

                def build(payload, path=path):
                    doc2 = json.loads(body)
                    _json_set(doc2, path, payload)
                    return url, dict(headers), json.dumps(doc2)
                points.append(({"loc": "json", "name": ".".join(map(str, path)), "value": str(val)}, build))

    # ---- multipart/form-data body (file uploads & multipart forms): fuzz each non-file text field
    boundary = _multipart_boundary(headers)
    if boundary and body:
        mparts = _parse_multipart(body, boundary)
        for i, part in enumerate(mparts):
            if part["is_file"] or not part["name"]:
                continue

            def build(payload, i=i):
                np = [dict(p) for p in mparts]
                np[i]["value"] = payload
                return url, dict(headers), _build_multipart(np, boundary)
            points.append(({"loc": "body-multipart", "name": part["name"], "value": part["value"]}, build))

    # ---- cookies
    cookie_hdr = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
    if cookie_hdr:
        jar = [c.strip() for c in cookie_hdr.split(";") if "=" in c]
        pairs = [(c.split("=", 1)[0], c.split("=", 1)[1]) for c in jar]
        for i, (k, v) in enumerate(pairs):
            def build(payload, i=i):
                np = list(pairs)
                np[i] = (np[i][0], payload)
                h = dict(headers)
                for hk in list(h):  # NOSONAR - snapshot copy: the collection can change while we loop
                    if hk.lower() == "cookie":
                        h[hk] = "; ".join(f"{a}={b}" for a, b in np)
                return url, h, body
            points.append(({"loc": "cookie", "name": k, "value": v}, build))

    # ---- headers (safe set): fuzz present ones; always add X-Forwarded-For if missing
    present = {k.lower(): k for k in headers}
    for name in SAFE_HEADERS:
        real = present.get(name.lower())
        if real is None and name != "X-Forwarded-For":
            continue
        cur = headers.get(real, "") if real else ""

        def build(payload, name=name, real=real):
            h = dict(headers)
            h[real or name] = payload
            return url, h, body
        points.append(({"loc": "header", "name": name, "value": cur}, build))

    # De-duplicate identical spots (same location, name AND value) so a value repeated across the request — e.g.
    # the same param sent twice, or a token echoed into both a cookie and a header — isn't fuzzed with the whole
    # check battery more than once. Distinct values at the same name are kept (they're genuinely different spots).
    deduped, seen = [], set()
    for meta, build in points:
        key = (meta["loc"], meta["name"], meta["value"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append((meta, build))
    return deduped


def _json_leaves(doc, path=()):
    out = []
    if isinstance(doc, dict):
        for k, v in doc.items():
            out += _json_leaves(v, path + (k,))
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            out += _json_leaves(v, path + (i,))
    elif isinstance(doc, (str, int, float)) and not isinstance(doc, bool):
        out.append((path, doc))
    return out


def _json_set(doc, path, value):
    for key in path[:-1]:
        doc = doc[key]
    doc[path[-1]] = value
