#------------------------------------------------------------------------------
# Wyrm — wyrm/security/apiauthz.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""API authorization testing — BOLA / IDOR and mass-assignment, driven from an imported spec.

Given the :class:`~wyrm.security.apispec.ApiRequest` templates that ``apispec.py`` extracts from an
OpenAPI / Swagger document, a Postman collection or a GraphQL schema, this module builds the request
*variants* a tester fires to prove the two most common API-authorization flaws (OWASP API1 / API3):

  * **BOLA / IDOR** (Broken Object Level Authorization) — take an object identifier in the request
    (a path segment like ``/orders/1024``, a query value like ``?user_id=1024``, or a body field) and
    swap it for a *neighbouring* identifier. If the server returns someone else's object instead of
    denying access, object-level authorization is broken.
  * **Mass assignment** (Broken Object Property Level Authorization) — add privileged properties the
    client was never meant to set (``role``, ``is_admin``, ``verified``, ``balance`` …) to a write
    body. If the server binds them, it over-trusts client input.

Everything here is pure logic — no network. The caller (UI) sends the variants and the tester compares
responses; the only automation this module offers is a light reflection check (did an injected field
name come back in the response?) to flag a likely mass-assignment hit for a closer look.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

__all__ = [
    "find_id_params", "swap_values", "build_bola_variants",
    "MASS_ASSIGN_FIELDS", "build_mass_assignment", "reflected_fields",
]

_INT_RE = re.compile(r"^\d{1,19}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
# key names that denote an object identifier even when the value isn't obviously numeric
_ID_KEYS = {"id", "uid", "guid", "uuid", "user", "userid", "owner", "ownerid", "account",
            "accountid", "order", "orderid", "customer", "customerid", "object", "objectid"}


def _id_kind(value: str) -> str | None:
    """Classify a string as an identifier: 'int', 'uuid', 'hex', or None if it doesn't look like one."""
    v = (value or "").strip()
    if not v:
        return None
    if _INT_RE.match(v):
        return "int"
    if _UUID_RE.match(v):
        return "uuid"
    if _HEX_RE.match(v):
        return "hex"
    return None


def _looks_id_key(key: str) -> bool:
    k = (key or "").lower()
    return k in _ID_KEYS or k.endswith("_id") or (k.endswith("id") and len(k) > 2)


def _json_obj(body):
    """Parse a JSON object body into a dict, or return None (non-JSON / not an object)."""
    if isinstance(body, dict):
        return body
    if not isinstance(body, str) or not body.strip():
        return None
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def find_id_params(req) -> list[dict]:
    """Locate object identifiers in an ApiRequest (or a request-like object with .method/.url/.query/.body).
    Returns a list of dicts: {location: 'path'|'query'|'body', where, value, kind}. `where` is the path
    segment index, the query-string key, or the top-level body key."""
    out: list[dict] = []
    url = req.full_url() if hasattr(req, "full_url") else getattr(req, "url", "")
    parts = urlsplit(url or "")

    for i, seg in enumerate(parts.path.split("/")):
        k = _id_kind(seg)
        if k:
            out.append({"location": "path", "where": i, "value": seg, "kind": k})

    # query/body: a bare int (page=2, qty=3) is too noisy — require an id-ish key or a strong value
    # (uuid/hex). A numeric value under an id-ish key is still treated as an int so neighbours are swapped.
    for key, val in parse_qsl(parts.query):
        k = _id_kind(val)
        if _looks_id_key(key) or k in ("uuid", "hex"):
            out.append({"location": "query", "where": key, "value": val, "kind": k or "other"})

    body = _json_obj(getattr(req, "body", None))
    if body:
        for key, val in body.items():
            if isinstance(val, (str, int)) and not isinstance(val, bool):
                k = _id_kind(str(val))
                if _looks_id_key(key) or k in ("uuid", "hex"):
                    out.append({"location": "body", "where": key, "value": val, "kind": k or "other"})
    return out


def swap_values(value, kind: str) -> list[str]:
    """Candidate replacement identifiers for a detected value — the neighbours a BOLA test swaps in.
    Excludes the original value and keeps the list small and deterministic."""
    sval = str(value)
    cands: list[str] = []
    if kind == "int":
        try:
            n = int(sval)
        except ValueError:
            n = None
        if n is not None:
            for c in (n + 1, n - 1, 1, 2, 0, 1337):
                if c >= 0:
                    cands.append(str(c))
    elif kind == "uuid":
        cands = ["00000000-0000-0000-0000-000000000000", "11111111-1111-1111-1111-111111111111"]
    elif kind == "hex":
        width = len(sval)
        cands = ["0" * width, "f" * width, ("0" * (width - 1) + "1")]
    else:  # 'other' — an id-ish key with a non-numeric value
        cands = ["1", "2", "0"]
    # dedupe, drop the original (case-insensitive for hex/uuid)
    seen, out = set(), []
    for c in cands:
        key = c.lower()
        if key == sval.lower() or key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def _swap_in_url(url: str, location: str, where, new_value: str) -> str:
    parts = urlsplit(url)
    if location == "path":
        segs = parts.path.split("/")
        if 0 <= where < len(segs):
            segs[where] = new_value
        path = "/".join(segs)
        return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))
    if location == "query":
        pairs = [(k, new_value if k == where else v) for k, v in parse_qsl(parts.query)]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))
    return url


def _swap_in_body(body: str, where, new_value: str) -> str:
    obj = _json_obj(body)
    if obj is None or where not in obj:
        return body
    orig = obj[where]
    # keep the JSON type: numeric original → numeric replacement when possible
    if isinstance(orig, int) and not isinstance(orig, bool):
        try:
            obj[where] = int(new_value)
        except ValueError:
            obj[where] = new_value
    else:
        obj[where] = new_value
    return json.dumps(obj)


def build_bola_variants(req, max_variants: int = 16) -> list[dict]:
    """Build BOLA/IDOR test variants for an ApiRequest: for every detected identifier, one variant per
    candidate replacement with just that value swapped. Each variant is a dict:
        {method, url, body, location, where, original, swapped, note}.
    `url` already carries the (swapped) query string; `body` is the (swapped) JSON body or None."""
    method = (getattr(req, "method", "") or "GET").upper()
    base_url = req.full_url() if hasattr(req, "full_url") else getattr(req, "url", "")
    body = getattr(req, "body", None)
    variants: list[dict] = []
    for p in find_id_params(req):
        for cand in swap_values(p["value"], p["kind"]):
            if p["location"] in ("path", "query"):
                v_url, v_body = _swap_in_url(base_url, p["location"], p["where"], cand), body
            else:
                v_url, v_body = base_url, _swap_in_body(body, p["where"], cand)
            variants.append({
                "method": method, "url": v_url, "body": v_body,
                "location": p["location"], "where": p["where"],
                "original": p["value"], "swapped": cand,
                "note": f"{p['location']} {p['where']}: {p['value']} → {cand}",
            })
            if len(variants) >= max_variants:
                return variants
    return variants


# Privileged properties a server must never bind from client input. (name, value) — the value is chosen
# to be the "interesting" one a tester wants to smuggle in.
MASS_ASSIGN_FIELDS: list[tuple[str, object]] = [
    ("role", "admin"), ("roles", ["admin"]), ("isAdmin", True), ("is_admin", True),
    ("admin", True), ("is_superuser", True), ("is_staff", True), ("superuser", True),
    ("verified", True), ("is_verified", True), ("email_verified", True), ("isVerified", True),
    ("status", "active"), ("approved", True), ("enabled", True),
    ("account_type", "premium"), ("plan", "enterprise"), ("tier", "premium"),
    ("balance", 999999), ("credits", 999999), ("points", 999999),
    ("price", 0), ("discount", 100), ("permissions", ["*"]), ("scopes", ["*"]),
    ("owner", 1), ("owner_id", 1), ("user_id", 1), ("id", 1),
]


def build_mass_assignment(req, fields: list[tuple[str, object]] | None = None) -> dict | None:
    """Augment a JSON write body with privileged fields it doesn't already set. Returns
        {body: <augmented JSON str>, injected: [field names]}
    or None when the request has no JSON-object body (nothing to mass-assign into)."""
    obj = _json_obj(getattr(req, "body", None))
    if obj is None:
        return None
    new = dict(obj)
    injected: list[str] = []
    for key, val in (fields or MASS_ASSIGN_FIELDS):
        if key not in new:            # never clobber a field the client legitimately sends
            new[key] = val
            injected.append(key)
    return {"body": json.dumps(new), "injected": injected}


def _keys_deep(obj, acc: set):
    if isinstance(obj, dict):
        for k, v in obj.items():
            acc.add(k)
            _keys_deep(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            _keys_deep(v, acc)


def reflected_fields(resp_body, injected: list[str]) -> list[str]:
    """Which injected field names appear as keys anywhere in the response body — a soft indicator the
    server accepted (and echoed back) a mass-assigned property, worth a manual confirm. Falls back to a
    substring scan when the response isn't valid JSON."""
    if not injected:
        return []
    text = resp_body if isinstance(resp_body, str) else json.dumps(resp_body or "")
    keys: set = set()
    try:
        _keys_deep(json.loads(text), keys)
    except (ValueError, TypeError):
        keys = None
    out = []
    for f in injected:
        if keys is not None:
            if f in keys:
                out.append(f)
        elif re.search(r'["\']%s["\']' % re.escape(f), text):
            out.append(f)
    return out
