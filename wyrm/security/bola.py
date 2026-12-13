#------------------------------------------------------------------------------
# Wyrm — wyrm/security/bola.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""IDOR / BOLA (broken object-level authorization) proof helpers.

Two pure pieces the panel wires to real requests (scope-gated, rate-limited):

  * **object-ID sweep** — from an object id in a request, generate neighbouring ids to probe (numeric ±N with any
    zero-padding kept; for a UUID, the all-zero UUID plus a few random valid ones). Fetch each and compare: an id
    that returns someone else's object is an IDOR.
  * **multi-session replay** — replay the SAME object request as its owner and as another session (anonymous, a
    different user, a lower-privileged role). If a session that shouldn't see the object gets it anyway, object-
    level access control is broken (BOLA).

Read-only: these only GET/replay objects to show the gap; they never modify data.
"""
from __future__ import annotations

import re
import uuid

_INT_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def id_kind(value: str) -> str:
    """Classify an object id: 'int', 'uuid', or 'other' (not swept — too much guesswork to be safe/useful)."""
    v = (value or "").strip()
    if _INT_RE.match(v):
        return "int"
    if _UUID_RE.match(v):
        return "uuid"
    return "other"


def id_variants(value: str, span: int = 5, uuid_count: int = 6) -> list[str]:
    """Neighbouring object ids to probe for IDOR/BOLA. Numeric → value ±1..span (zero-padding preserved); UUID →
    the all-zero UUID plus ``uuid_count`` random valid v4 UUIDs; 'other' → []. Never includes the original value,
    and de-duplicates while preserving order."""
    v = (value or "").strip()
    kind = id_kind(v)
    out: list[str] = []
    if kind == "int":
        n = int(v)
        width = len(v) if (v.startswith("0") and len(v) > 1) else 0   # keep leading zeros (e.g. 0007)
        for d in range(1, span + 1):
            for cand in (n - d, n + d):
                if cand >= 0 and cand != n:
                    out.append(str(cand).zfill(width) if width else str(cand))
    elif kind == "uuid":
        out.append("00000000-0000-0000-0000-000000000000")
        for _ in range(uuid_count):
            out.append(str(uuid.uuid4()))
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


def same_object(a: dict, b: dict, tol: float = 0.1) -> bool:
    """Whether two responses look like the same object was returned to both: both 2xx with the same status and a
    body length within ``tol`` (absorbs tiny per-request variance). Responses are ``{"status", "text"}``."""
    if not a or not b:
        return False
    sa, sb = a.get("status"), b.get("status")
    if sa is None or sa != sb or not (200 <= sa < 300):
        return False
    la, lb = len(a.get("text", "") or ""), len(b.get("text", "") or "")
    return abs(la - lb) <= max(32, int(tol * max(la, lb, 1)))


def broken_access(owner_resp: dict, role_resps: dict) -> list[str]:
    """Given the object as its legitimate owner (``owner_resp``) and the same request replayed by other sessions
    (``role_resps`` = {role: response}), return the roles that IMPROPERLY received the same object — a BOLA proof.
    A role whose response is not a 2xx resembling the owner's is correctly denied and not reported."""
    return [role for role, resp in role_resps.items() if same_object(owner_resp, resp)]


def idor_hits(baseline_resp: dict, probe_resps: dict, require_distinct: bool = True) -> list[str]:
    """From an object-id sweep, the ids that returned a valid object. ``probe_resps`` = {id: response}. By default
    only ids whose object *differs* from the baseline object are reported (a different record = someone else's,
    the IDOR), filtering a backend that returns the same page for every id."""
    out = []
    for oid, resp in probe_resps.items():
        if not resp or not (200 <= (resp.get("status") or 0) < 300):
            continue
        if require_distinct and same_object(baseline_resp, resp):
            continue                       # identical to our own object -> not a cross-object leak
        if (resp.get("text") or "").strip():
            out.append(oid)
    return out
