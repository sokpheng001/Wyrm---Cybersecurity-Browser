#------------------------------------------------------------------------------
# Wyrm — wyrm/security/graphql.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""GraphQL assessment toolkit (pure logic; the UI in panels/tools.py sends the requests).

Covers the common GraphQL security checks for an authorized assessment:
  * introspection — dump and summarise the schema when the server leaks it;
  * field suggestion ("clairvoyance") — recover field names from "Did you mean …" errors
    even when introspection is disabled;
  * batching / alias amplification — one request that runs an operation many times
    (a rate-limit / cost-control bypass proof), as an alias batch or a JSON array batch;
  * CSRF — build the same operation as a GET (or form-encoded POST) request to test whether
    the endpoint executes state-changing operations without a JSON content-type / CSRF token.

Everything here is scope-gated by the caller; this module only builds strings and parses responses.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlencode

__all__ = [
    "INTROSPECTION_QUERY", "summarize_schema", "parse_suggestions", "build_alias_amplification",
    "build_json_batch", "csrf_get_url", "csrf_form_body", "bad_field_probe",
    "query_metrics", "assess_cost", "find_cyclic_field", "build_nested_probe", "analyze_depth_response",
]

# A compact-but-complete introspection query: enough to recover the type system, root operation
# fields and their arguments without the very deep fragments that some servers reject. The ofType
# chain is unrolled a few levels so wrapped return types (e.g. [User!]!) can be unwrapped to their
# named type — needed to spot the self-referential cycles that drive a depth/cost DoS.
INTROSPECTION_QUERY = (
    "query WyrmIntrospection { __schema { "
    "queryType { name } mutationType { name } subscriptionType { name } "
    "types { kind name fields { name args { name } type { kind name ofType { kind name "
    "ofType { kind name ofType { kind name } } } } } } } }"
)


def _schema(resp) -> dict:
    """Pull the __schema object out of a parsed response (accepts {data:{__schema}} or {__schema})."""
    if isinstance(resp, str):
        try:
            resp = json.loads(resp)
        except (ValueError, TypeError):
            return {}
    if not isinstance(resp, dict):
        return {}
    s = resp.get("__schema")
    if s is None and isinstance(resp.get("data"), dict):
        s = resp["data"].get("__schema")
    return s if isinstance(s, dict) else {}


def _root_fields(schema: dict, root_key: str) -> list[str]:
    """Field names of a root operation type (Query/Mutation/Subscription)."""
    root = schema.get(root_key) or {}
    name = root.get("name") if isinstance(root, dict) else None
    if not name:
        return []
    types = {t.get("name"): t for t in schema.get("types") or [] if isinstance(t, dict)}
    t = types.get(name) or {}
    return [f.get("name") for f in (t.get("fields") or []) if isinstance(f, dict) and f.get("name")]


def summarize_schema(resp) -> dict:
    """Summarise an introspection response. Returns a dict:
        {enabled, query_fields, mutation_fields, subscription_fields, type_names, type_count}.
    `enabled` is False when the response carries no __schema (introspection disabled or an error)."""
    schema = _schema(resp)
    if not schema:
        return {"enabled": False, "query_fields": [], "mutation_fields": [],
                "subscription_fields": [], "type_names": [], "type_count": 0}
    # user-defined types only: hide the __Introspection meta types for a readable summary
    type_names = [t.get("name") for t in schema.get("types") or []
                  if isinstance(t, dict) and t.get("name") and not t["name"].startswith("__")]
    return {
        "enabled": True,
        "query_fields": _root_fields(schema, "queryType"),
        "mutation_fields": _root_fields(schema, "mutationType"),
        "subscription_fields": _root_fields(schema, "subscriptionType"),
        "type_names": type_names,
        "type_count": len(type_names),
    }


_SUGGEST_RE = re.compile(r'Did you mean\s+(.+?)[?.]', re.IGNORECASE | re.DOTALL)
_QUOTED_RE = re.compile(r'["\u201c\u2018]([A-Za-z_][A-Za-z0-9_]*)["\u201d\u2019]')


def _all_strings(obj) -> str:
    """Flatten every string leaf of a parsed JSON value into one blob (keeps real quote characters,
    unlike json.dumps which backslash-escapes them and would break the suggestion regex)."""
    out: list[str] = []

    def walk(o):
        if isinstance(o, str):
            out.append(o)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(obj)
    return " ".join(out)


def parse_suggestions(resp) -> list[str]:
    """Recover field/type names from GraphQL 'Did you mean "x", "y", or "z"?' error messages
    (field-suggestion / "clairvoyance" — works even when introspection is turned off)."""
    if isinstance(resp, (dict, list)):
        text = _all_strings(resp)
    else:
        text = str(resp or "")
        # a raw JSON response body: also harvest the decoded string leaves so escaped quotes match
        try:
            text = text + " " + _all_strings(json.loads(text))
        except (ValueError, TypeError):
            pass
    names: list[str] = []
    for frag in _SUGGEST_RE.findall(text):
        for m in _QUOTED_RE.findall(frag):
            if m not in names:
                names.append(m)
    return names


def bad_field_probe(root: str = "query") -> str:
    """A query asking for a field that almost certainly doesn't exist, to trigger a
    'Did you mean …' suggestion list for clairvoyance. `root` is 'query' or 'mutation'."""
    kw = "mutation" if root == "mutation" else "query"
    return f"{kw} {{ wyrmDoesNotExist___ }}"


def build_alias_amplification(field: str, count: int, args: str = "") -> str:
    """One query that runs `field` `count` times under distinct aliases — proof that the server
    executes N operations in a single request (rate-limit / anti-automation bypass).
    `args` is an optional argument string, e.g. 'code:"x"' for a login(code:) mutation."""
    count = max(1, min(int(count), 1000))
    call = f"{field}({args})" if args else field
    aliases = " ".join(f"a{i}: {call}" for i in range(count))
    return f"query {{ {aliases} }}"


def build_json_batch(query: str, count: int, variables: dict | None = None) -> str:
    """A JSON-array batched request body: the same operation `count` times. Servers that honour
    array batching run them all in one HTTP request (another rate-limit bypass vector)."""
    count = max(1, min(int(count), 1000))
    op = {"query": query}
    if variables:
        op["variables"] = variables
    return json.dumps([op for _ in range(count)])


def csrf_get_url(endpoint: str, query: str, variables: dict | None = None,
                 operation_name: str | None = None) -> str:
    """Build a GET URL that carries the operation in the query string. If the server executes it
    (especially a mutation), it is vulnerable to CSRF — a GET can be triggered cross-site with no
    pre-flight and no CSRF token."""
    params = {"query": query}
    if variables:
        params["variables"] = json.dumps(variables)
    if operation_name:
        params["operationName"] = operation_name
    sep = "&" if "?" in endpoint else "?"
    return f"{endpoint}{sep}{urlencode(params)}"


def csrf_form_body(query: str, variables: dict | None = None) -> str:
    """Form-encoded (application/x-www-form-urlencoded) body for the same operation — a simple
    HTML <form> can POST this cross-site, so acceptance of it is a CSRF indicator too."""
    params = {"query": query}
    if variables:
        params["variables"] = json.dumps(variables)
    return urlencode(params)


# --- query depth / cost analysis (DoS indicator) ----------------------------------------------
# A GraphQL server with no depth or complexity limit lets one small request fan out into an
# enormous resolver tree (deeply nested cyclic fields, wide alias fan-out). These helpers measure
# a document's structure statically and — given the schema — build a single, non-destructive probe
# to check whether the server enforces a depth/complexity limit.

_GQL_STRING_RE = re.compile(r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\\n])*"')
_PARENS_RE = re.compile(r"\([^()]*\)")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ALIAS_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*:")
_KEYWORDS = {"query", "mutation", "subscription", "fragment", "on", "true", "false", "null"}


def _strip_args(text: str) -> str:
    """Remove (possibly nested) argument groups so argument names/braces don't skew field counts."""
    prev = None
    while prev != text:
        prev = text
        text = _PARENS_RE.sub(" ", text)
    return text


def query_metrics(query: str) -> dict:
    """Structural metrics of a GraphQL document (purely static — no network):
        {depth, selections, aliases, max_breadth}.
      * depth       — deepest selection-set nesting (how many '{' deep the query goes);
      * selections  — total field selections across the document;
      * aliases     — number of aliased selections (an alias fan-out like a0:/a1:/… amplifies cost);
      * max_breadth — the widest single selection set (most fields at one level).
    String literals are stripped first so braces/quotes inside them never count."""
    text = _GQL_STRING_RE.sub('""', query or "")
    depth = max_depth = 0
    breadth_stack = [0]
    max_breadth = 0
    # Walk char-by-char tracking brace nesting; count identifier selections per level.
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "{":
            depth += 1
            max_depth = max(max_depth, depth)
            breadth_stack.append(0)
            i += 1
        elif c == "}":
            if depth > 0:
                depth -= 1
            if len(breadth_stack) > 1:
                max_breadth = max(max_breadth, breadth_stack.pop())
            i += 1
        elif c == "(":
            # skip a (possibly nested) argument group wholesale
            d = 1
            i += 1
            while i < n and d:
                if text[i] == "(":
                    d += 1
                elif text[i] == ")":
                    d -= 1
                i += 1
        elif c.isalpha() or c == "_":
            m = _IDENT_RE.match(text, i)
            word = m.group(0)
            i = m.end()
            # an alias label 'name:' is not itself a selection — skip the colon, keep the real field
            j = i
            while j < n and text[j].isspace():
                j += 1
            if j < n and text[j] == ":":
                i = j + 1
                continue
            if word not in _KEYWORDS and not word.startswith("__typename__"):
                breadth_stack[-1] += 1
        else:
            i += 1
    if len(breadth_stack):
        max_breadth = max(max_breadth, max(breadth_stack))
    stripped = _strip_args(_GQL_STRING_RE.sub('""', query or ""))
    aliases = len(_ALIAS_RE.findall(stripped))
    selections = sum(1 for w in _IDENT_RE.findall(_strip_args(_GQL_STRING_RE.sub('""', query or "")))
                     if w not in _KEYWORDS)
    return {"depth": max_depth, "selections": selections, "aliases": aliases, "max_breadth": max_breadth}


def assess_cost(query: str, *, depth_limit: int = 7, field_limit: int = 100,
                alias_limit: int = 10) -> dict:
    """Heuristic cost/DoS assessment of a query. Returns the metrics plus:
        {flags: [...], risk: 'low'|'elevated'|'high'}.
    Flags fire when nesting depth, total selections or alias fan-out cross the given thresholds —
    signs the document could be expensive to resolve if the server sets no depth/complexity limit."""
    m = query_metrics(query)
    flags: list[str] = []
    if m["depth"] > depth_limit:
        flags.append(f"deep nesting (depth {m['depth']} > {depth_limit})")
    if m["selections"] > field_limit:
        flags.append(f"many selections ({m['selections']} > {field_limit})")
    if m["aliases"] >= alias_limit:
        flags.append(f"alias fan-out ({m['aliases']} aliases)")
    risk = "high" if len(flags) >= 2 else "elevated" if flags else "low"
    return {**m, "flags": flags, "risk": risk}


def _unwrap(type_node) -> str | None:
    """Innermost named type of a possibly LIST/NON_NULL-wrapped type node (follows ofType)."""
    t = type_node
    seen = 0
    while isinstance(t, dict) and seen < 12:
        name = t.get("name")
        if name:
            return name
        t = t.get("ofType")
        seen += 1
    return None


def find_cyclic_field(resp) -> dict | None:
    """From an introspection response, find a self-referential cycle reachable from the Query root:
    a root field returning type T, where T has a field that also returns T. Returns
        {root_field, type, cyclic_field}
    or None when no such cycle is found. This is the pattern an attacker nests arbitrarily deep to
    force unbounded resolver work (a depth/complexity DoS)."""
    schema = _schema(resp)
    if not schema:
        return None
    types = {t.get("name"): t for t in schema.get("types") or [] if isinstance(t, dict) and t.get("name")}

    def fields_of(tname):
        out = []
        for f in (types.get(tname) or {}).get("fields") or []:
            if isinstance(f, dict) and f.get("name"):
                rt = _unwrap(f.get("type"))
                if rt:
                    out.append((f["name"], rt))
        return out

    root = (schema.get("queryType") or {}).get("name")
    if not root:
        return None
    for rf, rt in fields_of(root):
        for sf, st in fields_of(rt):
            if st == rt:
                return {"root_field": rf, "type": rt, "cyclic_field": sf}
    return None


def build_nested_probe(root_field: str, cyclic_field: str, depth: int, leaf: str = "__typename") -> str:
    """Build a single query that nests `cyclic_field` `depth` levels under `root_field` — the probe
    sent (once) to see whether the server rejects it for depth/complexity or resolves it anyway.
    `depth` is clamped to 1..100 so the probe itself can never be abusive."""
    depth = max(1, min(int(depth), 100))
    inner = leaf
    for _ in range(depth):
        inner = f"{cyclic_field} {{ {inner} }}"
    return f"query {{ {root_field} {{ {inner} }} }}"


_DEPTH_LIMIT_RE = re.compile(
    r"max(?:imum)?\s+(?:query\s+)?(?:depth|complexity|cost)|(?:depth|complexity|cost)\s+limit|"
    r"query\s+is\s+too\s+(?:deep|complex|expensive)|exceeds?\s+maximum|too\s+many\s+nested",
    re.IGNORECASE)


def analyze_depth_response(resp) -> dict:
    """Interpret the response to a depth probe. Returns {protected: bool, detail: str}.
      * protected=True  — the server rejected the deep query for depth/complexity/cost (a limit exists);
      * protected=False — the server resolved it (no depth/complexity limit → DoS risk), or errored
        for an unrelated reason (the detail says which)."""
    text = _all_strings(resp) if isinstance(resp, (dict, list)) else str(resp or "")
    if not isinstance(resp, (dict, list)):
        try:
            resp = json.loads(text)
        except (ValueError, TypeError):
            resp = None
    has_errors = isinstance(resp, dict) and bool(resp.get("errors"))
    has_data = isinstance(resp, dict) and resp.get("data") not in (None, {})
    if _DEPTH_LIMIT_RE.search(text):
        return {"protected": True,
                "detail": "server rejected the deep query — a depth/complexity/cost limit is enforced"}
    if has_data and not has_errors:
        return {"protected": False,
                "detail": "server resolved the deeply-nested query — no depth or complexity limit"}
    if has_errors:
        return {"protected": False,
                "detail": "query errored, but not for depth/complexity — inspect the error below"}
    return {"protected": False, "detail": "inconclusive — inspect the raw response below"}
