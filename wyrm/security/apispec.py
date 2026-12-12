#------------------------------------------------------------------------------
# Wyrm — wyrm/security/apispec.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Import an API description and turn it into ready-to-fire request templates.

A modern app is mostly its API, and the fastest way to test one is to start from its own description instead of
clicking every route by hand. This module ingests the three things a pentester usually has — an OpenAPI/Swagger
document, a Postman collection, or a GraphQL introspection result — and normalises them into a flat list of
:class:`ApiRequest` templates. Each template carries a fully-qualified URL, method, headers, example query
params and a JSON body skeleton, and can render itself as a raw HTTP request for Repeater/Intruder.

Pure stdlib, no network I/O. YAML OpenAPI documents are supported when PyYAML happens to be importable; JSON
always works. The parsers are deliberately defensive — a malformed operation is skipped, never fatal, so a
partial import still gives the tester something to work with.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

__all__ = ["ApiRequest", "detect", "parse", "graphql_sample_queries"]

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


# --------------------------------------------------------------------------- data model
@dataclass
class ApiRequest:
    """One normalised request template extracted from an API description."""
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    query: dict = field(default_factory=dict)
    body: str | None = None
    name: str = ""
    source: str = ""        # "openapi" | "postman" | "graphql"

    def full_url(self) -> str:
        """URL with the example query string appended (if any)."""
        if not self.query:
            return self.url
        parts = urlsplit(self.url)
        existing = parts.query
        qs = urlencode(self.query, doseq=True)
        merged = f"{existing}&{qs}" if existing else qs
        return urlunsplit((parts.scheme, parts.netloc, parts.path, merged, parts.fragment))

    def to_raw(self) -> str:
        """Render a raw HTTP/1.1 request (request line, Host, headers, blank line, body) for Repeater."""
        parts = urlsplit(self.full_url())
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        host = parts.netloc
        lines = [f"{(self.method or 'GET').upper()} {path} HTTP/1.1"]
        if host:
            lines.append(f"Host: {host}")
        body = self.body or ""
        sent = {k.lower(): (k, v) for k, v in (self.headers or {}).items()}
        for key, val in (self.headers or {}).items():
            lines.append(f"{key}: {val}")
        if body and "content-type" not in sent:
            lines.append("Content-Type: application/json")
        if body and "content-length" not in sent:
            lines.append(f"Content-Length: {len(body.encode('utf-8', 'replace'))}")
        return "\r\n".join(lines) + "\r\n\r\n" + body


# --------------------------------------------------------------------------- loading / detection
def _load(text: str) -> dict:
    """Parse the description text as JSON, falling back to YAML when available. Raises ValueError otherwise."""
    text = (text or "").strip()
    if not text:
        raise ValueError("Nothing to import — paste an OpenAPI/Swagger, Postman, or GraphQL document.")
    try:
        obj = json.loads(text)
    except ValueError:
        try:
            import yaml  # type: ignore
        except Exception:  # noqa: BLE001
            raise ValueError("This looks like YAML. Wyrm can import JSON without extra dependencies — export or "
                             "convert the document to JSON and paste that, or install PyYAML.") from None
        try:
            obj = yaml.safe_load(text)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"Could not parse the document as JSON or YAML: {e}") from None
    if not isinstance(obj, dict):
        raise ValueError("The document did not parse to an object — expected an OpenAPI, Postman or GraphQL schema.")
    return obj


def _classify(obj: dict) -> str:
    if not isinstance(obj, dict):
        return "unknown"
    if isinstance(obj.get("swagger"), str) and obj["swagger"].startswith("2"):
        return "openapi2"
    ver = obj.get("openapi")
    if isinstance(ver, str) and ver.startswith("3"):
        return "openapi3"
    info, item = obj.get("info"), obj.get("item")
    if isinstance(item, list) and isinstance(info, (dict, type(None))):
        schema = str((info or {}).get("schema", "")) + str((obj.get("info") or {}).get("_postman_id", ""))
        if "getpostman" in schema or "_postman_id" in (info or {}) or "schema" in (info or {}):
            return "postman"
        return "postman"   # info + item[] is the Postman shape
    schema = obj.get("__schema")
    if schema is None and isinstance(obj.get("data"), dict):
        schema = obj["data"].get("__schema")
    if isinstance(schema, dict):
        return "graphql-introspection"
    return "unknown"


def detect(text: str) -> str:
    """Classify a description: 'openapi3' | 'openapi2' | 'postman' | 'graphql-introspection' | 'unknown'."""
    try:
        return _classify(_load(text))
    except ValueError:
        return "unknown"


def parse(text: str, base_url: str | None = None) -> list[ApiRequest]:
    """Auto-detect the document kind and return the normalised request templates."""
    obj = _load(text)
    kind = _classify(obj)
    if kind == "openapi3":
        return _parse_openapi3(obj, base_url)
    if kind == "openapi2":
        return _parse_openapi2(obj, base_url)
    if kind == "postman":
        return _parse_postman(obj)
    if kind == "graphql-introspection":
        return _parse_graphql(obj, base_url)
    raise ValueError("Unrecognised document — expected OpenAPI/Swagger, a Postman collection, or a GraphQL "
                     "introspection result.")


# --------------------------------------------------------------------------- OpenAPI / Swagger
def _join(base: str, path: str) -> str:
    base = (base or "").rstrip("/")
    if not path:
        return base or "/"
    return base + ("" if path.startswith("/") else "/") + path


def _schema_example(schema: dict, depth: int = 0):
    """Best-effort example value for a JSON Schema fragment (example > default > type default)."""
    if not isinstance(schema, dict) or depth > 6:
        return None
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), None)
    if t == "object" or "properties" in schema:
        out = {}
        for key, sub in (schema.get("properties") or {}).items():
            out[key] = _schema_example(sub, depth + 1)
        return out
    if t == "array":
        return [_schema_example(schema.get("items") or {}, depth + 1)]
    if t == "integer" or t == "number":
        return 0
    if t == "boolean":
        return False
    if t == "string":
        fmt = schema.get("format", "")
        return {"date-time": "2024-01-01T00:00:00Z", "email": "a@b.com", "uuid": "00000000-0000-0000-0000-000000000000"}.get(fmt, "string")
    return None


def _openapi_operations(paths: dict):
    for path, item in (paths or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method, op in item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            params = list(shared) + (op.get("parameters") if isinstance(op.get("parameters"), list) else [])
            yield path, method.upper(), op, params


def _query_and_headers(params: list) -> tuple[dict, dict]:
    query, headers = {}, {}
    for p in params or []:
        if not isinstance(p, dict):
            continue
        loc, name = p.get("in"), p.get("name")
        if not name:
            continue
        ex = p.get("example")
        if ex is None:
            ex = _schema_example(p.get("schema") or p, 0)
        if ex is None:
            ex = {"integer": 0, "number": 0, "boolean": "true"}.get(p.get("type"), "")
        if loc == "query":
            query[name] = ex
        elif loc == "header":
            headers[name] = ex if isinstance(ex, str) else json.dumps(ex)
    return query, headers


def _parse_openapi3(obj: dict, base_url: str | None) -> list[ApiRequest]:
    servers = obj.get("servers") if isinstance(obj.get("servers"), list) else []
    srv = ""
    if servers and isinstance(servers[0], dict):
        srv = str(servers[0].get("url", ""))
    base = base_url or srv or ""
    out: list[ApiRequest] = []
    for path, method, op, params in _openapi_operations(obj.get("paths") or {}):
        try:
            query, headers = _query_and_headers(params)
            body = None
            rb = op.get("requestBody")
            if isinstance(rb, dict):
                content = rb.get("content") or {}
                media = content.get("application/json") or (next(iter(content.values())) if content else None)
                if isinstance(media, dict):
                    ex = media.get("example")
                    if ex is None and isinstance(media.get("schema"), dict):
                        ex = _schema_example(media["schema"])
                    if ex is not None:
                        body = json.dumps(ex, indent=2)
                        headers.setdefault("Content-Type", "application/json")
            name = op.get("operationId") or f"{method} {path}"
            out.append(ApiRequest(method=method, url=_join(base, path), headers=headers, query=query,
                                  body=body, name=str(name), source="openapi"))
        except Exception:  # noqa: BLE001
            continue
    return out


def _parse_openapi2(obj: dict, base_url: str | None) -> list[ApiRequest]:
    base = base_url
    if not base:
        schemes = obj.get("schemes") if isinstance(obj.get("schemes"), list) else []
        scheme = schemes[0] if schemes else "https"
        host = obj.get("host") or ""
        basepath = obj.get("basePath") or ""
        base = f"{scheme}://{host}{basepath}" if host else basepath
    out: list[ApiRequest] = []
    for path, method, op, params in _openapi_operations(obj.get("paths") or {}):
        try:
            query, headers = _query_and_headers([p for p in params if p.get("in") in ("query", "header")])
            body = None
            for p in params:
                if isinstance(p, dict) and p.get("in") == "body":
                    ex = _schema_example(p.get("schema") or {})
                    if ex is not None:
                        body = json.dumps(ex, indent=2)
                        headers.setdefault("Content-Type", "application/json")
                    break
            name = op.get("operationId") or f"{method} {path}"
            out.append(ApiRequest(method=method, url=_join(base, path), headers=headers, query=query,
                                  body=body, name=str(name), source="openapi"))
        except Exception:  # noqa: BLE001
            continue
    return out


# --------------------------------------------------------------------------- Postman v2.1
def _postman_url(url) -> str:
    if isinstance(url, str):
        return url
    if isinstance(url, dict):
        raw = url.get("raw")
        if isinstance(raw, str) and raw:
            return raw
        proto = url.get("protocol", "https")
        host = url.get("host")
        host = ".".join(host) if isinstance(host, list) else (host or "")
        path = url.get("path")
        path = "/".join(str(p) for p in path) if isinstance(path, list) else (path or "")
        return f"{proto}://{host}/{path}".rstrip("/")
    return ""


def _postman_items(items, acc: list):
    for it in items or []:
        if not isinstance(it, dict):
            continue
        if isinstance(it.get("item"), list):           # a folder — recurse
            _postman_items(it["item"], acc)
            continue
        req = it.get("request")
        if not isinstance(req, dict):
            continue
        try:
            method = str(req.get("method", "GET")).upper()
            url = _postman_url(req.get("url"))
            headers = {}
            for h in req.get("header") or []:
                if isinstance(h, dict) and h.get("key") and not h.get("disabled"):
                    headers[h["key"]] = h.get("value", "")
            body = None
            b = req.get("body")
            if isinstance(b, dict) and b.get("mode") == "raw":
                body = b.get("raw") or None
            acc.append(ApiRequest(method=method, url=url, headers=headers, query={}, body=body,
                                  name=str(it.get("name") or f"{method} {url}"), source="postman"))
        except Exception:  # noqa: BLE001
            continue


def _parse_postman(obj: dict) -> list[ApiRequest]:
    acc: list[ApiRequest] = []
    _postman_items(obj.get("item") or [], acc)
    return acc


# --------------------------------------------------------------------------- GraphQL introspection
def _gql_schema(obj: dict) -> dict:
    schema = obj.get("__schema")
    if schema is None and isinstance(obj.get("data"), dict):
        schema = obj["data"].get("__schema")
    return schema if isinstance(schema, dict) else {}


_GQL_INTROSPECTION = ("query IntrospectionQuery { __schema { queryType { name } types { name kind "
                      "fields { name } } } }")


def graphql_sample_queries(schema: dict) -> list[str]:
    """Sample GraphQL query strings from an introspection schema: the introspection query itself, then one
    shallow query per root Query field that selects only its scalar sub-fields."""
    out = [_GQL_INTROSPECTION]
    if not isinstance(schema, dict):
        return out
    types = {t.get("name"): t for t in schema.get("types") or [] if isinstance(t, dict)}

    def scalar_fields(type_name: str) -> list[str]:
        t = types.get(type_name) or {}
        names = []
        for f in t.get("fields") or []:
            if not isinstance(f, dict):
                continue
            ft = f.get("type") or {}
            # unwrap NON_NULL / LIST wrappers
            while isinstance(ft, dict) and ft.get("ofType"):
                ft = ft["ofType"]
            if isinstance(ft, dict) and ft.get("kind") in ("SCALAR", "ENUM"):
                names.append(f.get("name"))
        return [n for n in names if n][:8]

    qname = (schema.get("queryType") or {}).get("name") or "Query"
    qtype = types.get(qname) or {}
    for f in qtype.get("fields") or []:
        if not isinstance(f, dict) or not f.get("name"):
            continue
        ft = f.get("type") or {}
        while isinstance(ft, dict) and ft.get("ofType"):
            ft = ft["ofType"]
        inner = ft.get("name") if isinstance(ft, dict) else None
        subs = scalar_fields(inner) if inner else []
        if subs:
            out.append(f"query {{ {f['name']} {{ {' '.join(subs)} }} }}")
        else:
            out.append(f"query {{ {f['name']} }}")
    return out


def _parse_graphql(obj: dict, base_url: str | None) -> list[ApiRequest]:
    schema = _gql_schema(obj)
    url = base_url or "/graphql"
    out: list[ApiRequest] = []
    for i, q in enumerate(graphql_sample_queries(schema)):
        name = "GraphQL introspection" if i == 0 else f"GraphQL sample #{i}"
        body = json.dumps({"query": q})
        out.append(ApiRequest(method="POST", url=url, headers={"Content-Type": "application/json"},
                              query={}, body=body, name=name, source="graphql"))
    return out
