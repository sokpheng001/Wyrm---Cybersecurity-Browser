#------------------------------------------------------------------------------
# Wyrm — wyrm/security/csrf.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""CSRF confirmation — turn a *suspected* cross-site request forgery into a reproducible one-click PoC.

The scanner's analyzer flags a "POST form without a visible CSRF token" — a *suspicion*. This promotes it the
way a bug hunter does: reason about whether a cross-origin page could actually forge the state-changing request
(does it carry an anti-CSRF token? a custom guard header? a content-type an HTML form can't produce? a
SameSite cookie that won't ride along?), then, when nothing blocks it, emit the exact attacker page that
reproduces the action — the classic auto-submitting HTML form, or a credentialed ``fetch`` for JSON endpoints.

Why it matters for triage: a confirmed CSRF is a self-contained, paste-into-the-report proof — open the
generated page while logged in to the target and the action fires with no interaction. The reasoning is honest:
every protection that *would* stop the forgery is listed, so a token-protected endpoint is reported as
**not** forgeable rather than hand-waved.

Pure logic (no Qt, no network): this parses the request, weighs the defenses, and builds the PoC HTML. The
panel supplies the captured request and (optionally) opens the PoC. Fully unit-tested.
"""
from __future__ import annotations

import html
import json
import re
from urllib.parse import parse_qsl, urlsplit

#: HTTP methods that change server state — only these are worth a CSRF PoC. GET/HEAD/OPTIONS are, by the spec,
#: safe/idempotent reads; a GET that changes state is its own (worse) bug but still forgeable as a plain link.
STATE_CHANGING = ("POST", "PUT", "PATCH", "DELETE")

#: Parameter names that commonly carry an anti-CSRF token. If a write body already includes one, a cross-site
#: page can't guess its value, so the forgery fails — unless the server doesn't actually validate it.
TOKEN_PARAM_NAMES = (
    "csrf", "csrf_token", "csrftoken", "csrfmiddlewaretoken", "xsrf", "xsrf_token", "xsrftoken",
    "_csrf", "_token", "authenticity_token", "anti_csrf", "anticsrf", "request_token",
    "requestverificationtoken", "__requestverificationtoken", "nonce", "form_token", "formtoken",
    "security_token", "csrf_nonce", "_csrf_token", "state",
)

#: Request headers that only client-side JS can set cross-origin — their presence as a required guard means a
#: plain HTML form (which can't add them) can't forge the request. A credentialed ``fetch`` can *send* them but
#: only if the server's CORS policy allows the origin, which is itself the missing-CSRF discussion.
GUARD_HEADERS = (
    "x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-requested-with", "x-request-token",
    "x-anti-csrf", "x-forgery-token", "authorization",
)


def is_state_changing(method: str) -> bool:
    """Whether ``method`` mutates state (and so is worth a CSRF proof)."""
    return (method or "").strip().upper() in STATE_CHANGING


def body_kind(content_type: str) -> str:
    """Classify a request body by its ``Content-Type``: ``urlencoded`` / ``multipart`` / ``json`` / ``plain`` /
    ``other``. Drives both parsing and whether an HTML form can natively reproduce it (see ``form_producible``)."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct in ("application/x-www-form-urlencoded", ""):
        return "urlencoded"
    if ct == "multipart/form-data":
        return "multipart"
    if ct == "application/json" or ct.endswith("+json"):
        return "json"
    if ct == "text/plain":
        return "plain"
    return "other"


def form_producible(content_type: str) -> bool:
    """Whether a plain HTML ``<form>`` can produce this content-type cross-site with no JS.

    Only the three "simple request" enctypes qualify (``application/x-www-form-urlencoded``,
    ``multipart/form-data``, ``text/plain``) — the ones a form's ``enctype`` can emit and that a browser sends
    cross-origin without a CORS preflight. A JSON endpoint is *not* form-producible, which is a partial defense:
    the forgery then needs ``fetch`` and a permissive CORS policy. Many frameworks, however, also accept
    urlencoded on the same route, so the panel lets the tester try the form variant anyway."""
    return body_kind(content_type) in ("urlencoded", "multipart", "plain")


def _form_enctype(content_type: str) -> str:
    kind = body_kind(content_type)
    if kind == "multipart":
        return "multipart/form-data"
    if kind == "plain":
        return "text/plain"
    return "application/x-www-form-urlencoded"


def parse_params(body: str, content_type: str) -> list[tuple[str, str]]:
    """Parse a request body into ``[(name, value)]`` pairs for the PoC form.

    ``urlencoded`` / ``plain`` bodies are split on ``&`` and ``=``; a ``json`` object body becomes its top-level
    ``key -> stringified value`` pairs (so the form variant can be attempted). Returns ``[]`` for an empty or
    unparseable body."""
    body = body or ""
    kind = body_kind(content_type)
    if kind == "json":
        try:
            obj = json.loads(body)
        except (ValueError, TypeError):
            return []
        if not isinstance(obj, dict):
            return []
        out = []
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                out.append((str(k), json.dumps(v, separators=(",", ":"))))
            elif isinstance(v, bool):
                out.append((str(k), "true" if v else "false"))
            elif v is None:
                out.append((str(k), ""))
            else:
                out.append((str(k), str(v)))
        return out
    # urlencoded / plain / multipart / other: treat as key=value&key=value
    return parse_qsl(body, keep_blank_values=True)


def find_token_params(params: list[tuple[str, str]]) -> list[str]:
    """Names among ``params`` that look like an anti-CSRF token (case-insensitive, substring match on the
    known token names). These are the fields a cross-site page can't forge blind."""
    hits = []
    for name, _v in params:
        low = re.sub(r"[^a-z0-9]", "", (name or "").lower())
        for tok in TOKEN_PARAM_NAMES:
            if re.sub(r"[^a-z0-9]", "", tok) in low:
                hits.append(name)
                break
    return hits


def required_guard_headers(headers: dict | None) -> list[str]:
    """Guard headers present on the captured request that a plain form can't reproduce (``X-Requested-With``,
    ``X-CSRF-Token``, ``Authorization`` bearer, …). If the server *requires* one of these, the HTML-form forgery
    is blocked. We can only observe what the legitimate request sent, not whether the server enforces it — so
    this feeds the reasoning as a *likely* protection, flagged as such."""
    out = []
    for k in (headers or {}):
        if (k or "").strip().lower() in GUARD_HEADERS:
            out.append(k)
    return out


def samesite_blocks(samesite: str, cross_site: bool = True) -> bool:
    """Whether a session cookie's ``SameSite`` attribute stops it riding along on the forged request.

    ``Strict`` and ``Lax`` both suppress the cookie on a cross-*site* top-level POST (Lax only sends on safe
    top-level GET navigations), so a classic CSRF against such a cookie fails from an unrelated site. ``None``
    (or unset, though modern browsers default to Lax) does not block. Only meaningful ``cross_site`` — a
    same-site attacker page is a different (relaxed) scenario."""
    s = (samesite or "").strip().lower()
    if not cross_site:
        return False
    return s in ("strict", "lax")


def assess(request: dict) -> dict:
    """Weigh every defense that would stop a cross-site forgery of ``request``.

    ``request`` keys: ``method``, ``url``, ``content_type``, ``body``, ``headers`` (dict), ``samesite`` (the
    session cookie's attribute, if known). Returns ``{"protections": [str], "weaknesses": [str],
    "token_params": [...], "guard_headers": [...], "producible": bool}`` — ``protections`` are reasons the
    forgery would fail, ``weaknesses`` are reasons it would succeed."""
    method = (request.get("method") or "POST").upper()
    ct = request.get("content_type") or request.get("contentType") or ""
    body = request.get("body") or ""
    headers = request.get("headers") or {}
    samesite = request.get("samesite") or ""

    params = parse_params(body, ct)
    tokens = find_token_params(params)
    guards = required_guard_headers(headers)
    producible = form_producible(ct)

    protections, weaknesses = [], []

    if not is_state_changing(method):
        weaknesses.append(f"{method} is nominally a safe method — if it still changes state, it forges as a "
                          f"plain link/auto-GET (a worse bug).")
    else:
        weaknesses.append(f"{method} is a state-changing request.")

    if tokens:
        protections.append(f"Carries an anti-CSRF token field ({', '.join(tokens)}) — a cross-site page can't "
                          f"read its value. Forgeable only if the server doesn't actually validate it.")
    else:
        weaknesses.append("No anti-CSRF token field in the body.")

    if guards:
        protections.append(f"Sends a guard header a form can't set ({', '.join(guards)}). If the server "
                          f"requires it, an HTML-form forgery is blocked (a credentialed fetch needs permissive CORS).")
    else:
        weaknesses.append("No custom guard header (e.g. X-Requested-With / X-CSRF-Token) on the request.")

    if not producible:
        protections.append(f"Content-Type {body_kind(ct)!r} can't be produced by a plain HTML form (no CORS-"
                          f"preflight-free enctype). Needs fetch + a permissive CORS policy, or a route that "
                          f"also accepts urlencoded.")
    else:
        weaknesses.append(f"Content-Type is form-producible ({_form_enctype(ct)}) — an HTML form can send it cross-site.")

    if samesite_blocks(samesite):
        protections.append(f"Session cookie is SameSite={samesite} — it won't ride along on a cross-site POST, "
                          f"so a classic unrelated-origin CSRF fails.")
    elif samesite:
        weaknesses.append(f"Session cookie is SameSite={samesite} — does not block cross-site sending.")

    return {
        "protections": protections,
        "weaknesses": weaknesses,
        "token_params": tokens,
        "guard_headers": guards,
        "producible": producible,
        "params": params,
    }


def verdict(request: dict) -> dict:
    """Overall CSRF verdict for ``request``: ``{"forgeable", "severity", "label", "reason", "assessment"}``.

    ``forgeable`` is ``True`` only when *no* hard defense (token, required guard header, SameSite cookie) is
    present on a state-changing request. A non-form-producible content-type downgrades to a conditional
    ("fetch-only") verdict rather than a clean confirmation, because it depends on the server's CORS policy."""
    a = assess(request)
    method = (request.get("method") or "POST").upper()
    hard = bool(a["token_params"]) or bool(a["guard_headers"]) or samesite_blocks(request.get("samesite") or "")

    if not is_state_changing(method):
        return {"forgeable": False, "severity": "info", "label": "not a state-changing request",
                "reason": f"{method} is a safe method; capture the actual write request to test CSRF.",
                "assessment": a}
    if hard:
        return {"forgeable": False, "severity": "info", "label": "appears CSRF-protected",
                "reason": "A defense is present: " + "; ".join(a["protections"]),
                "assessment": a}
    if not a["producible"]:
        return {"forgeable": True, "severity": "medium", "label": "forgeable via fetch (CORS-dependent)",
                "reason": "No token / guard header / SameSite defense, but the content-type needs a credentialed "
                          "fetch — confirm the endpoint's CORS policy (or that it also accepts urlencoded).",
                "assessment": a}
    return {"forgeable": True, "severity": "high", "label": "CSRF forgeable — no anti-CSRF defense",
            "reason": "State-changing, form-producible, and carries no token, guard header, or SameSite cookie: "
                      "a cross-site page can reproduce it against a logged-in victim.",
            "assessment": a}


# --------------------------------------------------------------------------- PoC builders
def build_form_poc(url: str, params: list[tuple[str, str]], method: str = "POST",
                   content_type: str = "", auto_submit: bool = True) -> str:
    """A self-contained auto-submitting HTML form that reproduces the write request cross-site.

    Every parameter becomes a hidden input (values HTML-escaped). On load the form submits itself, so opening
    the page while logged in to the target fires the action. ``method`` and the form ``enctype`` match the
    captured request. Non-``POST`` write methods (PUT/PATCH/DELETE) can't be expressed by a form's ``method``
    attribute — the panel uses ``build_fetch_poc`` for those; here they fall back to POST with a note."""
    m = (method or "POST").upper()
    enctype = _form_enctype(content_type)
    form_method = "POST" if m not in ("GET", "POST") else m
    inputs = "\n".join(
        f'    <input type="hidden" name="{html.escape(str(n), quote=True)}" '
        f'value="{html.escape(str(v), quote=True)}">'
        for n, v in params
    )
    submit = "  <script>document.forms[0].submit();</script>\n" if auto_submit else ""
    note = ""
    if m not in ("GET", "POST"):
        note = (f"  <!-- Original method was {m}; an HTML form can only POST. Use the fetch PoC to preserve "
                f"the method, or confirm the server honours a _method={m} override field. -->\n")
    return (
        "<!doctype html>\n<html>\n<head><meta charset=\"utf-8\"><title>CSRF PoC</title></head>\n"
        "<body>\n"
        "  <!-- Wyrm CSRF proof-of-concept. Open while authenticated to the target. -->\n"
        f"{note}"
        f'  <form action="{html.escape(url, quote=True)}" method="{form_method}" enctype="{enctype}">\n'
        f"{inputs}\n"
        "  </form>\n"
        f"{submit}"
        "</body>\n</html>\n"
    )


def build_fetch_poc(url: str, body: str, content_type: str = "application/json",
                    method: str = "POST") -> str:
    """A credentialed ``fetch`` PoC that preserves the exact method and body (for JSON / PUT / PATCH / DELETE).

    Uses ``credentials:'include'`` so the victim's cookies ride along. Works only if the target's CORS policy
    permits the attacker origin (or treats the request as a no-cors simple request) — the generated page says
    so. The body is embedded as a JS string literal, JSON-escaped."""
    m = (method or "POST").upper()
    ct = content_type or "application/json"
    body_lit = json.dumps(body or "")
    return (
        "<!doctype html>\n<html>\n<head><meta charset=\"utf-8\"><title>CSRF PoC (fetch)</title></head>\n"
        "<body>\n"
        "  <!-- Wyrm CSRF proof-of-concept (fetch). Open while authenticated to the target. -->\n"
        "  <!-- Fires only if the target's CORS policy allows this origin to send a credentialed request. -->\n"
        "  <script>\n"
        f"    fetch({json.dumps(url)}, {{\n"
        f"      method: {json.dumps(m)},\n"
        "      credentials: 'include',\n"
        f"      headers: {{'Content-Type': {json.dumps(ct)}}},\n"
        f"      body: {body_lit}\n"
        "    }});\n"
        "  </script>\n"
        "</body>\n</html>\n"
    )


def build_poc(request: dict, auto_submit: bool = True) -> dict:
    """Pick and build the right PoC for ``request``: ``{"technique", "html", "note"}``.

    A form-producible body → auto-submitting form (``technique: "html-form"``); a JSON body or a
    non-POST write method → credentialed fetch (``technique: "fetch"``). The ``note`` carries the caveat the
    chosen technique depends on (e.g. CORS for fetch)."""
    method = (request.get("method") or "POST").upper()
    ct = request.get("content_type") or request.get("contentType") or ""
    body = request.get("body") or ""
    url = request.get("url") or ""
    params = parse_params(body, ct)

    use_fetch = body_kind(ct) == "json" or method in ("PUT", "PATCH", "DELETE")
    if use_fetch and body_kind(ct) != "urlencoded":
        html_doc = build_fetch_poc(url, body, ct or "application/json", method)
        note = ("Credentialed fetch PoC — fires only if the target's CORS policy permits this origin. "
                "If the route also accepts urlencoded, try the form variant for a CORS-independent proof.")
        return {"technique": "fetch", "html": html_doc, "note": note}

    html_doc = build_form_poc(url, params, method, ct, auto_submit=auto_submit)
    note = "Auto-submitting HTML form — opens, submits itself, and fires the action with the victim's cookies."
    if method in ("PUT", "PATCH", "DELETE"):
        note += f" (Original method {method} downgraded to POST; prefer the fetch PoC to preserve it.)"
    return {"technique": "html-form", "html": html_doc, "note": note}
