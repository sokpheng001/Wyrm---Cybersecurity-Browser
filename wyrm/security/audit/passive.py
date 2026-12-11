#------------------------------------------------------------------------------
# Wyrm — wyrm/security/audit/passive.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Passive checks on a single response (no extra requests): missing security headers, weak cookie flags,
version/technology disclosure and verbose errors. Safe to run on any response the proxy already captured."""
from __future__ import annotations

import base64
import itertools
import json
import re

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")

# Hosts commonly allow-listed in a CSP that nonetheless let an attacker run script despite the allow-list,
# because they serve JSONP callbacks or framework libraries (AngularJS, etc.) usable as script gadgets. This is
# the well-known "CSP is bypassable" class (Google CSP Evaluator parity). Using a nonce + 'strict-dynamic'
# instead of a host allow-list avoids it. Kept short and high-confidence on purpose.
_CSP_GADGET_HOSTS = (
    "ajax.googleapis.com", "www.google.com", "apis.google.com", "www.googleapis.com",
    "www.googletagmanager.com", "www.google-analytics.com", "accounts.google.com", "translate.google.com",
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "cdn.ampproject.org",
    "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com",
)


def _csp_host(src: str) -> str:
    """Normalise one CSP source expression to a bare host, or '' for keywords / schemes / nonces / hashes."""
    s = src.strip().strip("'")
    if not s or s.startswith(("nonce-", "sha256-", "sha384-", "sha512-")):
        return ""
    if s in ("self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic", "unsafe-hashes", "report-sample"):
        return ""
    s = re.sub(r"^[a-z]+:", "", s)   # strip a scheme (https:/http:/data:)
    s = s.lstrip("/")                # //host
    s = s.split("/", 1)[0]           # drop any path
    s = s.split(":", 1)[0]           # drop any port
    return s.lower()


def _csp_host_is_gadget(host: str) -> bool:
    """True if `host` (an allow-listed CSP host, possibly a '*.' wildcard) covers a known gadget host."""
    for g in _CSP_GADGET_HOSTS:
        if host == g:
            return True
        if host.startswith("*."):
            dom = host[2:]
            if g == dom or g.endswith("." + dom):
                return True
    return False

# Interactive debuggers / framework debug pages that leak source, config or even allow code execution.
_DEBUG_SIG = [
    ("Werkzeug interactive debugger exposed", "high",
     re.compile(r"Werkzeug Debugger|werkzeug\.debug|__traceback_hide__|The debugger caught an exception")),
    ("Django debug page (DEBUG=True)", "high",
     re.compile(r"you have\s+DEBUG\s*=\s*True|<div[^>]*id=\"?traceback|Django Version:", re.I)),
    ("Rails detailed exception page", "high", re.compile(r"Action Controller: Exception caught|rails\.png")),
    ("phpinfo() output exposed", "medium",
     re.compile(r"<title>phpinfo\(\)</title>|>phpinfo\(\)<|PHP Version\s*</td>|HTTP Request Headers.*PHP Credits", re.S)),
]

# an auto-generated directory index (Apache/Nginx/IIS/Python http.server) — leaks the file tree
_DIRLIST = re.compile(r"<title>Index of /|<h1>Index of /|Directory listing for /|\[To Parent Directory\]", re.I)

# error pages of unclaimed/parked cloud services — a strong hint of a dangling CNAME (subdomain takeover)
_TAKEOVER = re.compile("|".join([
    r"NoSuchBucket", r"The specified bucket does not exist", r"<Code>NoSuchBucket</Code>",
    r"There isn't a GitHub Pages site here", r"Fastly error: unknown domain",
    r"\bHeroku \| No such app\b", r"herokucdn\.com/error-pages/no-such-app",
    r"The request could not be satisfied.*Bad request\.?\s*</", r"\bNoSuchKey\b",
    r"Repository not found\s*·?\s*GitHub", r"Sorry, this shop is currently unavailable",
    r"project not found.*surge\.sh|Trying to access your account\?.*Tilda",
    r"Do you want to register \*?\.wordpress\.com", r"<title>404 Blog is not found</title>",
    r"Domain uses DO name ?servers with no records in DigitalOcean",
]), re.I)


def _b64url_json(seg: str):
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg.encode("ascii")))

_ERROR_SIG = re.compile(r"Traceback \(most recent call last\)|Fatal error:|Exception in thread|<b>Warning</b>:|"
                        r"ORA-\d{5}|\.java:\d+\)|org\.apache\.|System\.Web\.|Microsoft \.NET Framework", re.I)

# High-signal DB error strings: they disclose backend details and usually mark a SQL injection point. Specific
# enough that they don't appear in ordinary page text.
_SQL_ERRORS = re.compile(
    r"You have an error in your SQL syntax|supplied argument is not a valid MySQL|mysql_fetch_\w+\(|"
    r"valid MySQL result|MySqlException|Unclosed quotation mark after the character string|"
    r"Microsoft OLE DB Provider for SQL Server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException|"
    r"PostgreSQL.{0,20}ERROR|PG::\w+Error|pg_query\(\)|pg_exec\(\)|"
    r"SQLite3?::|sqlite3\.OperationalError|SQLITE_ERROR|SQLSTATE\[", re.I)

# Query-string parameters that carry sensitive data in a URL — they leak via Referer, history and logs.
_URL_SECRET_PARAM = re.compile(
    r"[?&](password|passwd|pwd|secret|api[_-]?key|apikey|access_token|auth_token|"
    r"sessionid|session_id|jsessionid|phpsessid)=[^&\s\"'<>]", re.I)

# Strict RFC1918 / link-local IPv4, octet-validated (0-255) and boundary-guarded so version strings like
# "10.0.19041.1" or "192.168.1.300" don't match. Matching these in a response discloses internal network layout.
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

# Physical filesystem paths leaked in a response (usually via errors) — reveal OS and install layout. Scoped to
# web-root / user dirs so ordinary content (and web URLs) don't match.
_FS_PATH = re.compile(
    r"""[A-Za-z]:\\(?:inetpub\\wwwroot|xampp\\htdocs|wwwroot|htdocs|www)\\[^\s"'<>|]{1,80}"""
    r"""|/(?:var/www|usr/local/apache2/htdocs|home/[a-z_][\w-]{0,30}/public_html)/[^\s"'<>|)]{1,80}""")
_PRIVATE_IP = re.compile(
    r"(?<![\d.])(?:10\.{O}\.{O}\.{O}|192\.168\.{O}\.{O}|172\.(?:1[6-9]|2\d|3[01])\.{O}\.{O}|169\.254\.{O}\.{O})(?![\d.])"
    .format(O=_OCTET))

# Framework/CMS headers that disclose the technology (and often its exact version). Keys are lower-cased to match
# the normalised header dict; values are the canonical display name shown in the finding.
_TECH_HEADERS = {
    "x-aspnet-version": "X-AspNet-Version",
    "x-aspnetmvc-version": "X-AspNetMvc-Version",
    "x-generator": "X-Generator",
    "x-drupal-dynamic-cache": "X-Drupal-Dynamic-Cache",
    "x-powered-cms": "X-Powered-CMS",
}

# Modern front-end stack fingerprints — JS meta-frameworks + the SPA libraries they build on. Each entry is
# (display name, header regex or None, body regex). Kept to high-signal structural markers (runtime globals,
# build-asset paths, framework-specific DOM ids/attributes) so a page that merely mentions a framework in prose
# doesn't match. Recon value: it tells the tester what they're testing and which framework checks apply (e.g.
# Next.js -> the CVE-2025-29927 middleware-bypass active check).
_FW_SIGS = [
    ("Next.js", re.compile(r"next\.js", re.I),
     re.compile(r'__NEXT_DATA__|/_next/static/|id=["\']?__next["\']?')),
    ("Nuxt", re.compile(r"\bnuxt\b", re.I),
     re.compile(r'window\.__NUXT__|/_nuxt/|id=["\']?__nuxt["\']?')),
    ("SvelteKit", None, re.compile(r'/_app/immutable/|data-sveltekit|__sveltekit_')),
    ("Remix", None, re.compile(r'window\.__remix(?:Context|Manifest|RouteModules)\b')),
    ("Gatsby", None, re.compile(r'id=["\']?___gatsby["\']?|/page-data/|window\.___chunkMapping')),
    ("Astro", None, re.compile(r'<astro-island\b|data-astro-cid')),
    ("React", None,
     re.compile(r'data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom(?:\.\w+)*\.min\.js|/react@\d')),
    ("Vue.js", None,
     re.compile(r'__VUE__|__VUE_DEVTOOLS_GLOBAL_HOOK__|/vue@\d|\bdata-v-[0-9a-f]{8}\b')),
    ("Angular", None, re.compile(r'ng-version=["\'][\d.]+["\']|<app-root\b|\b_nghost-|\b_ngcontent-')),
    ("Svelte", None, re.compile(r'class=["\'][^"\']*\bsvelte-[0-9a-z]{6}\b')),
]
# meta-frameworks imply the base library they're built on, so we don't also report React/Vue for them
_META_FRAMEWORKS = {"Next.js", "Nuxt", "SvelteKit", "Remix", "Gatsby", "Astro"}


def _fingerprint_stack(H: dict, text: str) -> dict:
    """Detect modern JS meta-frameworks / SPA libraries from a response, plus a couple of concrete security signals
    (the exact Angular version, and Next.js running in development mode)."""
    hdr = " ".join(str(v) for v in H.values())
    body = text[:300000]
    hits = {}
    for name, hre, bre in _FW_SIGS:
        if hre and hre.search(hdr):
            hits[name] = "response headers"
        elif bre and bre.search(body):
            hits[name] = "page markup"
    if _META_FRAMEWORKS & set(hits):   # a meta-framework is present -> don't double-report its base library
        hits.pop("React", None)
        hits.pop("Vue.js", None)
    out = {"found": list(hits), "why": "; ".join(f"{n} ({s})" for n, s in hits.items())}
    m = re.search(r'ng-version=["\']([\d.]+)["\']', body)
    if m:
        out["ng_version"] = m.group(1)
    if "Next.js" in hits and (
            re.search(r'/_next/static/development/|"buildId"\s*:\s*"development"', body)
            or any("development" in str(v).lower() for k, v in H.items() if str(k).startswith("x-nextjs"))):
        out["next_dev"] = True
    return out


# High-signal secret/credential patterns that should never appear in a response body. Kept specific to keep
# false positives low; evidence is always redacted so the finding itself doesn't store the full secret.
def _redact(s: str) -> str:
    """Show just enough to recognise a secret without storing it in full."""
    s = s.strip()
    return (s[:4] + "…(" + str(len(s)) + " chars)") if len(s) > 8 else "(redacted)"


# AI/LLM integration signatures (OWASP Top 10 for LLMs). High-signal structural markers only, so merely mentioning
# "openai" in page text doesn't trigger: an LLM API response shape, or client-side calls to a provider endpoint.
_LLM_BODY = re.compile(
    r'"object"\s*:\s*"(?:chat\.completion|text_completion)'
    r'|"model"\s*:\s*"(?:gpt-|o[134][.-]|claude-|gemini-|mistral-|llama-|command-)'
    r'|"(?:finish_reason|stop_reason)"\s*:'
    r'|"choices"\s*:\s*\[\s*\{\s*"(?:message|delta|text)"', re.I)
_LLM_ENDPOINT = re.compile(
    r"api\.openai\.com/v1|api\.anthropic\.com/v1|generativelanguage\.googleapis\.com"
    r"|bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com|/v1/chat/completions", re.I)

# Backend-as-a-Service misconfig surface — a trending leak class. Firebase RTDB and Supabase ship their URL to the
# client, so flagging it is recon (go test the access rules), while an S3/GCS bucket LISTING is a real exposure.
_FIREBASE = re.compile(r"https://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)", re.I)
_SUPABASE = re.compile(r"https://[a-z0-9]{8,}\.supabase\.co", re.I)
_BUCKET_LISTING = re.compile(r"<ListBucketResult\b", re.I)

# OAuth/OIDC authorization-request weaknesses, detected on the landed authorize URL (precise, low false positive).
_OAUTH_AUTHZ = re.compile(r"[?&]response_type=([^&\s\"'<>]+)", re.I)

# GraphQL response shape — the error "locations" {line,column} form and __typename are GraphQL-specific, so this
# won't fire on an ordinary JSON API that merely has a "data" field.
_GRAPHQL_BODY = re.compile(r'"locations"\s*:\s*\[\s*\{\s*"line"\s*:|"__typename"\s*:', re.I)
# A served GraphQL *introspection* result — the schema was fully disclosed. Both markers together are specific to
# an introspection response (the standard query returns __schema with a queryType), so this won't fire on ordinary
# GraphQL data responses.
_GRAPHQL_INTROSPECTION = re.compile(r'"__schema"\s*:', re.I)

# Insecure-deserialization markers — a serialized object blob round-tripped through the client (cookie, hidden
# field, URL param, response body) is an RCE-class attack surface if the server deserializes it from attacker
# input. Each signature is specific to one platform's wire format, so these won't fire on ordinary data.
_DESER_SIGS = (
    ("Java serialized object", re.compile(r'(?<![A-Za-z0-9+/])rO0AB[A-Za-z0-9+/]{6,}={0,2}')),  # base64 of AC ED 00 05
    ("Java serialized object", re.compile(r'(?<![0-9A-Fa-f])aced0005[0-9A-Fa-f]{8,}')),           # raw hex stream
    ("PHP serialized object",  re.compile(r'O:\d{1,3}:"[A-Za-z_\\][\w\\]{0,64}":\d+:\{')),         # O:8:"stdClass":1:{
    (".NET BinaryFormatter payload", re.compile(r'AAEAAAD/////[A-Za-z0-9+/]{16,}')),              # base64 BinaryFormatter header
)

# API documentation / schema served to the browser — an OpenAPI/Swagger JSON doc, or a Swagger-UI / ReDoc /
# GraphQL-Playground / Spring-Actuator page. High-signal markers to avoid firing on ordinary pages.
_APIDOC = re.compile(
    r'"(?:openapi|swagger)"\s*:\s*"\d|swagger-ui|SwaggerUIBundle|\bredoc\b|ReDoc|graphql-playground'
    r'|GraphQLPlayground|"_links"\s*:\s*\{[^}]*"(?:self|health|env|beans)"', re.I)

# MCP (Model Context Protocol) server — a JSON-RPC 2.0 body carrying MCP methods/fields, or the conventional /mcp
# path. These AI-agent endpoints expose tool/resource calls; the markers below are MCP-specific to keep FPs low.
_MCP_JSONRPC = re.compile(r'"jsonrpc"\s*:\s*"2\.0"', re.I)
_MCP_MARKER = re.compile(
    r'"(?:tools/list|tools/call|resources/list|resources/read|prompts/list|serverInfo|protocolVersion)"'
    r'|"method"\s*:\s*"initialize"', re.I)

# Subresource Integrity (SRI) — third-party <script>/<link rel=stylesheet> loaded from another host without an
# integrity= hash. A CDN or dependency compromise then runs attacker code on the page (supply-chain risk).
_SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.I)
_LINK_TAG = re.compile(r"<link\b[^>]*>", re.I)
_SRC_ATTR = re.compile(r"\bsrc\s*=\s*[\"']?(https?://[^\s\"'>]+)", re.I)
_HREF_ATTR = re.compile(r"\bhref\s*=\s*[\"']?(https?://[^\s\"'>]+)", re.I)
_ABS_HOST = re.compile(r"https?://([^/:\s\"'>]+)", re.I)
# <input …> scanning without ReDoS: _input_tags() cuts the tags out in linear time and these simple patterns run
# on one tag at a time. `\s*(?:['"]\s*)?` is the unambiguous form of `\s*['"]?\s*` (same matches).
_INPUT_OPEN = re.compile(r"<input\b", re.I)
_PW_TYPE = re.compile(r"type\s*=\s*(?:['\"]\s*)?password", re.I)
_AUTOCOMPLETE_OFF = re.compile(r"\bautocomplete\s*=\s*(?:['\"]\s*)?(?:off|new-password)\b", re.I)
_FORM_POST = re.compile(r"method\s*=\s*(?:['\"]\s*)?post", re.I)


def _input_tags(text: str):
    """Yield (tag, closed) for each `<input …` tag: the text from '<input' up to and including the next '>'
    (closed=True), or to the end of the text when there is no '>' (closed=False). Every '<input' before the same
    '>' shares that tag's end, so only the first is yielded — it contains the later ones — which matches what the
    old `<input\b[^>]*…` regexes could see while scanning each character only once."""
    pos = 0
    while m := _INPUT_OPEN.search(text, pos):
        end = text.find(">", m.end())
        if end == -1:
            yield text[m.start():], False
            return
        yield text[m.start():end + 1], True
        pos = end + 1


def _has_password_input(text: str) -> bool:
    return any(_PW_TYPE.search(tag) for tag, _closed in _input_tags(text))

# Brand-prefixed card patterns (Visa/Mastercard/Amex/Discover) keep false positives low; Luhn confirms.
_CC_RE = re.compile(r"(?<!\d)(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})(?!\d)")
# Insecure (unencrypted) WebSocket URL referenced by the page/JS — ws:// has no TLS and is mixed content on HTTPS.
_WS_INSECURE = re.compile(r"\bws://[^\s'\"<>()]+", re.I)
# Prometheus exposition format — the "# HELP name" / "# TYPE name" comment lines are distinctive, so this won't
# fire on ordinary text. An exposed /metrics leaks internal routes, build versions and traffic volumes.
_PROMETHEUS = re.compile(r"(?m)^# HELP \w+ |^# TYPE \w+ (?:counter|gauge|histogram|summary|untyped)\b")

# A session token / credential written to localStorage or sessionStorage — any XSS on the origin can read it back.
_WEBSTORE_SECRET = re.compile(
    r"(?:local|session)Storage\s*\.\s*setItem\s*\(\s*['\"][^'\"]*"
    r"(token|jwt|auth|secret|session|api[_-]?key|password|credential)", re.I)


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num]
    checksum = sum(digits[-1::-2]) + sum(sum(divmod(d * 2, 10)) for d in digits[-2::-2])
    return checksum % 10 == 0


def _mask_pan(pan: str) -> str:
    return pan[:6] + "*" * (len(pan) - 10) + pan[-4:] if len(pan) >= 10 else "****"


def check_response(url: str, resp: dict) -> list[dict]:
    out = []
    H = resp.get("headers", {})     # lower-cased keys
    status = resp.get("status")
    text = resp.get("text", "") or ""
    https = url.lower().startswith("https://")
    ct = str(H.get("content-type", "")).lower()
    html = "text/html" in ct
    csp = str(H.get("content-security-policy", ""))

    def add(title, sev, ev):
        out.append({"check": "passive", "title": title, "severity": sev, "confidence": "certain",
                    "loc": "response", "param": "", "payload": "", "evidence": ev, "status": status, "url": url})

    from .. import severity as _sev   # QA-M1: shared default severities so all tools agree
    if html and not csp and H.get("content-security-policy-report-only"):
        add("CSP in report-only mode (not enforced)", _sev.default("csp-report-only"),
            "Only Content-Security-Policy-Report-Only is set — it reports violations but blocks nothing. Deploy an "
            "enforcing Content-Security-Policy header.")
    elif html and not csp:
        add("Missing Content-Security-Policy", _sev.default("missing-csp"),
            "No CSP header — the page has no built-in XSS/clickjacking defence.")
    if html and csp:   # an enforced CSP exists — check its script policy for common weaknesses
        _d = {}
        for _part in csp.split(";"):
            _toks = _part.split()
            if _toks:
                _d[_toks[0].lower()] = [t.lower() for t in _toks[1:]]
        _src = _d.get("script-src", _d.get("default-src", []))
        _nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in _src)
        _weak = []
        if "'unsafe-inline'" in _src and not _nonce_or_hash:
            _weak.append("script-src allows 'unsafe-inline' with no nonce/hash — inline scripts run, so XSS is "
                         "largely undefended")
        if "'unsafe-eval'" in _src:
            _weak.append("script-src allows 'unsafe-eval'")
        if any(w in _src for w in ("*", "http:", "https:", "data:")):
            _weak.append("script-src uses a wildcard/scheme source (* / http: / https: / data:) — any host can "
                         "supply scripts")
        if _src and _weak:
            add("Weak Content-Security-Policy", _sev.default("weak-csp"),
                "The CSP is enforced but weak: " + "; ".join(_weak) + ".")
        # base-uri does NOT fall back to default-src, so a restrictive policy that omits it still lets an injected
        # <base> tag hijack relative script/resource URLs and bypass a nonce/host allow-list.
        if _src and "base-uri" not in _d:
            add("CSP missing base-uri restriction", _sev.default("csp-no-base-uri"),
                "The CSP restricts scripts but sets no base-uri directive. base-uri does not inherit from "
                "default-src, so an injected <base href> can redirect relative script/resource loads and defeat a "
                "nonce or host allow-list. Set base-uri 'none' (or 'self').")
        # Allow-listed JSONP/framework-gadget hosts defeat the policy — unless 'strict-dynamic' is set (which makes
        # host sources ignored in supporting browsers). The classic "CSP is bypassable" finding.
        if _src and "'strict-dynamic'" not in _src:
            _gadgets = sorted({h for s in _src for h in (_csp_host(s),) if h and _csp_host_is_gadget(h)})
            if _gadgets:
                add("CSP allow-lists a JSONP/framework-gadget host (bypassable)",
                    _sev.default("csp-bypassable-host"),
                    "script-src allow-lists " + ", ".join(_gadgets) + " — these hosts serve JSONP callbacks or "
                    "framework libraries (e.g. AngularJS) an attacker can abuse to run script despite the "
                    "allow-list. Prefer a nonce + 'strict-dynamic' over host allow-lists, and drop gadget-serving "
                    "CDNs.")
        # object-src: <object>/<embed> can load plugin or data: content that runs script. object-src falls back to
        # default-src, so the policy is only safe when one of them is 'none'.
        _obj = _d.get("object-src", _d.get("default-src", []))
        if "'none'" not in _obj:
            add("CSP missing object-src 'none'", _sev.default("csp-no-object-src"),
                "The CSP sets neither object-src 'none' nor a default-src 'none' to cover it, so <object>/<embed> "
                "can load plugin or data: content that executes script and bypasses the policy. Set "
                "object-src 'none'.")
    if html and "x-frame-options" not in H and "frame-ancestors" not in csp.lower():
        add("Missing clickjacking protection", _sev.default("missing-clickjacking"),
            "No X-Frame-Options and no CSP frame-ancestors.")
    if "x-content-type-options" not in H:
        add("Missing X-Content-Type-Options: nosniff", _sev.default("missing-nosniff"),
            "Responses can be MIME-sniffed by the browser.")
    if html and "referrer-policy" not in H:
        add("Missing Referrer-Policy", _sev.default("missing-referrer-policy"),
            "No Referrer-Policy header — full URLs (which may carry tokens/IDs) can leak to other sites via Referer.")
    elif "unsafe-url" in str(H.get("referrer-policy", "")).lower():
        add("Weak Referrer-Policy (unsafe-url)", _sev.default("weak-referrer-policy"),
            "Referrer-Policy: unsafe-url sends the full URL (path and query, which may carry tokens/IDs) in the "
            "Referer header to every destination, including cross-origin and downgraded (HTTPS→HTTP) requests.")
    if html and "permissions-policy" not in H and "feature-policy" not in H:
        add("Missing Permissions-Policy", _sev.default("missing-permissions-policy"),
            "No Permissions-Policy header — powerful features (camera, microphone, geolocation, …) aren't "
            "restricted for the page or its iframes.")
    if https and "strict-transport-security" not in H:
        add("Missing HSTS", _sev.default("missing-hsts"), "No Strict-Transport-Security header on an HTTPS response.")
    elif https:
        _hsts = str(H.get("strict-transport-security", ""))
        _m = re.search(r"max-age\s*=\s*(\d+)", _hsts, re.I)
        _age = int(_m.group(1)) if _m else 0
        if _age < 15552000:   # < 180 days is too short to reliably protect returning visitors
            add("Weak HSTS (short max-age)", _sev.default("weak-hsts"),
                f"Strict-Transport-Security max-age is {_age}s (< 180 days) — too short to reliably protect returning "
                "visitors. Use at least 15552000, ideally 31536000 with includeSubDomains.")
        elif "includesubdomains" not in _hsts.lower():
            add("HSTS without includeSubDomains", _sev.default("hsts-no-subdomains"),
                "Strict-Transport-Security has a strong max-age but no includeSubDomains — subdomains aren't covered, "
                "so a cleartext subdomain can still be MITM'd. Add includeSubDomains (and consider preload).")
    if html and "cross-origin-opener-policy" not in H:
        add("Missing Cross-Origin-Opener-Policy", _sev.default("missing-coop"),
            "No Cross-Origin-Opener-Policy header — the page shares its browsing-context group with cross-origin "
            "windows it opens or that open it, which weakens isolation against cross-window attacks (XS-Leaks). "
            "Set 'Cross-Origin-Opener-Policy: same-origin' on top-level documents.")
    # CORS headers already present in the response (passive — nothing is sent; the active check probes with an Origin).
    acao = str(H.get("access-control-allow-origin", "")).strip()
    acac = str(H.get("access-control-allow-credentials", "")).strip().lower() == "true"
    if acao.lower() == "null" and acac:
        add("Dangerous CORS: 'null' origin allowed with credentials", _sev.default("cors-null-credentialed"),
            "Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials: true — the 'null' origin "
            "(a sandboxed iframe, data:/file: document, or redirect) can read authenticated responses from this "
            "endpoint. Echo only a validated, explicitly allow-listed origin.")
    elif acao.lower() == "null":
        add("Weak CORS: 'null' origin allowed", _sev.default("cors-null"),
            "Access-Control-Allow-Origin: null is returned — the 'null' origin (sandboxed iframes, data: URLs, "
            "redirects) is granted cross-origin access. Don't allow it; validate against an allow-list instead.")
    elif acao == "*" and acac:
        add("CORS misconfiguration: wildcard origin with credentials", _sev.default("cors-wildcard-credentials"),
            "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true is a CORS "
            "misconfiguration — browsers reject this exact combination, but it shows the policy isn't restricting "
            "origins as intended; a server that computes the origin may reflect arbitrary ones elsewhere.")
    # A specific (reflected/dynamic) allowed origin without `Vary: Origin` lets a shared cache serve one origin's
    # CORS response to another — cache poisoning that can leak cross-origin reads.
    if acao and acao not in ("*",) and acao.lower() != "null" and "origin" not in str(H.get("vary", "")).lower():
        add("CORS allowed origin without Vary: Origin", _sev.default("cors-no-vary"),
            f"Access-Control-Allow-Origin is a specific origin ({acao[:120]}) but the response has no 'Vary: Origin'. "
            "If the origin is computed per-request, a shared cache/CDN may store one origin's CORS response and serve "
            "it to another. Add 'Vary: Origin' (and mark such responses uncacheable) when the ACAO is dynamic.")
    srv = str(H.get("server", ""))
    if re.search(r"\d\.\d", srv):
        add("Server version disclosure", _sev.default("server-version"), f"Server: {srv}")
    if H.get("x-powered-by"):
        add("Technology disclosure (X-Powered-By)", _sev.default("powered-by"), f"X-Powered-By: {H.get('x-powered-by')}")
    for _h, _disp in _TECH_HEADERS.items():   # other framework/CMS version-disclosure headers
        if H.get(_h):
            add(f"Technology disclosure ({_disp})", _sev.default("powered-by"), f"{_disp}: {H.get(_h)}")
    if H.get("x-debug-token-link") or H.get("x-debug-token"):
        add("Debug profiler exposed (Symfony)", _sev.default("debug-endpoint"),
            "A Symfony web debug toolbar/profiler token is exposed (X-Debug-Token[-Link]: "
            f"{H.get('x-debug-token-link') or H.get('x-debug-token')}) — the profiler leaks configuration, "
            "environment variables and database queries. Disable it (APP_ENV=prod / APP_DEBUG=0) in production.")
    hay = " ".join(str(v) for v in H.values()) + " " + text[:200000]   # headers + a bounded slice of the body
    ips = sorted(set(_PRIVATE_IP.findall(hay)))
    if ips:
        add("Private IP address disclosure", _sev.default("private-ip-disclosure"),
            "Internal/private IP address(es) exposed in the response: " + ", ".join(ips[:8]) +
            ("…" if len(ips) > 8 else "") + " — these reveal internal network layout to an attacker.")
    if html:   # <meta name="generator" content="WordPress 6.2"> and the like — CMS/framework version in the body
        for mt in re.finditer(r"<meta\b[^>]*>", text[:100000], re.I):
            tag = mt.group(0)
            if re.search(r"""name\s*=\s*["']generator["']""", tag, re.I):
                cm = re.search(r"""content\s*=\s*["']([^"']+)["']""", tag, re.I)
                if cm and re.search(r"\d", cm.group(1)):
                    add("CMS/generator version disclosure", _sev.default("powered-by"),
                        f"<meta name=generator>: {cm.group(1)[:100]}")
                break
    for c in (resp.get("set_cookie") or []):
        low = c.lower()
        name = c.split("=", 1)[0].strip()
        if https and "secure" not in low:
            add(f"Cookie without Secure flag: {name}", _sev.default("cookie-no-secure"), c[:120])
        if "httponly" not in low:
            add(f"Cookie without HttpOnly flag: {name}", _sev.default("cookie-no-httponly"), c[:120])
        if "samesite" not in low:   # no SameSite ⇒ sent on cross-site requests, so weaker CSRF defense
            add(f"Cookie without SameSite attribute: {name}", _sev.default("cookie-no-samesite"), c[:120])
        nlow = name.lower()
        attrs = [a.strip().lower() for a in c.split(";")[1:]]   # cookie attributes only (not the name=value), so a
        has_secure = "secure" in attrs                          # name like __Secure- doesn't fool the Secure check
        if any(re.fullmatch(r"samesite\s*=\s*none", a) for a in attrs) and not has_secure:
            add(f"Cookie SameSite=None without Secure: {name}", _sev.default("cookie-samesite-none-insecure"),
                "SameSite=None requires the Secure flag; without it modern browsers reject the cookie, and it would "
                f"otherwise be sent on all cross-site requests with no protection. Evidence: {c[:120]}")
        if nlow.startswith("__host-"):   # __Host- requires Secure, Path=/, and NO Domain attribute
            bad = [w for w, ok in (("missing Secure", has_secure),
                                   ("has a Domain attribute", not any(a.startswith("domain=") for a in attrs)),
                                   ("Path is not /", any(re.fullmatch(r"path\s*=\s*/", a) for a in attrs))) if not ok]
            if bad:
                add(f"Cookie __Host- prefix misuse: {name}", _sev.default("cookie-prefix"),
                    "A __Host- cookie must be Secure, have Path=/, and no Domain — otherwise browsers ignore the "
                    f"prefix's guarantees ({'; '.join(bad)}). Evidence: {c[:120]}")
        elif nlow.startswith("__secure-") and not has_secure:   # __Secure- requires the Secure flag
            add(f"Cookie __Secure- prefix misuse: {name}", _sev.default("cookie-prefix"),
                f"A __Secure- cookie must carry the Secure flag or browsers reject the prefix. Evidence: {c[:120]}")
    cookies = resp.get("set_cookie") or []
    for c in cookies:
        dm = re.search(r"(?i)\bdomain\s*=\s*\.?([^;,\s]+)", c)
        if not dm:
            continue
        dom = dm.group(1).lower().lstrip(".")
        labels = [p for p in dom.split(".") if p]
        # a registrable apex (two labels, e.g. example.com) scopes the cookie to every subdomain — too broad for a
        # session/auth cookie, which lets any (possibly attacker-controlled) subdomain read or set it.
        name = c.split("=", 1)[0].strip()
        sessiony_cookie = re.match(r"(?i)(sess|sid|auth|token|jwt|sso|remember|csrf|xsrf|login|id)", name)
        if sessiony_cookie and len(labels) <= 2 and not dom.replace(".", "").isdigit():
            add("Session cookie scoped to a broad parent domain", _sev.default("cookie-broad-domain"),
                f"Cookie '{name}' sets Domain={dm.group(1)} — it is shared with every subdomain of {dom}. A "
                "compromised or attacker-controlled subdomain can then read or overwrite it (session fixation / "
                "theft). Omit Domain so the cookie is host-only, or scope it to the exact host.")
            break
    cc = str(H.get("cache-control", "")).lower()
    sessiony = any(re.match(r"(?i)(sess|sid|auth|token|jwt|sso|remember|csrf|xsrf)", c.split("=", 1)[0].strip())
                   for c in cookies)
    if sessiony and "public" in cc and "no-store" not in cc and "private" not in cc:
        add("Cacheable response sets a session cookie", _sev.default("cacheable-sensitive"),
            "Cache-Control: public is returned together with a session cookie — a shared cache, CDN or proxy may "
            "store this authenticated response and serve it to other users. Use Cache-Control: no-store (or private) "
            "on authenticated responses.")
    paths = sorted(set(_FS_PATH.findall(text[:200000])))
    if paths:
        add("Server path disclosure", _sev.default("path-disclosure"),
            "Physical filesystem path(s) exposed in the response: " + ", ".join(p[:80] for p in paths[:5]) +
            " — these reveal the server OS and install layout, aiding further attacks (often leaked via errors).")
    if "javascript" in ct:
        sm = re.search(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)", text)
        if sm:
            ref = sm.group(1)
            where = "inline (data: URI)" if ref.startswith("data:") else ref[:120]
            add("Source map reference exposed", _sev.default("source-map"),
                f"The script references a source map (sourceMappingURL={where}) — a deployed .map file (or an inline "
                "data: map) exposes the original pre-minification source. Don't ship source maps to production.")
    sp = sorted({m.group(1).lower() for m in _URL_SECRET_PARAM.finditer(text)})
    if sp:
        add("Sensitive data in URL parameter", _sev.default("sensitive-url-param"),
            "URL(s) on this page carry sensitive data in query parameters (" + ", ".join(sp[:6]) + ") — these leak "
            "via Referer headers, browser history and server/proxy logs. Send such values in a POST body or header.")
    if _SQL_ERRORS.search(text):
        add("SQL error message disclosed", _sev.default("sql-error"),
            "The response contains a database error message — it discloses backend details and usually indicates a "
            "SQL injection point. Use parameterised queries and return generic error pages.")
    if _ERROR_SIG.search(text):
        add("Verbose error / stack trace", "low", "The response body contains a stack trace or verbose error.")
    if _DIRLIST.search(text):
        add("Directory listing enabled", "low",
            "The server returned an auto-generated directory index, exposing the file listing. Disable directory "
            "listing (e.g. Options -Indexes / autoindex off) and add an index file.")
    if _TAKEOVER.search(text):
        add("Possible subdomain takeover", "high",
            "The response looks like the error page of an unclaimed cloud service (S3/GitHub Pages/Heroku/Fastly/"
            "…). If this host points at that service via a dangling CNAME, an attacker may be able to claim it. "
            "Verify the DNS record and remove it or reclaim the resource.")
    for name, sev, rx in _DEBUG_SIG:
        if rx.search(text):
            add(name, sev, "An interactive debugger or framework debug page is exposed — it can leak source, "
                           "configuration and secrets (and some allow code execution). Disable debug mode in "
                           "production.")
            break
    for m in _JWT_RE.finditer(text):
        try:
            hdr = _b64url_json(m.group(0).split(".")[0])
            payload = _b64url_json(m.group(0).split(".")[1])
        except Exception:  # noqa: BLE001 - malformed / not actually a JWT; skip
            continue
        if str(hdr.get("alg", "")).lower() == "none":
            add("Unsigned JWT (alg:none) exposed", "high",
                "A JSON Web Token using alg=none (no signature) was found in the response — if the server accepts "
                "these, tokens can be forged.")
            break
        if isinstance(payload, dict) and "exp" not in payload:
            add("JWT without an expiry (exp) exposed", "low",
                f"A JWT (alg={hdr.get('alg')}) has no 'exp' claim — it never expires, so a leaked token stays "
                "valid indefinitely.")
            break
    if html:
        for form in re.findall(r"<form\b[^>]*>.*?</form>", text, re.I | re.S)[:40]:
            if not _FORM_POST.search(form):
                continue   # only state-changing (POST) forms matter for CSRF
            token = re.search(r"<input\b[^>]*\b(?:csrf|token|authenticity|nonce|__requestverification)[^>]*>", form, re.I)
            if not token:
                add("Form without anti-CSRF token", "low",
                    "A POST form has no hidden anti-CSRF token field — verify the endpoint is protected by a "
                    "CSRF token or SameSite cookies before relying on it.")
                break
    if html:
        for form in re.findall(r"<form\b[^>]*>.*?</form>", text, re.I | re.S)[:40]:
            am = re.search(r"<form\b[^>]*\baction\s*=\s*['\"]?(http://[^'\"\s>]+)", form, re.I)
            if not am:
                continue
            has_pw = _has_password_input(form)
            add("Form submits over plaintext HTTP", "high" if has_pw else "medium",
                f"A <form> posts to an http:// URL ({am.group(1)[:120]}) — submitted data"
                + (" including a password" if has_pw else "") + " is sent unencrypted and can be intercepted in "
                "transit. Use an https:// action.")
            break
    if html:
        for a in re.findall(r"<a\b[^>]*\btarget\s*=\s*['\"]?_blank[^>]*>", text, re.I)[:60]:
            if not re.search(r"\bhref\s*=\s*['\"]?https?://", a, re.I):
                continue   # only an external link can abuse window.opener
            if not re.search(r"\brel\s*=\s*['\"][^'\"]*\bno(?:opener|referrer)\b", a, re.I):
                add("Reverse tabnabbing (target=_blank without rel=noopener)", _sev.default("reverse-tabnabbing"),
                    "A link opens an external page with target=\"_blank\" but no rel=\"noopener\" — the opened page "
                    "can rewrite this tab via window.opener (phishing). Add rel=\"noopener noreferrer\". "
                    f"Evidence: {a[:120]}")
                break
    if html:
        pw_inputs = (tag for tag, closed in _input_tags(text) if closed and _PW_TYPE.search(tag))
        for inp in itertools.islice(pw_inputs, 20):
            if not _AUTOCOMPLETE_OFF.search(inp):
                add("Password field with autocomplete enabled", _sev.default("password-autocomplete"),
                    "A password input does not set autocomplete=\"off\"/\"new-password\", so the credential may be "
                    "cached by the browser (a risk on shared machines). Set an explicit autocomplete on sensitive "
                    f"fields. Evidence: {inp[:120]}")
                break
    if html:
        _blob = "\n".join(re.findall(r"<!--(.*?)-->", text, re.S)[:200])
        if _blob:
            from ..secrets import find_secrets
            _hits = find_secrets(_blob)
            if _hits:
                _names = ", ".join(sorted({h[0] for h in _hits}))[:120]
                add("Secret in HTML comment", "high",
                    f"HTML comment(s) contain what looks like a credential ({_names}). Comments are shipped to every "
                    "visitor — remove secrets from the source and rotate anything exposed.")
            else:
                _kw = re.search(r"(?i)\b(pass(?:wo?rd)?|api[_-]?key|secret|todo|fixme|hack|backdoor|"
                                r"do not (?:ship|commit|deploy)|internal[ -](?:only|url|api)|debug)\b", _blob)
                if _kw:
                    _ctx = _blob[max(0, _kw.start() - 30):_kw.start() + 40].strip().replace("\n", " ")
                    add("Sensitive developer comment in HTML", _sev.default("html-comment-sensitive"),
                        f"An HTML comment contains a sensitive developer note (…{_ctx}…). Comments are visible to "
                        "every visitor and can leak internal paths, known security gaps or credentials. Strip "
                        "comments from production HTML.")
    if (not https) and html and _has_password_input(text):
        add("Password field on a non-HTTPS page", "high",
            "A password input is served over plaintext HTTP — credentials entered here can be read or altered by "
            "anyone on the network path. Serve the page over HTTPS.")
    if https and html:
        active = re.findall(r"<(?:script|iframe|link|object|embed)\b[^>]*\b(?:src|href|data)\s*=\s*['\"]http://[^'\"]+",
                            text, re.I)
        if active:
            ex = re.search(r"http://[^'\"]+", active[0])  # NOSONAR - regex that detects insecure http:// resources
            add("Mixed content (active HTTP resource on an HTTPS page)", "medium",
                f"{len(active)} active resource(s) (script/iframe/…) loaded over http:// — "
                f"e.g. {ex.group(0)[:120] if ex else ''}. These can be tampered with in transit.")
    if _PROMETHEUS.search(text):
        add("Prometheus metrics endpoint exposed", _sev.default("metrics-exposed"),
            "The response is Prometheus exposition data (# HELP/# TYPE). An unauthenticated /metrics endpoint leaks "
            "internal route names, build/library versions, host counts and traffic volumes that aid reconnaissance. "
            "Restrict it to the monitoring network or require authentication.")
    _store = _WEBSTORE_SECRET.search(text)
    if _store:
        add("Sensitive token stored in Web Storage", _sev.default("websql-token-in-storage"),
            f"A credential/token is written to localStorage/sessionStorage (…{_store.group(0)[-80:]}…). Web Storage "
            "is readable by any JavaScript on the origin, so a single XSS can exfiltrate it — unlike an HttpOnly "
            "cookie. Keep session tokens in Secure, HttpOnly, SameSite cookies instead.")
    _ws = _WS_INSECURE.search(text)
    if _ws:
        add("Insecure WebSocket (ws://)", _sev.default("insecure-websocket"),
            f"The page references an unencrypted WebSocket ({_ws.group(0)[:120]}). ws:// has no TLS, so messages "
            "(including auth tokens) can be read or modified on the network path, and browsers block it as mixed "
            "content on an HTTPS page. Use wss:// and validate the Origin server-side.")
    for m in _CC_RE.finditer(text):
        pan = m.group(0)
        if _luhn(pan):
            add("Cardholder data (PAN) in response", "high",
                f"A Luhn-valid payment card number appears in the response: {_mask_pan(pan)} (PCI-DSS).")
            break   # one is enough to flag
    from .. import secrets as _secrets   # QA-H4: one shared detector, so all tools agree on names + severities
    seen_secrets = set()
    for name, matched, sev, _s, _e in _secrets.find_secrets(text):
        if name in seen_secrets:
            continue
        seen_secrets.add(name)
        hit = "" if name == "Private key block" else matched
        ev = f"{name} exposed in the response body" + (f": {_redact(hit)}" if hit else ".")
        add(f"Secret exposed: {name}", sev, ev)
    # AI/LLM integration surface (OWASP Top 10 for LLMs) — flag so the tester applies the AI/LLM payloads.
    _llm = ""
    if any(k.startswith(("openai-", "anthropic-", "x-amzn-bedrock")) for k in H):
        _llm = "LLM provider response headers"
    elif _LLM_BODY.search(text):
        _llm = "an LLM API response shape (model / choices / finish_reason)"
    elif _LLM_ENDPOINT.search(text):
        _llm = "client-side calls to an LLM API endpoint"
    if _llm:
        add("AI/LLM integration detected", _sev.default("llm-surface"),
            f"The response shows {_llm}. If user input reaches this model, test for prompt injection (LLM01), "
            "system-prompt leakage (LLM07) and insecure output handling (LLM02) — use the AI/LLM Intruder payloads.")
    # Backend-as-a-Service (BaaS) surface — a trending source of data leaks via misconfigured access rules.
    _fb = _FIREBASE.search(text)
    if _fb:
        add("Firebase backend detected", _sev.default("baas-firebase"),
            f"A Firebase Realtime Database URL is referenced ({_fb.group(0)}). Test its security rules — a common "
            f"misconfiguration leaves data world-readable: request {_fb.group(0)}/.json.")
    _sb = _SUPABASE.search(text)
    if _sb:
        add("Supabase backend detected", _sev.default("baas-supabase"),
            f"A Supabase project URL is referenced ({_sb.group(0)}). Review Row-Level Security — misconfigured RLS "
            "exposes table data through the public anon key.")
    if _BUCKET_LISTING.search(text):
        add("Open cloud storage bucket listing", _sev.default("open-bucket"),
            "The response is a public bucket listing (ListBucketResult) — the storage bucket allows anonymous "
            "listing, which usually means its objects are anonymously readable too.")
    # OAuth/OIDC authorization-request weaknesses on the landed authorize URL.
    _oauth = _OAUTH_AUTHZ.search(url)
    if _oauth and "client_id=" in url.lower():
        _low = url.lower()
        _rt = _oauth.group(1).lower()
        if "token" in _rt:
            add("OAuth implicit flow (response_type=token)", _sev.default("oauth-implicit"),
                "The authorization request uses response_type=token (implicit grant) — access tokens are returned "
                "in the URL fragment, where they leak via history and Referer. Use the authorization-code flow "
                "with PKCE.")
        if "state=" not in _low:
            add("OAuth authorization request without state", _sev.default("oauth-no-state"),
                "The authorization request has no 'state' parameter — it is open to login/OAuth CSRF. Send an "
                "unguessable state and verify it on the callback.")
        if _rt == "code" and "code_challenge=" not in _low:
            add("OAuth code flow without PKCE", _sev.default("oauth-no-pkce"),
                "The authorization-code request has no code_challenge (PKCE) — public clients should use PKCE to "
                "prevent authorization-code interception.")

    # Subresource Integrity — third-party scripts/styles pulled from another host with no integrity= hash.
    if html and text:
        _page_host = (_ABS_HOST.search(url).group(1).lower() if _ABS_HOST.search(url) else "")
        _no_sri = []
        for _m in _SCRIPT_TAG.finditer(text):
            _tag = _m.group(0)
            _s = _SRC_ATTR.search(_tag)
            if _s and "integrity" not in _tag.lower():
                _h = _ABS_HOST.search(_s.group(1))
                if _h and _h.group(1).lower() != _page_host:
                    _no_sri.append(_s.group(1))
        for _m in _LINK_TAG.finditer(text):
            _tag = _m.group(0)
            if "stylesheet" in _tag.lower() and "integrity" not in _tag.lower():
                _hh = _HREF_ATTR.search(_tag)
                if _hh:
                    _h = _ABS_HOST.search(_hh.group(1))
                    if _h and _h.group(1).lower() != _page_host:
                        _no_sri.append(_hh.group(1))
        if _no_sri:
            _shown = ", ".join(dict.fromkeys(_no_sri))[:300]
            add("Third-party resource without Subresource Integrity (SRI)", _sev.default("sri-missing"),
                f"{len(_no_sri)} cross-origin script/style resource(s) are loaded without an integrity= hash, e.g. "
                f"{_shown}. If the CDN or dependency is compromised, attacker code runs on this page. Add SRI "
                "(integrity + crossorigin) hashes, or self-host the assets.")

    # API documentation / schema exposure — OpenAPI/Swagger doc or an interactive API-docs UI reachable in-browser.
    _apath = url.lower().split("?", 1)[0].rstrip("/")
    if _APIDOC.search(text) or _apath.endswith(("/swagger-ui", "/swagger-ui.html", "/api-docs", "/openapi.json",
                                                "/swagger.json", "/actuator")):
        add("API documentation / schema exposed", _sev.default("api-docs-exposed"),
            "An OpenAPI/Swagger spec or an interactive API-docs/console page (Swagger UI, ReDoc, GraphQL Playground, "
            "Spring Actuator) is reachable in the browser. It maps the full API surface — every route, parameter and "
            "model — for an attacker. Restrict or authenticate docs/actuator endpoints in production.")

    # MCP (Model Context Protocol) server — JSON-RPC body with MCP methods/fields, or the /mcp path.
    _path = url.lower().split("?", 1)[0].rstrip("/")
    if _path.endswith("/mcp") or _path.endswith("/.well-known/mcp") or (
            _MCP_JSONRPC.search(text) and _MCP_MARKER.search(text)):
        add("MCP (Model Context Protocol) server endpoint detected", _sev.default("mcp-endpoint"),
            "An MCP/JSON-RPC AI-agent endpoint was observed. Verify it requires authentication, that tools cannot be "
            "listed/called unauthenticated, and test for excessive agency, SSRF/command exposure through tools, and "
            "prompt injection via tool/resource results (OWASP LLM08 Excessive Agency, LLM01 Prompt Injection).")

    # GraphQL endpoint — the /graphql path or a GraphQL-shaped response body. Flagged so the tester follows up on
    # introspection exposure, object/field-level authorization, argument injection, and query batching/alias abuse.
    if url.lower().rstrip("/").endswith("/graphql") or _GRAPHQL_BODY.search(text):
        add("GraphQL endpoint detected", _sev.default("graphql-endpoint"),
            "A GraphQL endpoint/response was observed. Test schema introspection (should be disabled in production), "
            "object- and field-level authorization, injection through arguments, and query batching/alias abuse that "
            "can defeat rate limits and brute-force protections.")
        # Stronger finding: the response actually carried a full introspection schema → introspection is enabled.
        if _GRAPHQL_INTROSPECTION.search(text) and '"queryType"' in text:
            add("GraphQL introspection enabled (schema disclosed)", _sev.default("graphql-introspection-exposed"),
                "The response contained a full GraphQL introspection result (__schema with a queryType), so "
                "introspection is enabled and the entire schema — every type, field and mutation — is exposed to "
                "anyone. Disable introspection in production so the API's attack surface isn't freely mapped.")

    # Known-vulnerable front-end JS libraries (retire.js-style) — only when a version is bound to the library.
    if text:
        from .. import jslibs
        for lib in jslibs.scan(text):
            add(f"Outdated/vulnerable JS library: {lib['library']} {lib['version']}",
                _sev.default("vulnerable-js-library"),
                f"{lib['note']} Observed {lib['library']} {lib['version']}; upgrade to {lib['fixed']} or later.")

    # Insecure deserialization — serialized object blobs in the URL, response body or cookies.
    deser_hay = url + "\n" + text + "\n" + "\n".join(str(c) for c in (resp.get("set_cookie") or []))
    seen_deser = set()
    for label, rx in _DESER_SIGS:
        if label in seen_deser:
            continue
        m = rx.search(deser_hay)
        if m:
            seen_deser.add(label)
            add(f"Insecure deserialization: {label} observed", _sev.default("insecure-deserialization"),
                f"A {label.lower()} was found in the response, a cookie or the URL ({m.group(0)[:48]}…). If the "
                "application deserializes this value when the client sends it back, a crafted object can lead to "
                "remote code execution. Don't deserialize untrusted input; use a safe, allow-listed data format "
                "and sign/encrypt any state that must round-trip through the client.")

    # Modern front-end stack fingerprint (JS meta-frameworks + SPA libraries) — recon that scopes which
    # framework-specific checks apply, plus two concrete leaks (exact Angular version, Next.js dev mode).
    _tech = _fingerprint_stack(H, text)
    if _tech["found"]:
        _nx = " Next.js is present — if it uses middleware for auth, test CVE-2025-29927 (middleware bypass)." \
            if "Next.js" in _tech["found"] else ""
        add("Technology stack fingerprinted", _sev.default("tech-stack"),
            "Detected front-end technology: " + ", ".join(_tech["found"]) + ". Signals: " + _tech["why"] + "."
            + _nx)
    if _tech.get("ng_version"):
        add("Angular version disclosed (ng-version)", _sev.default("powered-by"),
            f"The page exposes its exact Angular version via ng-version=\"{_tech['ng_version']}\", letting an "
            "attacker look up version-specific vulnerabilities. There's no need to ship the framework version to "
            "the client.")
    if _tech.get("next_dev"):
        add("Next.js running in development mode", _sev.default("framework-dev-mode"),
            "The app is served by the Next.js development server (dev-only assets / buildId=development were "
            "observed). Dev mode ships unminified source and React error overlays that leak stack traces and file "
            "paths, and it isn't hardened for production. Deploy a production build (next build && next start).")
    return out
