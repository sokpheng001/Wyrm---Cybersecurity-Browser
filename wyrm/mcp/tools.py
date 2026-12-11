#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/tools.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""The tools Wyrm offers an AI over MCP. No Qt here: browser access goes through `srv.host` (QtHost / FakeHost).

Privacy rule for read tools: data about a host is only returned when that host is in the active engagement's
scope. Personal browsing (no engagement) is never exposed to the AI."""
from __future__ import annotations

import base64
import itertools
import re
import threading
import time
import uuid
from urllib.parse import parse_qsl, urlsplit

from .protocol import Tool, ToolError

BODY_DEFAULT, BODY_MAX = 4000, 60000
SEVERITIES = ["critical", "high", "medium", "low", "info"]
AI_PREFIX = "[AI draft] "
_ID_PARAM = re.compile(r"(?i)(^|_|-)(id|uid|user|account|acct|order|invoice|doc|file|key|ref|no|num)(_?id)?$")
_URL_PARAM = re.compile(r"(?i)(url|uri|redirect|next|return|continue|dest|target|callback|goto|link|path|file)")


def _s(desc, **kw):
    return dict({"type": "string", "description": desc}, **kw)


def _i(desc, **kw):
    return dict({"type": "integer", "description": desc}, **kw)


def _schema(props: dict | None = None, required: list | None = None) -> dict:
    return {"type": "object", "properties": props or {}, "required": required or [], "additionalProperties": False}


def _text(b) -> str:
    if isinstance(b, (bytes, bytearray)):
        return bytes(b).decode("utf-8", "replace")
    return str(b or "")


def _cut(s: str, n: int) -> str:
    n = max(200, min(int(n or BODY_DEFAULT), BODY_MAX))
    return s if len(s) <= n else s[:n] + f"\n…[truncated, {len(s) - n} more chars; raise max_body to see more]"


def _hdrs(h) -> list[list[str]]:
    items = h.items() if isinstance(h, dict) else (h or [])
    return [[str(k), str(v)] for k, v in items]


def _hget(h, name: str) -> str:
    for k, v in (h.items() if isinstance(h, dict) else (h or [])):
        if str(k).lower() == name:
            return str(v)
    return ""


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _require_url(url: str) -> str:
    if not re.match(r"(?i)^https?://", url or ""):
        raise ToolError("url must be an absolute http(s):// URL")
    return url


# ====================================================================== flow helpers
def flow_tags(fl: dict) -> list[str]:
    """Why a captured request might be worth a tester's attention (cheap heuristics, no traffic)."""
    tags = []
    url, method = fl.get("url", ""), fl.get("method", "GET")
    q = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    body = _text(fl.get("req_body", b""))
    resp = _text(fl.get("resp_body", b""))[:200000]
    ctype = _hget(fl.get("req_headers"), "content-type").lower()
    names = [k for k, _ in q]
    if q or body:
        tags.append("params")
    if any(_ID_PARAM.search(n) for n in names) or re.search(r"/\d{1,12}(/|$)|/[0-9a-f-]{32,36}(/|$)",
                                                             urlsplit(url).path):
        tags.append("object-id (IDOR?)")
    if any(_URL_PARAM.search(n) for n in names):
        tags.append("url/redirect param")
    if _hget(fl.get("req_headers"), "authorization"):
        tags.append("auth header")
    if _hget(fl.get("resp_headers"), "set-cookie"):
        tags.append("sets cookie")
    st = int(fl.get("status") or 0)
    if 300 <= st < 400:
        tags.append("redirect")
    if st >= 500:
        tags.append("server error")
    if st in (401, 403):
        tags.append("access denied")
    if "multipart/form-data" in ctype:
        tags.append("file upload")
    if method not in ("GET", "HEAD", "OPTIONS"):
        tags.append("state-changing method")
    if "graphql" in url.lower():
        tags.append("graphql")
    vals = [v for _k, v in q if len(v) >= 4] + re.findall(r"=([^&\s]{4,64})", body)[:20]
    if resp and any(v in resp for v in vals[:30]):
        tags.append("reflects input")
    if re.search(r"(?i)(stack trace|traceback|exception|sql syntax|ORA-\d|SQLSTATE|warning: )", resp[:50000]):
        tags.append("verbose error")
    return tags


def flow_summary(fid: int, fl: dict) -> dict:
    return {"id": fid, "time": fl.get("time", ""), "method": fl.get("method", ""), "url": fl.get("url", ""),
            "status": fl.get("status"), "length": len(fl.get("resp_body") or b""),
            "type": _hget(fl.get("resp_headers"), "content-type").split(";")[0], "tags": flow_tags(fl)}


def _scoped_flows(srv) -> list[tuple[int, dict]]:
    return [(fid, fl) for fid, fl in srv.host.flows() if srv.host.in_scope(fl.get("host", ""))]


def _flow(srv, fid: int) -> dict:
    for i, fl in _scoped_flows(srv):
        if i == fid:
            return fl
    raise ToolError(f"No in-scope proxy flow with id {fid} (it may have rotated out of the 2000-flow history).")


def _need_engagement(srv) -> dict:
    eng = srv.host.engagement()
    if not eng or not eng.get("scope"):
        raise ToolError("No engagement with a scope is active, so there's nothing the AI may see. Ask the tester to "
                        "choose or create an engagement (dropdown left of the address bar).")
    return eng


# ====================================================================== READ
def t_get_context(srv, a):
    eng = srv.host.engagement()
    tabs = srv.host.tabs()
    for t in tabs:   # never show the AI personal / out-of-scope browsing
        if not (eng and eng.get("scope") and srv.host.in_scope(_host_of(t["url"]))):
            t["url"], t["title"] = "(not in scope — hidden)", ""
    return {"engagement": eng, "tabs": tabs, "proxy_running": srv.host.proxy_on(),
            "active_tools_enabled": srv.tier_allowed("active"),
            "active_requests_left": srv.active_budget - srv.active_used,
            "note": None if eng and eng.get("scope") else
            "No engagement scope: every tool that reads target data or sends traffic will refuse. Ask the tester to "
            "set one up first."}


def t_list_proxy_history(srv, a):
    _need_engagement(srv)
    host, text = (a.get("host") or "").lower(), (a.get("search") or "").lower()
    method, status, tag = (a.get("method") or "").upper(), a.get("status"), (a.get("tag") or "").lower()
    out = []
    for fid, fl in reversed(_scoped_flows(srv)):
        if host and host not in fl.get("host", "").lower():
            continue
        if method and fl.get("method", "").upper() != method:
            continue
        if status and int(fl.get("status") or 0) != status:
            continue
        if text and text not in fl.get("url", "").lower() and text not in _text(fl.get("req_body")).lower() \
                and text not in _text(fl.get("resp_body"))[:200000].lower():
            continue
        s = flow_summary(fid, fl)
        if tag and not any(tag in t for t in s["tags"]):
            continue
        out.append(s)
    off, lim = max(0, a.get("offset", 0)), max(1, min(a.get("limit", 50), 200))
    note = None if srv.host.proxy_on() else ("Wyrm's intercepting proxy is off, so there is no request/response "
                                             "history. The tester can turn it on in Security panel → Proxy.")
    return {"total": len(out), "flows": out[off:off + lim], "note": note}


def t_get_flow(srv, a):
    _need_engagement(srv)
    fl = _flow(srv, a["id"])
    mb = a.get("max_body", BODY_DEFAULT)
    return {"id": a["id"], "method": fl.get("method"), "url": fl.get("url"), "status": fl.get("status"),
            "reason": fl.get("reason", ""), "time_ms": fl.get("ms"), "tags": flow_tags(fl),
            "request": {"headers": _hdrs(fl.get("req_headers")), "body": _cut(_text(fl.get("req_body")), mb)},
            "response": {"headers": _hdrs(fl.get("resp_headers")), "body": _cut(_text(fl.get("resp_body")), mb)}}


def t_site_map(srv, a):
    _need_engagement(srv)
    only = (a.get("host") or "").lower()
    tree: dict[str, dict] = {}

    def add(host, method, url, status=None):
        if not srv.host.in_scope(host) or (only and only not in host):
            return
        parts = urlsplit(url)
        node = tree.setdefault(host, {}).setdefault(parts.path or "/", {"methods": set(), "params": set(),
                                                                          "statuses": set(), "hits": 0})
        node["methods"].add(method)
        node["params"].update(k for k, _ in parse_qsl(parts.query, keep_blank_values=True))
        if status:
            node["statuses"].add(int(status))
        node["hits"] += 1
    for _fid, fl in srv.host.flows():
        add(fl.get("host", ""), fl.get("method", "GET"), fl.get("url", ""), fl.get("status"))
        if "x-www-form-urlencoded" in _hget(fl.get("req_headers"), "content-type"):
            add(fl.get("host", ""), fl.get("method", "POST"),
                fl.get("url", "").split("?")[0] + "?" + _text(fl.get("req_body"))[:2000])
    for r in srv.host.traffic():
        add(r.get("host", ""), r.get("method", "GET"), r.get("url", ""))
    hosts = {h: {p: {"methods": sorted(n["methods"]), "params": sorted(n["params"]), "statuses": sorted(n["statuses"]),
                     "hits": n["hits"]} for p, n in sorted(paths.items())[:500]} for h, paths in sorted(tree.items())}
    return {"hosts": hosts, "host_count": len(hosts), "path_count": sum(len(p) for p in hosts.values())}


def t_list_findings(srv, a):
    _need_engagement(srv)
    out = []
    for f in srv.host.findings():
        out.append({k: f.get(k) for k in ("id", "title", "severity", "url", "created")}
                   | {"description": _cut(f.get("description") or "", 1500),
                      "evidence": _cut(f.get("evidence") or "", 1500), "ai_draft": (f.get("title") or "").startswith(AI_PREFIX)})
    return {"count": len(out), "findings": out}


def t_get_page(srv, a):
    _need_engagement(srv)
    tab = a.get("tab")
    info = srv.host.page_info(tab, bool(a.get("include_html")))
    if not info:
        raise ToolError("No http(s) page is open in that tab.")
    if not srv.host.in_scope(_host_of(info.get("url", ""))):
        raise ToolError("That tab's page is not in the engagement scope, so it isn't shared with the AI.")
    keep = {}
    for k, v in info.items():
        if k == "inline":   # inline scripts: a short head each is enough to spot interesting code
            keep[k] = [s[:1500] for s in (v or [])[:15]]
        elif k == "html":
            keep[k] = _cut(v or "", a.get("max_html", 20000))
        elif isinstance(v, list):
            keep[k] = v[:100]
        else:
            keep[k] = v
    return keep


def t_decode(srv, a):
    from ..security import tools as st
    return {"chain": [{"step": n, "value": v[:5000]} for n, v in st.smart_decode(a["text"])]}


def t_decode_jwt(srv, a):
    from ..security import tools as st
    try:
        return st.decode_jwt(a["token"])
    except Exception as e:  # noqa: BLE001
        raise ToolError(f"Not a decodable JWT: {e}") from None


def t_identify_hash(srv, a):
    from ..security import tools as st
    return {"candidates": st.identify_hash(a["hash"].strip())}


def t_lookup_cves(srv, a):
    from ..security import intel
    rows = intel.cves_nvd(a["product"], a.get("version", ""))
    return {"count": len(rows), "cves": rows[:25]}


def t_scan_stack_cves(srv, a):
    from ..security import intel
    techs = a.get("components") or []
    if not isinstance(techs, list) or not techs:
        raise ToolError("Provide 'components': a list of {name, version} objects (e.g. from technology detection).")
    res = intel.enrich_stack([{"name": t.get("name"), "version": t.get("version"), "npm": t.get("npm")}
                              for t in techs if isinstance(t, dict)])
    return {"components": len(res["components"]), "cve_count": len(res["cves"]),
            "kev_count": sum(1 for c in res["cves"] if c.get("kev")),
            "cves": res["cves"][:40], "errors": res["errors"]}


def t_get_job(srv, a):
    job = srv.jobs.get(a["job_id"]) if hasattr(srv, "jobs") else None
    if not job:
        raise ToolError("Unknown job id.")
    return {k: v for k, v in job.items() if not k.startswith("_")}


# ====================================================================== PROBE (in-scope only)
def _probe(srv, url) -> tuple:
    url = _require_url(url)
    srv.require_in_scope(_host_of(url))
    srv.probe_limit.wait()
    return url, srv.host.net()


def t_analyze_page(srv, a):
    from ..security import analyzer
    url, (px, verify) = _probe(srv, a["url"])
    page = srv.host.page_for_url(url) or {"url": url, "https": url.startswith("https")}
    page.setdefault("url", url)
    page.setdefault("https", url.startswith("https"))
    r = analyzer.analyze(url, page, lambda h: bool(srv.host.in_scope(h)), px, verify)
    issues = [{k: (v[:600] if isinstance(v, str) else v) for k, v in i.items()} for i in r.get("issues", [])]
    return {"url": url, "grade": r.get("grade"), "issues": issues[:150], "errors": r.get("errors", [])}


def t_discover(srv, a):
    from ..security import discover
    url, (px, verify) = _probe(srv, a["url"])
    r = discover.discover(url, px, verify)
    return {k: (v[:400] if isinstance(v, list) else v) for k, v in r.items()}


def t_recon_subdomains(srv, a):
    from ..security import intel
    dom = a["domain"].lower().strip().lstrip("*.")
    srv.require_in_scope(dom)
    subs = intel.subdomains_crtsh(dom)
    return {"domain": dom, "count": len(subs), "source": "crt.sh certificate transparency (passive OSINT)",
            "subdomains": [{"host": s, "in_scope": bool(srv.host.in_scope(s))} for s in subs[:1000]]}


def t_recon_wayback(srv, a):
    from ..security import intel
    dom = a["domain"].lower().strip().lstrip("*.")
    srv.require_in_scope(dom)
    rows = intel.wayback_urls(dom, limit=max(1, min(a.get("limit", 500), 2000)))
    return {"domain": dom, "count": len(rows), "source": "Wayback Machine (passive OSINT)", "urls": rows}


def t_cors_test(srv, a):
    from ..security import webchecks
    url, (px, verify) = _probe(srv, a["url"])
    return webchecks.cors_test(url, px, verify)


def t_clickjacking_test(srv, a):
    from ..security import webchecks
    url, (px, verify) = _probe(srv, a["url"])
    r = webchecks.clickjacking_test(url, px, verify)
    return {k: v for k, v in r.items() if k != "poc_html"}


def t_open_url(srv, a):
    url = _require_url(a["url"])
    srv.require_in_scope(_host_of(url))
    srv.host.open_url(url)
    return {"opened": url, "note": "Opened in a new tab of the tester's browser. Use wyrm_get_page once it loads."}


# ====================================================================== DRAFT (no traffic; the tester reviews)
def t_add_finding(srv, a):
    _need_engagement(srv)
    sev = a.get("severity", "medium")
    if a.get("url"):
        srv.require_in_scope(_host_of(a["url"]))
    title = AI_PREFIX + a["title"].strip()[:200]
    desc = a.get("description", "").strip()
    if a.get("confidence"):
        desc = f"Confidence: {a['confidence']}\n\n" + desc
    if a.get("remediation"):
        desc += "\n\nRemediation:\n" + a["remediation"].strip()
    fid = srv.host.add_finding(title, sev, a.get("url", ""), desc, a.get("evidence", ""))
    srv.host.notify(f"AI filed a draft finding: {a['title'][:80]}")
    return {"id": fid, "title": title, "severity": sev,
            "note": "Saved as a draft in Findings; the tester reviews it and removes the [AI draft] prefix to accept."}


def t_update_finding(srv, a):
    _need_engagement(srv)
    cur = next((f for f in srv.host.findings() if f.get("id") == a["id"]), None)
    if cur is None:
        raise ToolError(f"No finding with id {a['id']} in this engagement.")
    if not (cur.get("title") or "").startswith(AI_PREFIX):
        raise ToolError("Only AI drafts can be changed by the AI. Findings the tester accepted are theirs.")
    fields = {k: a[k] for k in ("severity", "url", "description", "evidence") if k in a}
    if "title" in a:
        fields["title"] = AI_PREFIX + a["title"].strip()[:200]
    if fields.get("url"):
        srv.require_in_scope(_host_of(fields["url"]))
    srv.host.update_finding(a["id"], **fields)
    return {"id": a["id"], "updated": sorted(fields)}


def _req_from(srv, a) -> dict:
    """A request from either a captured flow (flow_id, optional overrides) or explicit method/url/headers/body."""
    if a.get("flow_id") is not None:
        fl = _flow(srv, a["flow_id"])
        req = {"method": fl.get("method", "GET"), "url": fl.get("url", ""),
               "headers": dict(fl.get("req_headers") or []), "body": _text(fl.get("req_body"))}
    else:
        req = {"method": "GET", "url": "", "headers": {}, "body": ""}
    for k in ("method", "url", "body"):
        if a.get(k) is not None:
            req[k] = a[k]
    if isinstance(a.get("headers"), dict):
        req["headers"].update({str(k): str(v) for k, v in a["headers"].items()})
    req["method"] = (req["method"] or "GET").upper()
    _require_url(req["url"])
    return req


def t_open_in_repeater(srv, a):
    _need_engagement(srv)
    req = _req_from(srv, a)
    srv.require_in_scope(_host_of(req["url"]))
    srv.host.open_in_repeater(req["method"], req["url"], req["headers"], req["body"])
    return {"note": "Loaded into Repeater for the tester to review and send. Nothing was sent.",
            "method": req["method"], "url": req["url"]}


# ====================================================================== ACTIVE (approval per call)
def t_send_request(srv, a):
    import requests
    req = _req_from(srv, a)
    srv.require_in_scope(_host_of(req["url"]))
    hdrs = {k: v for k, v in req["headers"].items() if k.lower() not in ("content-length", "host")}
    summary = f"{req['method']} {req['url']}\n" + "\n".join(f"{k}: {v}" for k, v in list(hdrs.items())[:12]) + \
              (f"\n\n{req['body'][:800]}" if req["body"] else "")
    srv.approve_active("Send request", summary, a.get("reason", ""))
    srv.active_limit.wait()
    px, verify = srv.host.net()
    t0 = time.perf_counter()
    try:
        r = requests.request(req["method"], req["url"], headers=hdrs, data=req["body"].encode() if req["body"] else None,
                             timeout=30, proxies=px, verify=verify, allow_redirects=bool(a.get("follow_redirects")),
                             stream=True)
        raw = r.raw.read(3_000_000, decode_content=True) or b""
        r.close()
    except requests.RequestException as e:
        raise ToolError(f"Request failed: {type(e).__name__}: {e}") from None
    ms = int((time.perf_counter() - t0) * 1000)
    body = raw.decode(r.encoding or "utf-8", "replace")
    return {"status": r.status_code, "reason": r.reason, "time_ms": ms, "length": len(raw),
            "headers": _hdrs(r.headers), "body": _cut(body, a.get("max_body", BODY_DEFAULT))}


def _audit_send(px, verify):
    import requests

    def send(method, url, headers, body):
        try:
            r = requests.request(method, url, headers=headers, data=(body or None), proxies=px, verify=verify,
                                 allow_redirects=False, timeout=15, stream=True)
            raw = r.raw.read(2_000_000, decode_content=True) or b""
            r._content, r._content_consumed = raw, True
            text = r.text
            r.close()
        except Exception:  # noqa: BLE001 - one failed probe must not end the scan
            return None
        H = {k.lower(): v for k, v in r.headers.items()}
        return {"status": r.status_code, "headers": H, "text": text, "location": H.get("location", ""),
                "url": url, "set_cookie": [H["set-cookie"]] if "set-cookie" in H else []}
    return send


def t_run_audit(srv, a):
    from ..security.audit import checks as chk, engine
    req = _req_from(srv, a)
    srv.require_in_scope(_host_of(req["url"]))
    mode = a.get("intensity", "fast")
    srv.approve_active("Active audit scan", f"{mode.upper()} audit of\n{req['method']} {req['url']}\n\nChecks: XSS, SQLi, "
                       "SSTI, traversal, open redirect, CRLF, CORS, host header, XXE, SSRF, command injection"
                       + (" (incl. time-based)" if mode == "thorough" else ""), a.get("reason", ""))
    if not hasattr(srv, "jobs"):
        srv.jobs = {}
    jid = uuid.uuid4().hex[:10]
    job = {"job_id": jid, "kind": "audit", "target": f"{req['method']} {req['url']}", "state": "running",
           "started": time.strftime("%H:%M:%S"), "findings": [], "error": None, "_stop": False}
    srv.jobs[jid] = job
    px, verify = srv.host.net()
    checks = chk.standard(time_based=(mode == "thorough"))

    def on_finding(f):
        job["findings"].append({k: (v[:800] if isinstance(v, str) else v) for k, v in f.items()
                                if isinstance(v, (str, int, float, bool, type(None)))})

    def work():
        try:
            engine.scan(req, _audit_send(px, verify), checks=checks, should_stop=lambda: job["_stop"],
                        on_finding=on_finding, max_requests=800)
            job["state"] = "stopped" if job["_stop"] else "done"
        except Exception as e:  # noqa: BLE001
            job["state"], job["error"] = "failed", f"{type(e).__name__}: {e}"
        srv.host.notify(f"AI audit {job['state']}: {len(job['findings'])} issue(s) on {req['url'][:60]}")
    threading.Thread(target=work, daemon=True, name=f"mcp-audit-{jid}").start()
    return {"job_id": jid, "state": "running",
            "note": "Poll wyrm_get_job with this id (every ~10-20 s). Confirm interesting results with "
                    "wyrm_send_request before filing a finding."}


def t_stop_job(srv, a):
    job = getattr(srv, "jobs", {}).get(a["job_id"])
    if not job:
        raise ToolError("Unknown job id.")
    job["_stop"] = True
    return {"job_id": a["job_id"], "state": "stopping"}


# ====================================================================== registry
_REQ_PROPS = {
    "flow_id": _i("Start from this captured proxy flow (wyrm_list_proxy_history id); other fields override it"),
    "method": _s("HTTP method"), "url": _s("Absolute http(s) URL"),
    "headers": {"type": "object", "description": "Headers to set/override", "additionalProperties": {"type": "string"}},
    "body": _s("Request body (text)"),
}
_REASON = _s("Shown to the tester in the approval dialog: what you are checking and why (one or two sentences)")


def build_tools() -> list[Tool]:
    T = Tool
    return [
        # ---- read
        T("wyrm_get_context", "read", "Start here. The active engagement (name, authorized scope), open tabs (in-scope "
          "ones only), whether the intercepting proxy is running, and whether active tools are enabled.",
          _schema(), t_get_context, "Engagement context"),
        T("wyrm_list_proxy_history", "read", "Captured HTTP requests/responses for in-scope hosts, newest first, each "
          "with heuristic tags (object-id (IDOR?), url/redirect param, reflects input, verbose error, file upload, auth "
          "header…) to find attack surface fast. Filter by host, method, status, text (searches URL and bodies) or tag.",
          _schema({"host": _s("Host substring"), "method": _s("HTTP method"), "status": _i("Exact status code"),
                   "search": _s("Text to find in URL / request body / response body"),
                   "tag": _s("Only flows with a tag containing this text, e.g. 'idor', 'reflects', 'error'"),
                   "limit": _i("Max results (1-200, default 50)"), "offset": _i("Skip this many")}),
          t_list_proxy_history, "Proxy history"),
        T("wyrm_get_flow", "read", "Full request and response (headers + bodies) of one captured flow.",
          _schema({"id": _i("Flow id from wyrm_list_proxy_history"),
                   "max_body": _i(f"Max chars per body (default {BODY_DEFAULT}, max {BODY_MAX})")}, ["id"]),
          t_get_flow, "Get flow"),
        T("wyrm_site_map", "read", "The in-scope attack surface seen so far: host → path → methods, parameter names, "
          "status codes, hits. Built from proxy history and browser traffic.",
          _schema({"host": _s("Only hosts containing this text")}), t_site_map, "Site map"),
        T("wyrm_list_findings", "read", "Findings already recorded in this engagement (avoid duplicates; AI drafts "
          "are marked).", _schema(), t_list_findings, "List findings"),
        T("wyrm_get_page", "read", "Structure of the page open in a browser tab (in scope only): forms and inputs, "
          "script URLs, inline script heads, links, iframes, meta, storage keys; optionally the HTML.",
          _schema({"tab": _i("Tab index from wyrm_get_context (default: the current tab)"),
                   "include_html": {"type": "boolean", "description": "Also return the page HTML"},
                   "max_html": _i("Max HTML chars (default 20000)")}), t_get_page, "Page structure"),
        T("wyrm_decode", "read", "Smart multi-step decoder (Base64, URL, hex, HTML entities, gzip, JWT…): shows "
          "each decoding step.", _schema({"text": _s("Encoded text")}, ["text"]), t_decode, "Decode"),
        T("wyrm_decode_jwt", "read", "Decode a JWT and flag weak setups (alg none/HS*, missing exp…).",
          _schema({"token": _s("The JWT")}, ["token"]), t_decode_jwt, "Decode JWT"),
        T("wyrm_identify_hash", "read", "Likely algorithms for a hash string.",
          _schema({"hash": _s("Hash value")}, ["hash"]), t_identify_hash, "Identify hash"),
        T("wyrm_lookup_cves", "read", "Known CVEs for a product/version (NVD), e.g. after technology detection.",
          _schema({"product": _s("Product name, e.g. 'jquery' or 'nginx'"), "version": _s("Version, e.g. '1.8.1'")},
                  ["product"]), t_lookup_cves, "Look up CVEs", open_world=True),
        T("wyrm_scan_stack_cves", "read",
          "Known CVEs for a whole detected stack at once, ranked by CISA KEV, then EPSS exploit probability, then "
          "CVSS. OSV across ecosystems (npm/PyPI/Go/Maven/RubyGems/Packagist) plus NVD for servers/CMS.",
          _schema({"components": {"type": "array", "description": "Detected components: {name, version} objects",
                                  "items": {"type": "object"}}}, ["components"]),
          t_scan_stack_cves, "Scan stack for CVEs", open_world=True),
        T("wyrm_get_job", "read", "Status and results of a background job (e.g. from wyrm_run_audit).",
          _schema({"job_id": _s("Job id")}, ["job_id"]), t_get_job, "Job status"),
        # ---- probe
        T("wyrm_analyze_page", "probe", "Passive security grade of an in-scope URL: security headers, CSP, cookies "
          "flags, TLS, detected technologies, secrets and endpoints found in its JavaScript.",
          _schema({"url": _s("In-scope http(s) URL")}, ["url"]), t_analyze_page, "Analyze page", open_world=True),
        T("wyrm_discover", "probe", "robots.txt and sitemap.xml paths of an in-scope origin.",
          _schema({"url": _s("Any URL on the in-scope origin")}, ["url"]), t_discover, "Discover paths",
          open_world=True),
        T("wyrm_recon_subdomains", "probe", "Subdomains of an in-scope domain from certificate transparency "
          "(crt.sh), each marked in/out of scope. Passive OSINT: nothing is sent to the target.",
          _schema({"domain": _s("In-scope domain, e.g. example.com")}, ["domain"]), t_recon_subdomains,
          "Subdomains", open_world=True),
        T("wyrm_recon_wayback", "probe", "Historical URLs of an in-scope domain from the Wayback Machine (old "
          "endpoints, parameters, files). Passive OSINT.",
          _schema({"domain": _s("In-scope domain"), "limit": _i("Max URLs (default 500, max 2000)")}, ["domain"]),
          t_recon_wayback, "Wayback URLs", open_world=True),
        T("wyrm_cors_test", "probe", "CORS misconfiguration test of an in-scope URL (reflected/null/look-alike/"
          "subdomain/http origins) with benign Origin headers.",
          _schema({"url": _s("In-scope URL, ideally an authenticated API endpoint")}, ["url"]), t_cors_test,
          "CORS test", open_world=True),
        T("wyrm_clickjacking_test", "probe", "Checks whether an in-scope page can be framed (X-Frame-Options / CSP "
          "frame-ancestors).", _schema({"url": _s("In-scope URL")}, ["url"]), t_clickjacking_test,
          "Clickjacking test", open_world=True),
        T("wyrm_open_url", "probe", "Open an in-scope URL in a new browser tab (it then shows up in traffic/proxy "
          "history; read it with wyrm_get_page).", _schema({"url": _s("In-scope URL")}, ["url"]), t_open_url,
          "Open URL", read_only=False, open_world=True),
        # ---- draft
        T("wyrm_add_finding", "draft", "File a finding draft in the engagement (prefixed [AI draft]). Include "
          "concrete evidence (request + response excerpt), honest confidence, impact and remediation.",
          _schema({"title": _s("Short title, e.g. 'Reflected XSS in q parameter of /search'"),
                   "severity": _s("Severity", enum=SEVERITIES), "url": _s("Affected in-scope URL"),
                   "description": _s("What, where, impact, and steps to reproduce"),
                   "evidence": _s("Request/response excerpt proving it"),
                   "confidence": _s("How sure you are", enum=["confirmed", "firm", "tentative"]),
                   "remediation": _s("How to fix it")}, ["title", "severity", "description"]),
          t_add_finding, "Add finding draft", read_only=False),
        T("wyrm_update_finding", "draft", "Edit one of your own [AI draft] findings (not ones the tester accepted).",
          _schema({"id": _i("Finding id"), "title": _s("New title"), "severity": _s("Severity", enum=SEVERITIES),
                   "url": _s("URL"), "description": _s("Description"), "evidence": _s("Evidence")}, ["id"]),
          t_update_finding, "Update finding draft", read_only=False),
        T("wyrm_open_in_repeater", "draft", "Put a request (from a flow and/or explicit fields) into Wyrm's Repeater "
          "for the tester to review and send themselves. Sends nothing.",
          _schema(dict(_REQ_PROPS)), t_open_in_repeater, "Open in Repeater", read_only=False),
        # ---- active
        T("wyrm_send_request", "active", "Send one HTTP request to an in-scope host and get the response. Best "
          "practice: start from a captured flow (flow_id) and change only what the hypothesis needs; use benign "
          "canaries. The tester approves each call.",
          _schema(dict(_REQ_PROPS, reason=_REASON,
                       follow_redirects={"type": "boolean", "description": "Follow redirects (default false)"},
                       max_body=_i(f"Max response chars (default {BODY_DEFAULT})")), ["reason"]),
          t_send_request, "Send request", read_only=False, open_world=True),
        T("wyrm_run_audit", "active", "Run Wyrm's active vulnerability audit (XSS, SQLi, SSTI, traversal, open "
          "redirect, CRLF, CORS, host header, XXE, SSRF, command injection) on one in-scope request in the "
          "background. Returns a job id for wyrm_get_job. The tester approves each scan.",
          _schema(dict(_REQ_PROPS, reason=_REASON,
                       intensity=_s("fast (default, no time-based probes) or thorough", enum=["fast", "thorough"])),
                  ["reason"]),
          t_run_audit, "Run audit", read_only=False, open_world=True),
        T("wyrm_stop_job", "active", "Stop a running background job.", _schema({"job_id": _s("Job id")}, ["job_id"]),
          t_stop_job, "Stop job", read_only=False),
    ]


_ids = itertools.count(1)
_ids_lock = threading.Lock()


def stamp_flow_ids(flows: list) -> list[tuple[int, dict]]:
    """Give each proxy flow a stable id the first time the AI sees it (the history list itself rotates)."""
    out = []
    with _ids_lock:
        for fl in flows:
            fid = fl.get("_mcp_id")
            if fid is None:
                fid = fl["_mcp_id"] = next(_ids)
            out.append((fid, fl))
    return out


def new_token() -> str:
    return base64.urlsafe_b64encode(uuid.uuid4().bytes + uuid.uuid4().bytes).decode().rstrip("=")
