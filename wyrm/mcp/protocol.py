#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/protocol.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""MCP (Model Context Protocol) JSON-RPC core, independent of transport and of Qt so it can be unit tested.

`McpServer.handle(message)` takes one decoded JSON-RPC message and returns the response dict (or None for a
notification). Tools and prompts come from wyrm.mcp.tools / wyrm.mcp.prompts; everything they need from the
browser goes through a `host` object (see wyrm.mcp.qthost.QtHost, and FakeHost in the tests).

The tier policy (read / probe / draft / active — see wyrm/mcp/__init__.py) is enforced here, before a tool's
handler runs, so a tool can't forget it."""
from __future__ import annotations

import json
import threading
import time
import traceback

from .. import __version__

# Newest first. A client asking for one of these gets it back; anything else gets the newest we know.
PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
TIERS = ("read", "probe", "draft", "active")

# JSON-RPC error codes
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603

INSTRUCTIONS = """You are connected to Wyrm, a security browser, as an assistant to a human penetration tester \
working an AUTHORIZED engagement. Wyrm enforces the rules below; tools refuse calls that break them.

Rules of engagement
- Only targets in the active engagement's scope (see wyrm_get_context). No engagement or no scope = no testing:
  ask the tester to create one (dropdown left of the address bar) instead of working around it.
- No brute force, credential stuffing, denial of service, destructive or state-changing exploitation, or data
  exfiltration. Prove issues with benign canaries (unique markers, harmless arithmetic, timing within a few seconds).
- Active tools (wyrm_send_request, wyrm_run_audit) need the tester's approval for every call: give a short,
  specific `reason` so they can decide quickly. A denial is final for that request; don't retry it reworded.
- Findings you file are drafts the tester reviews. Be precise and honest about confidence; never inflate severity.

Working effectively
1. Start with wyrm_get_context, then read what the browser already captured (wyrm_site_map,
   wyrm_list_proxy_history, wyrm_list_findings) before sending anything new.
2. Use probe tools (wyrm_analyze_page, wyrm_discover, wyrm_recon_subdomains, wyrm_cors_test…) for low-noise coverage.
3. Look for real attack surface in captured flows: parameters that look like IDs (IDOR/BOLA), redirects/URLs (open
   redirect/SSRF), reflected values (XSS), auth/session handling, file uploads, verbose errors, secrets in JS.
4. Verify one hypothesis at a time with wyrm_send_request (minimal change from the captured request) or
   wyrm_run_audit, then file a draft with wyrm_add_finding including evidence (request/response excerpt).
The prompts (prompts/list) contain step-by-step playbooks for these workflows."""


class ToolError(Exception):
    """A tool refused or failed in an expected way: reported to the AI as an isError tool result."""


class Tool:
    def __init__(self, name: str, tier: str, description: str, schema: dict, handler, title: str = "",
                 read_only: bool = True, open_world: bool = False):
        assert tier in TIERS, tier
        self.name, self.tier, self.description, self.schema, self.handler = name, tier, description, schema, handler
        self.title = title or name
        self.read_only, self.open_world = read_only, open_world

    def listing(self) -> dict:
        tag = {"read": "", "probe": " [probe: in-scope hosts only]", "draft": " [draft: the tester reviews it]",
               "active": " [active: in-scope only, needs the tester's approval per call]"}[self.tier]
        return {"name": self.name, "title": self.title, "description": self.description + tag,
                "inputSchema": self.schema,
                "annotations": {"title": self.title, "readOnlyHint": self.read_only,
                                "destructiveHint": False, "openWorldHint": self.open_world}}


class RateLimiter:
    """At most `per_sec` calls per second (blocking), across all threads."""

    def __init__(self, per_sec: float):
        self.gap = 1.0 / per_sec
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self):
        with self._lock:
            now = time.monotonic()
            delay = self._next - now
            self._next = max(now, self._next) + self.gap
        if delay > 0:
            time.sleep(delay)


class McpServer:
    def __init__(self, host, tools: list[Tool] | None = None, prompts: list | None = None):
        if tools is None:
            from .tools import build_tools
            tools = build_tools()
        if prompts is None:
            from .prompts import PROMPTS
            prompts = PROMPTS
        self.host = host
        self.tools = {t.name: t for t in tools}
        self.prompts = {p["name"]: p for p in prompts}
        self.client = ""   # clientInfo.name from initialize, for the audit log / approval dialog
        self.probe_limit = RateLimiter(5)    # passive probes: polite
        self.active_limit = RateLimiter(2)   # AI-composed requests: slower still
        self.active_budget = 500             # AI-composed requests per Wyrm session
        self.active_used = 0

    # ------------------------------------------------------------------ JSON-RPC
    def handle(self, msg) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and "method" not in msg and ("result" in msg or "error" in msg):
                return None   # a response to something we never send: ignore
            return _error(msg.get("id") if isinstance(msg, dict) else None, INVALID_REQUEST, "Invalid request")
        mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
        is_notification = "id" not in msg
        if is_notification:
            return None   # notifications/initialized, notifications/cancelled… need no reply
        try:
            fn = {"initialize": self._initialize, "ping": lambda p: {},
                  "tools/list": self._tools_list, "tools/call": self._tools_call,
                  "prompts/list": self._prompts_list, "prompts/get": self._prompts_get,
                  "resources/list": lambda p: {"resources": []},
                  "resources/templates/list": lambda p: {"resourceTemplates": []},
                  "logging/setLevel": lambda p: {}}.get(method)
            if fn is None:
                return _error(mid, METHOD_NOT_FOUND, f"Method not found: {method}")
            if not isinstance(params, dict):
                return _error(mid, INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": mid, "result": fn(params)}
        except _ParamError as e:
            return _error(mid, INVALID_PARAMS, str(e))
        except Exception as e:  # noqa: BLE001 - never kill the transport
            return _error(mid, INTERNAL_ERROR, f"{type(e).__name__}: {e}")

    def _initialize(self, p):
        want = p.get("protocolVersion")
        self.client = str((p.get("clientInfo") or {}).get("name", ""))[:80]
        self.host.log({"event": "connect", "client": self.client})
        return {"protocolVersion": want if want in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}, "prompts": {"listChanged": False},
                                 "resources": {}, "logging": {}},
                "serverInfo": {"name": "wyrm", "title": "Wyrm Browser", "version": __version__},
                "instructions": INSTRUCTIONS}

    def _tools_list(self, _p):
        return {"tools": [t.listing() for t in self.tools.values() if self.tier_allowed(t.tier)]}

    def tier_allowed(self, tier: str) -> bool:
        return tier != "active" or bool(self.host.setting("active"))

    def _tools_call(self, p):
        name, args = p.get("name"), p.get("arguments") or {}
        tool = self.tools.get(name)
        if tool is None:
            raise _ParamError(f"Unknown tool: {name}")
        if not isinstance(args, dict):
            raise _ParamError("arguments must be an object")
        try:
            _check_args(tool.schema, args)
        except _ParamError as e:   # a tool error (not a protocol error) so the model sees it and can fix the call
            self.host.log({"event": "tool", "client": self.client, "tool": name, "outcome": f"bad arguments: {e}"})
            return {"content": [{"type": "text", "text": f"Invalid arguments: {e}"}], "isError": True}
        entry = {"event": "tool", "client": self.client, "tool": name, "tier": tool.tier, "args": _brief(args)}
        try:
            if not self.tier_allowed(tool.tier):
                raise ToolError("Active testing tools are turned off. The tester can enable them in Wyrm → "
                                "Settings → AI agents (MCP) → 'Allow active testing tools'.")
            if tool.tier == "active":
                if self.active_used >= self.active_budget:
                    raise ToolError(f"The session budget of {self.active_budget} AI-composed requests is used up. "
                                    "Restart Wyrm to reset it.")
            result = tool.handler(self, args)
            entry["outcome"] = "ok"
            return {"content": [{"type": "text", "text": _as_text(result)}], "isError": False}
        except ToolError as e:
            entry["outcome"] = f"refused: {e}"
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        except Exception as e:  # noqa: BLE001 - surface to the model, keep serving
            entry["outcome"] = f"error: {type(e).__name__}: {e}"
            entry["trace"] = traceback.format_exc(limit=3)[-600:]
            return {"content": [{"type": "text", "text": f"Tool failed: {type(e).__name__}: {e}"}], "isError": True}
        finally:
            self.host.log(entry)

    def _prompts_list(self, _p):
        return {"prompts": [{k: v for k, v in pr.items() if k in ("name", "title", "description", "arguments")}
                            for pr in self.prompts.values()]}

    def _prompts_get(self, p):
        pr = self.prompts.get(p.get("name"))
        if pr is None:
            raise _ParamError(f"Unknown prompt: {p.get('name')}")
        args = {k: str(v) for k, v in (p.get("arguments") or {}).items()}
        for a in pr.get("arguments", []):
            if a.get("required") and not args.get(a["name"]):
                raise _ParamError(f"Missing required argument: {a['name']}")
        text = pr["template"]
        for a in pr.get("arguments", []):
            text = text.replace("{" + a["name"] + "}", args.get(a["name"], "") or a.get("default", ""))
        return {"description": pr["description"],
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}]}

    # ------------------------------------------------------------------ helpers for tool handlers
    def require_in_scope(self, host: str) -> None:
        """Raise unless an engagement with a scope is active and `host` is in it."""
        host = (host or "").lower().strip(".")
        ctx = self.host.engagement()
        if not ctx or not ctx.get("scope"):
            raise ToolError("No engagement scope is set, so Wyrm won't send anything to targets. Ask the tester to "
                            "choose or create an engagement (dropdown left of the address bar) with the authorized "
                            "domains/IPs.")
        if not host:
            raise ToolError("No target host given.")
        if not self.host.in_scope(host):
            raise ToolError(f"{host} is OUT OF SCOPE for engagement '{ctx['name']}' (scope: "
                            f"{', '.join(ctx['scope'])}). Wyrm only lets AI tools touch in-scope targets.")

    def approve_active(self, tool: str, summary: str, reason: str) -> None:
        """Ask the tester; raise ToolError if denied. Counts toward the session budget when approved."""
        if not reason.strip():
            raise ToolError("Active tools need a `reason` the tester can read (what you're checking and why).")
        if not self.host.approve(tool, summary, reason, self.client):
            raise ToolError("The tester DENIED this request. Do not retry it in another form; ask them or move on.")
        self.active_used += 1


class _ParamError(ValueError):
    pass


def _error(mid, code, message) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


_TYPES = {"string": str, "integer": int, "boolean": bool, "object": dict, "array": list, "number": (int, float)}


def _check_args(schema: dict, args: dict) -> None:
    """Minimal JSON-Schema check (required + top-level types + enums) so bad calls get a clear error."""
    for k in schema.get("required", []):
        if k not in args or args[k] in (None, ""):
            raise _ParamError(f"Missing required argument: {k}")
    props = schema.get("properties", {})
    for k, v in args.items():
        spec = props.get(k)
        if spec is None:
            continue
        want = _TYPES.get(spec.get("type", ""))
        if want and (not isinstance(v, want) or (spec.get("type") in ("integer", "number") and isinstance(v, bool))):
            raise _ParamError(f"Argument {k} must be {spec['type']}")
        if "enum" in spec and v not in spec["enum"]:
            raise _ParamError(f"Argument {k} must be one of {spec['enum']}")


def _as_text(result) -> str:
    if isinstance(result, str):
        return result
    return json.dumps(result, indent=1, ensure_ascii=False, default=str)


def _brief(args: dict) -> dict:
    """Arguments for the audit log, with long values shortened."""
    out = {}
    for k, v in args.items():
        s = v if isinstance(v, (int, float, bool)) or v is None else str(v)
        out[k] = s[:200] + "…" if isinstance(s, str) and len(s) > 200 else s
    return out
