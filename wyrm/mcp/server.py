#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/server.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""MCP "Streamable HTTP" transport on 127.0.0.1 (JSON responses, no server-initiated stream).

Security: bound to loopback only; every request needs `Authorization: Bearer <token>` (shown in Settings → AI
agents); requests carrying a browser Origin that isn't loopback are refused (DNS-rebinding protection), so a
website can never drive the MCP endpoint through the user's browser."""
from __future__ import annotations

import hmac
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .protocol import PARSE_ERROR, McpServer, _error

DEFAULT_PORT = 47615
PATH = "/mcp"
MAX_BODY = 4_000_000


class _Handler(BaseHTTPRequestHandler):
    server_version = "WyrmMCP/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, *_a):   # keep stderr quiet; tool calls go to the audit log instead
        pass

    # ------------------------------------------------------------------ guards
    def _guard(self) -> bool:
        if urlsplit(self.path).path.rstrip("/") != PATH:
            self._plain(404, "Not found. The Wyrm MCP endpoint is " + PATH)
            return False
        origin = self.headers.get("Origin")
        if origin and (urlsplit(origin).hostname or "") not in ("127.0.0.1", "localhost", "::1"):
            self._plain(403, "Forbidden origin")
            return False
        auth = self.headers.get("Authorization", "")
        token = self.server.token
        if not token or not hmac.compare_digest(auth.encode(), f"Bearer {token}".encode()):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer realm="wyrm"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        return True

    def _plain(self, code, text):
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200, session=None):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.end_headers()
        self.wfile.write(data)

    # ------------------------------------------------------------------ verbs
    def do_GET(self):   # no server→client SSE stream: spec says answer 405
        if self._guard():
            self.send_response(405)
            self.send_header("Allow", "POST, DELETE")
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_DELETE(self):   # client ending its session
        if self._guard():
            self.server.sessions.discard(self.headers.get("Mcp-Session-Id", ""))
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self):
        if not self._guard():
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            self._plain(413, "Request too large")
            return
        try:
            msg = json.loads(self.rfile.read(n) or b"null")
        except ValueError:
            self._json(_error(None, PARSE_ERROR, "Parse error"), 400)
            return
        mcp = self.server.mcp
        msgs = msg if isinstance(msg, list) else [msg]   # 2025-03-26 clients may batch
        session = None
        if any(isinstance(m, dict) and m.get("method") == "initialize" for m in msgs):
            session = uuid.uuid4().hex
            self.server.sessions.add(session)
        replies = [r for r in (mcp.handle(m) for m in msgs) if r is not None]
        if not replies:   # only notifications / responses
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._json(replies if isinstance(msg, list) else replies[0], session=session)


class McpHttpServer:
    """Owns the listening socket + serving thread. `token` can be changed live."""

    def __init__(self, host_obj, token: str, port: int = DEFAULT_PORT, mcp: McpServer | None = None):
        self.mcp = mcp or McpServer(host_obj)
        self._srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self._srv.daemon_threads = True
        self._srv.mcp, self._srv.token, self._srv.sessions = self.mcp, token, set()
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True, name="wyrm-mcp")
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}{PATH}"

    def set_token(self, token: str):
        self._srv.token = token

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()
