#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/bridge.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""stdio ↔ HTTP relay for MCP clients that only launch local (stdio) servers, e.g. Claude Desktop.

    Wyrm --mcp-stdio --token <token> [--port 47615]          (installed app)
    python run.py --mcp-stdio --token <token>                 (from source)

Reads newline-delimited JSON-RPC from stdin, POSTs each message to the running browser's MCP endpoint and
writes the reply to stdout. Wyrm must be running with Settings → AI agents (MCP) turned on. Standard library
only, and no Qt is started."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_PORT = 47615


def _arg(argv, name, default=""):
    if name in argv:
        i = argv.index(name)
        if i + 1 < len(argv):
            return argv[i + 1]
    return default


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    tok = _arg(argv, "--token", os.environ.get("WYRM_MCP_TOKEN", ""))
    url = _arg(argv, "--url", os.environ.get("WYRM_MCP_URL", "")) or \
        f"http://127.0.0.1:{_arg(argv, '--port', str(DEFAULT_PORT))}/mcp"
    session = None
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "Authorization": f"Bearer {tok}"}
        if session:
            headers["Mcp-Session-Id"] = session
        req = urllib.request.Request(url, data=line.encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                session = r.headers.get("Mcp-Session-Id") or session
                body = r.read()
        except urllib.error.HTTPError as e:
            body = _err(msg, f"Wyrm refused the request (HTTP {e.code})" +
                        (": wrong token — copy it from Settings → AI agents (MCP)" if e.code == 401 else ""))
        except OSError as e:  # includes urllib.error.URLError
            body = _err(msg, f"Can't reach Wyrm at {url} ({e}). Is Wyrm open with Settings → AI agents (MCP) on?")
        if body:
            out.write(body.decode("utf-8") if isinstance(body, bytes) else body)
            out.write("\n")
            out.flush()
    return 0


def _err(msg, text):
    if not isinstance(msg, dict) or "id" not in msg:
        return b""
    return json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": text}}).encode()


if __name__ == "__main__":
    sys.exit(main())
