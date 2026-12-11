#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/qthost.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""The browser side of the MCP server: runs tool requests (arriving on HTTP worker threads) against the Qt UI
on the main thread, asks the tester to approve active tools, keeps an audit log, and starts/stops the server
from Settings (one server per Wyrm process, shared by all windows).

The AI always works with the most recently focused NORMAL window; Tor and private windows are never exposed."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import shiboken6
from PySide6.QtCore import QObject, QSettings, QStandardPaths, Qt, QTimer, QUrl, Signal
from PySide6.QtWidgets import QApplication, QCheckBox, QMessageBox

from . import tools as mcp_tools

SERVER = None          # McpHttpServer while running
_HOST: "QtHost | None" = None
UI_TIMEOUT = 20        # seconds a tool waits for the UI thread
APPROVAL_TIMEOUT = 240  # seconds the approval dialog stays open (then it counts as "deny")


class _Invoker(QObject):
    """Lives on the main thread; worker threads hand it callables through a queued signal."""
    call = Signal(object)

    def __init__(self):
        super().__init__()
        self.call.connect(self._run, Qt.ConnectionType.QueuedConnection)

    @staticmethod
    def _run(job):
        job()


class QtHost:
    def __init__(self, data_dir: Path):
        self._inv = _Invoker()
        self._last_win = None
        self._log_path = Path(data_dir) / "mcp-audit.jsonl"
        self._log_lock = threading.Lock()
        self._scope_snap: tuple[float, dict | None] = (0.0, None)
        self._allow_until: dict[str, float] = {}   # tool -> time.monotonic() until which it's pre-approved

    # ------------------------------------------------------------------ threading helpers
    def ui(self, fn, timeout=UI_TIMEOUT):
        """Run fn() on the UI thread and return its result (re-raising its exception)."""
        if threading.current_thread() is threading.main_thread():
            return fn()
        box, ev = {}, threading.Event()

        def job():
            try:
                box["r"] = fn()
            except BaseException as e:  # noqa: BLE001  # NOSONAR - forwarded and re-raised on the calling thread
                box["e"] = e
            finally:
                ev.set()
        self._inv.call.emit(job)
        if not ev.wait(timeout):
            raise TimeoutError("the browser UI didn't respond in time")
        if "e" in box:
            raise box["e"]
        return box.get("r")

    def ui_async(self, start, timeout=UI_TIMEOUT):
        """start(done) runs on the UI thread and must eventually call done(value)."""
        box, ev = {}, threading.Event()

        def done(v=None):
            box["r"] = v
            ev.set()

        def job():
            try:
                start(done)
            except BaseException as e:  # noqa: BLE001  # NOSONAR - forwarded and re-raised on the calling thread
                box["e"] = e
                ev.set()
        self._inv.call.emit(job)
        if not ev.wait(timeout):
            raise TimeoutError("the page didn't answer in time")
        if "e" in box:
            raise box["e"]
        return box.get("r")

    def _win(self):
        """Most recently focused normal (non-Tor, non-private) main window. UI thread only."""
        from ..mainwindow.window import MainWindow
        app = QApplication.instance()
        w = app.activeWindow() if app else None
        while w is not None and not isinstance(w, MainWindow):
            w = w.parentWidget()
        if isinstance(w, MainWindow) and not getattr(w, "ephemeral", False):
            self._last_win = w
            return w
        if self._last_win is not None and shiboken6.isValid(self._last_win) and self._last_win.isVisible():
            return self._last_win
        for t in (app.topLevelWidgets() if app else []):
            if isinstance(t, MainWindow) and not getattr(t, "ephemeral", False) and t.isVisible():
                self._last_win = t
                return t
        raise RuntimeError("No normal Wyrm window is open (Tor and private windows are never shared with AI).")

    # ------------------------------------------------------------------ settings / engagement
    def setting(self, name: str):
        return QSettings().value(f"mcp/{name}", False, type=bool)

    def engagement(self) -> dict | None:
        def get():
            e = self._win().engagement
            return {"id": e.id, "name": e.name, "scope": list(e.scope), "notes": e.notes[:2000]} if e else None
        eng = self.ui(get)
        self._scope_snap = (time.monotonic(), eng)
        return eng

    def in_scope(self, host: str) -> bool:
        at, eng = self._scope_snap
        if time.monotonic() - at > 2.0:
            eng = self.engagement()
        if not eng or not eng.get("scope"):
            return False
        from ..security.store import host_in_scope
        return host_in_scope(host or "", eng["scope"])

    # ------------------------------------------------------------------ data
    def tabs(self) -> list[dict]:
        def get():
            w = self._win()
            cur = w.tabbar.currentIndex()
            out = []
            for i in range(w.tabbar.count()):
                v = w.tabbar.tabData(i)
                if v is None:
                    continue
                out.append({"index": i, "url": v.url().toString(), "title": v.title()[:200], "current": i == cur})
            return out
        return self.ui(get)

    def traffic(self) -> list[dict]:
        def get():
            rows = self._win().security.traffic.model.rows
            return [{k: r.get(k) for k in ("time", "method", "type", "host", "path", "url")} for r in rows[-3000:]]
        return self.ui(get)

    def proxy_on(self) -> bool:
        from ..security import mitm
        return mitm.ACTIVE is not None

    def flows(self) -> list[tuple[int, dict]]:
        from ..security import mitm
        return mcp_tools.stamp_flow_ids(list(mitm.ACTIVE.flows) if mitm.ACTIVE is not None else [])

    def findings(self) -> list[dict]:
        def get():
            w = self._win()
            return [dict(f, screenshot=None) for f in w.store.findings(w.engagement.id)] if w.engagement else []
        return self.ui(get)

    def add_finding(self, title, severity, url, description, evidence) -> int:
        def add():
            w = self._win()
            if not w.engagement:
                raise RuntimeError("no engagement")
            fid = w.store.add_finding(w.engagement.id, title, severity, url, description, evidence)
            w.security.findings.refresh()
            return fid
        return self.ui(add)

    def update_finding(self, fid, **fields):
        def upd():
            w = self._win()
            w.store.update_finding(fid, **fields)
            w.security.findings.refresh()
        self.ui(upd)

    def _view(self, tab):
        w = self._win()
        if tab is None:
            return w.current_view()
        return w.tabbar.tabData(tab) if 0 <= tab < w.tabbar.count() else None

    def page_info(self, tab=None, include_html=False) -> dict | None:
        from ..panels.common import PAGEINFO_JS

        def start(done):
            v = self._view(tab)
            if v is None:
                done(None)
                return
            url = v.url().toString()
            if not url.startswith(("http://", "https://")):
                done(None)
                return

            def got(res):
                try:
                    info = json.loads(res) if isinstance(res, str) else (res or {})
                except ValueError:
                    info = {}
                info["url"], info["title"] = url, v.title()
                info.setdefault("https", url.startswith("https"))
                if include_html:
                    v.page().toHtml(lambda html: (info.__setitem__("html", html), done(info)))
                else:
                    done(info)
            v.page().runJavaScript(PAGEINFO_JS, 0, got)
        return self.ui_async(start)

    def page_for_url(self, url: str) -> dict | None:
        def find():
            w = self._win()
            for i in range(w.tabbar.count()):
                v = w.tabbar.tabData(i)
                if v is not None and v.url().toString().rstrip("/") == url.rstrip("/"):
                    return i
            return None
        i = self.ui(find)
        return self.page_info(i) if i is not None else None

    # ------------------------------------------------------------------ actions
    def open_url(self, url: str):
        self.ui(lambda: self._win().new_tab(QUrl(url)) and None)

    def open_in_repeater(self, method, url, headers, body):
        def go():
            w = self._win()
            w.security.tools_tab.load_request(method, url, headers, body)
            w.security.show_tab("Tools")
            w.toast("AI loaded a request into Repeater — review it, then Send")
        self.ui(go)

    def net(self):
        return self.ui(lambda: (self._win().proxies(), self._win().verify_tls()))

    def notify(self, msg: str):
        def show():
            try:
                self._win().toast(msg, 5000)
            except Exception:  # noqa: BLE001
                pass
        self._inv.call.emit(show)   # fire and forget

    def approve(self, tool: str, summary: str, reason: str, client: str) -> bool:
        until = self._allow_until.get(tool, 0)
        if time.monotonic() < until:
            self.log({"event": "approval", "tool": tool, "result": "auto (allowed for 10 min)"})
            return True

        def ask():
            w = self._win()
            box = QMessageBox(w)
            box.setIcon(QMessageBox.Icon.Warning)
            box.setWindowTitle("AI wants to send traffic")
            who = client or "An AI agent"
            box.setText(f"<b>{_esc(who)}</b> asks to run <b>{_esc(tool)}</b> against the engagement target.")
            box.setInformativeText(f"<b>Reason:</b> {_esc(reason[:600])}<br><br>Only approve what you'd send yourself. "
                                   "Denying is always safe.")
            box.setDetailedText(summary[:4000])
            allow = box.addButton("Approve", QMessageBox.ButtonRole.AcceptRole)
            box.addButton("Deny", QMessageBox.ButtonRole.RejectRole)
            box.setDefaultButton(QMessageBox.StandardButton.NoButton)
            cb = QCheckBox(f"Don't ask again for “{tool}” for 10 minutes")
            box.setCheckBox(cb)
            QTimer.singleShot(APPROVAL_TIMEOUT * 1000, box.reject)
            w.raise_()
            w.activateWindow()
            box.exec()
            ok = box.clickedButton() is allow
            if ok and cb.isChecked():
                self._allow_until[tool] = time.monotonic() + 600
            return ok
        try:
            ok = bool(self.ui(ask, timeout=APPROVAL_TIMEOUT + 15))
        except TimeoutError:
            ok = False
        self.log({"event": "approval", "tool": tool, "result": "approved" if ok else "denied", "summary": summary[:300]})
        return ok

    def log(self, entry: dict):
        entry = dict(entry, at=time.strftime("%Y-%m-%dT%H:%M:%S"))
        try:
            with self._log_lock:
                from ..fileperms import touch_private
                touch_private(self._log_path)
                with open(self._log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass


def _esc(s: str) -> str:
    from html import escape
    return escape(str(s))


# ====================================================================== lifecycle
def _data_dir() -> Path:
    return Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation))


def token(settings=None, create=True) -> str:
    from .. import secretstore
    s = settings or QSettings()
    t = secretstore.get(s, "mcp/token")
    if not t and create:
        t = mcp_tools.new_token()
        secretstore.set(s, "mcp/token", t)
    return t


def regenerate_token(settings=None) -> str:
    from .. import secretstore
    s = settings or QSettings()
    t = mcp_tools.new_token()
    secretstore.set(s, "mcp/token", t)
    if SERVER is not None:
        SERVER.set_token(t)
    return t


def apply_settings(settings=None) -> str:
    """Start, stop or reconfigure the server to match Settings. Returns a status line for the UI."""
    global SERVER, _HOST
    from .server import DEFAULT_PORT, McpHttpServer
    s = settings or QSettings()
    enabled = s.value("mcp/enabled", False, type=bool)
    port = s.value("mcp/port", DEFAULT_PORT, type=int) or DEFAULT_PORT
    if not enabled:
        if SERVER is not None:
            SERVER.stop()
            SERVER = None
        return "Off"
    tok = token(s)
    if SERVER is not None and SERVER.port != port:
        SERVER.stop()
        SERVER = None
    if SERVER is None:
        if _HOST is None:
            _HOST = QtHost(_data_dir())
        try:
            SERVER = McpHttpServer(_HOST, tok, port)
        except OSError as e:
            return f"Couldn't start on port {port}: {e.strerror or e}. Choose another port."
    else:
        SERVER.set_token(tok)
    return f"Running at {SERVER.url}"


def status() -> str:
    return f"Running at {SERVER.url}" if SERVER is not None else "Off"


def client_config(url: str, tok: str) -> dict:
    """Snippets for common MCP clients (shown in Settings and the docs)."""
    host = urlsplit(url)
    return {
        "claude_code": f'claude mcp add --transport http wyrm {url} --header "Authorization: Bearer {tok}"',
        "json": json.dumps({"mcpServers": {"wyrm": {"type": "http", "url": url,
                                                    "headers": {"Authorization": f"Bearer {tok}"}}}}, indent=2),
        "stdio": json.dumps({"mcpServers": {"wyrm": {"command": "npx", "args": [
            "-y", "mcp-remote", url, "--header", f"Authorization:Bearer {tok}"]}}}, indent=2),
        "port": host.port,
    }
