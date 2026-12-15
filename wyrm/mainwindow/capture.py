#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/capture.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Developer: Kwan (in-page API & WebSocket capture)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""In-page capture of fetch/XHR request+response bodies and WebSocket frames (opt-in, read-only).

A script (capture.js) injected into pages hooks fetch/XHR/WebSocket and reports each one through a sentinel
console message, which _CapturePage forwards to _on_capture() here. This shows the API traffic and WebSocket
frames that a pentester cares about — with bodies — without a MITM proxy. It does not capture top-level
navigations or static sub-resources (images, CSS); that needs the proxy. Off by default.
"""
from __future__ import annotations

from ..browser import capturemsg


class CaptureMixin:
    """API & WebSocket capture. (Mixed into MainWindow.)"""

    def _init_capture(self):
        if not hasattr(self, "captures"):
            self.captures: list = []

    def capture_enabled(self) -> bool:
        # On by default: the fetch/XHR hook needs no proxy and gives Traffic/Repeater real request bodies for API
        # calls (the Burp workflow). Passive and read-only; the user can turn it off in the API & WebSocket tab.
        return self.settings.value("capture/enabled", True, type=bool)

    def set_capture_enabled(self, on: bool):
        self._init_capture()
        self.settings.setValue("capture/enabled", bool(on))
        from PySide6.QtWebEngineCore import QWebEngineScript
        from ..browser.scripts import CAPTURE_JS
        for prof in self.profiles.values():
            scripts = prof.scripts()
            existing = scripts.find("wyrm-capture")
            for sc in existing:
                scripts.remove(sc)
            if on:
                sc = QWebEngineScript()
                sc.setName("wyrm-capture")
                sc.setSourceCode(CAPTURE_JS)
                sc.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
                sc.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
                sc.setRunsOnSubFrames(True)
                scripts.insert(sc)
        self.toast("Capturing API & WebSocket traffic — reload pages to start" if on
                   else "Capture off", 5000)

    def _on_capture(self, payload: str, page_url: str = ""):
        """Called (UI thread) from _CapturePage for each sentinel console message. Rows are page-reported (F1):
        validated against a strict schema, with the page URL taken from Qt rather than from the script."""
        # Defence in depth (SEC-4): even though the sentinel carries an unguessable per-process token, ignore
        # anything that arrives while capture is off, so a page can never add rows unless the user opted in.
        if not self.capture_enabled():
            return
        self._init_capture()
        rec = capturemsg.parse(payload, page_url)
        if rec is None:
            return
        self.captures.append(rec)
        del self.captures[:-500]  # keep the most recent 500
        tab = getattr(self.security, "capture", None)
        if tab is not None:
            tab.add_record(rec)
