#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/capture.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Developer: Kwan (in-page API & WebSocket capture)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""API & WebSocket tab: live fetch/XHR calls (with bodies) and WebSocket frames captured from pages."""
from __future__ import annotations

from urllib.parse import urlparse

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QLabel, QLineEdit, QMenu, QPushButton, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

from .common import HDR_COLOR, color_item, highlight_body, keep_cell_colors, method_color, mono, set_empty_hint, status_color
from ..security import reqexport


class CaptureTab(QWidget):
    """Shows fetch/XHR API calls (request + response bodies) and WebSocket frames from the pages you browse."""

    def __init__(self, win):
        super().__init__()
        self.win = win
        v = QVBoxLayout(self)
        intro = QLabel("<b>API &amp; WebSocket</b> — captures <b>fetch</b> / <b>XHR</b> calls (with request and "
                       "response bodies) and <b>WebSocket</b> frames from the pages you browse, no proxy needed. "
                       "<b>On by default</b>, so a POST's JSON body is ready to <b>Send to Repeater</b> here or "
                       "straight from the <b>Traffic</b> list. Top-level pages and static files aren't included "
                       "(that needs a proxy). These rows are <b>page-reported</b>: the hook runs inside the page, "
                       "so a hostile page can shape what it reports. Rows from the intercepting proxy are the "
                       "trusted source.")
        intro.setWordWrap(True)
        v.addWidget(intro)

        row = QHBoxLayout()
        self.enable = QCheckBox("Capture API && WebSocket traffic")
        self.enable.setChecked(self.win.capture_enabled())
        self.enable.toggled.connect(self.win.set_capture_enabled)
        row.addWidget(self.enable)
        row.addStretch(1)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter by URL…")
        self.filter.textChanged.connect(self._apply_filter)
        row.addWidget(self.filter, 1)
        clear = QPushButton("Clear")
        clear.clicked.connect(self._clear)
        row.addWidget(clear)
        v.addLayout(row)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Type", "Method/Event", "URL", "Status", "Source"])
        keep_cell_colors(self.tree)   # keep the method/status colours on the selected row
        self.tree.setRootIsDecorated(False)
        self.tree.header().setStretchLastSection(False)
        self.tree.setColumnWidth(0, 60)
        self.tree.setColumnWidth(1, 90)
        self.tree.setColumnWidth(2, 360)
        set_empty_hint(self.tree, "Nothing captured yet",
                       "Browse a page and its fetch/XHR calls and WebSocket frames (with bodies) are captured here.")
        self.tree.currentItemChanged.connect(self._show)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        v.addWidget(self.tree, 2)

        self.detail = mono(self._browser())
        v.addWidget(self.detail, 1)
        for rec in getattr(self.win, "captures", []):
            self.add_record(rec)

    @staticmethod
    def _browser():
        from PySide6.QtWidgets import QTextBrowser
        return QTextBrowser()

    def add_record(self, rec):
        k = rec.get("k", "")
        if k == "ws":
            method, status = rec.get("ev", ""), ""
        else:
            method, status = rec.get("method", ""), str(rec.get("status", ""))
        it = QTreeWidgetItem([{"fetch": "fetch", "xhr": "XHR", "ws": "WS"}.get(k, k), method,
                              rec.get("url", "")[:200], status, rec.get("source", "page-reported")])
        it.setToolTip(4, "Reported by a hook running inside the page — not independently verified (use the "
                         "intercepting proxy for trusted traffic).")
        it.setData(0, Qt.ItemDataRole.UserRole, rec)
        if k != "ws":   # colour the method verb and the status code by class (WS rows carry neither)
            color_item(it, 1, method_color(method))
            if status:
                color_item(it, 3, status_color(status))
        self.tree.addTopLevelItem(it)
        self._filter_item(it)
        if self.tree.topLevelItemCount() == 1:
            self.tree.setCurrentItem(it)
        bar = self.tree.verticalScrollBar()
        if bar.value() >= bar.maximum() - 4:
            self.tree.scrollToBottom()

    def _show(self, it, _prev=None):
        rec = it.data(0, Qt.ItemDataRole.UserRole) if it else None
        if not rec:
            self.detail.clear()
            return
        from html import escape
        MUTED = "#8d8d8d"

        def _hdr(label):   # a muted "--- section ---" separator
            return f"<div style='margin-top:8px;color:{MUTED}'>--- {escape(label)} ---</div>"

        method = rec.get("method", rec.get("ev", ""))
        out = [f"<div><span style='color:{method_color(method)};font-weight:700'>{escape(method)}</span>"
               f"&nbsp;<span style='color:#0f62fe'>{escape(rec.get('url', ''))}</span></div>",
               f"<div style='color:{MUTED}'>Source: {escape(rec.get('source', 'page-reported'))} "
               "(from a hook inside the page — not verified)</div>"]
        if rec.get("page"):
            out.append(f"<div style='color:{MUTED}'>Page: {escape(str(rec['page']))}</div>")
        if rec.get("k") != "ws":
            st = rec.get("status", 0)
            if st:
                out.append(f"<div>Status: <span style='color:{status_color(st)};font-weight:700'>"
                           f"{escape(str(st))}</span></div>")
            else:
                out.append(f"<div>Status: <span style='color:{MUTED}'>(no response)</span></div>")
        if rec.get("error"):
            out.append(f"<div style='color:#da1e28'>Error: {escape(str(rec['error']))}</div>")
        ctype = ""
        if rec.get("headers"):
            rows = []
            for k, v in rec["headers"].items():
                if str(k).lower() == "content-type":
                    ctype = str(v).lower()
                rows.append(f"<span style='color:{HDR_COLOR};font-weight:600'>{escape(str(k))}:</span> "
                            f"{escape(str(v))}")
            out.append(_hdr("Request headers") + "<div style='line-height:1.5'>" + "<br>".join(rows) + "</div>")
        if rec.get("req"):
            out.append(_hdr("Request body")
                       + f"<pre style='white-space:pre-wrap;margin:0'>{highlight_body(rec['req'], ctype)}</pre>")
        if rec.get("res"):
            label = "Frame" if rec.get("k") == "ws" else "Response body"
            out.append(_hdr(label)
                       + f"<pre style='white-space:pre-wrap;margin:0'>{highlight_body(rec['res'], '')}</pre>")
        self.detail.setHtml("".join(out))

    def _menu(self, pos):
        it = self.tree.itemAt(pos)
        rec = it.data(0, Qt.ItemDataRole.UserRole) if it else None
        if not rec or rec.get("k") == "ws":
            return
        m = QMenu(self)
        m.addAction("Send to Repeater", lambda: self._to_repeater(rec))
        m.addSeparator()
        copy = m.addMenu("Copy as code")
        for lang in reqexport.LANGS:
            copy.addAction(lang, lambda l=lang: self._copy_as(rec, l))
        m.addAction("Copy URL", lambda: QGuiApplication.clipboard().setText(rec.get("url", "")))
        m.exec(self.tree.viewport().mapToGlobal(pos))

    def _rec_req(self, rec) -> dict:
        return {"method": rec.get("method", "GET"), "url": rec.get("url", ""),
                "headers": dict(rec.get("headers") or {}), "body": rec.get("req", "")}

    def _copy_as(self, rec, lang):
        try:
            QGuiApplication.clipboard().setText(reqexport.to_code(self._rec_req(rec), lang))
            self.win.toast(f"Copied request as {lang}", 3000)
        except ValueError as e:
            self.win.toast(str(e), 3000)

    def _to_repeater(self, rec):
        self.win.security.tools_tab.load_request(rec.get("method", "GET"), rec.get("url", ""),
                                                 dict(rec.get("headers") or {}),
                                                 rec.get("req", ""))
        self.win.security.show_tab("Tools")

    def _apply_filter(self):
        for i in range(self.tree.topLevelItemCount()):
            self._filter_item(self.tree.topLevelItem(i))

    def _filter_item(self, it):
        f = self.filter.text().strip().lower()
        it.setHidden(bool(f) and f not in (it.data(0, Qt.ItemDataRole.UserRole).get("url", "").lower()))

    def _clear(self):
        self.tree.clear()
        self.detail.clear()
        if hasattr(self.win, "captures"):
            self.win.captures.clear()
