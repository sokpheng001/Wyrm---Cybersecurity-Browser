#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/traffic.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Security panel → Traffic: every request, filterable, with per-site focus."""
from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, QTimer, Qt
from PySide6.QtGui import QBrush, QColor, QGuiApplication
from PySide6.QtWidgets import QAbstractItemView, QCheckBox, QComboBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QPushButton, QTableView, QVBoxLayout, QWidget

from .common import keep_cell_colors, method_color, mono, set_empty_hint
from ..linkguard import registered_domain
from ..security import reqexport


def match_body(method: str, url: str, flows, captures):
    """Find the request body for a Traffic row (method, url) without re-sending it. Chromium's request
    interceptor — which feeds the Traffic list — can't see request bodies, so we fill them in from two sources,
    most-recent match first:
      1. the intercepting proxy's flows (trusted MITM capture), if the proxy is on;
      2. the in-page fetch/XHR capture hook (page-reported, needs no proxy) — this is what lets a plain POST's
         JSON body reach Repeater the Burp way, with nothing switched on.
    Returns (headers_override, body, source) where source is "proxy", "page", or "" (nothing found)."""
    for fl in reversed(list(flows or [])):
        if fl.get("method") == method and fl.get("url") == url:
            rb = fl.get("req_body", b"")
            body = rb.decode("utf-8", "replace") if isinstance(rb, (bytes, bytearray)) else str(rb or "")
            return dict(fl.get("req_headers") or []), body, "proxy"
    for rec in reversed(list(captures or [])):
        if rec.get("method") == method and rec.get("url") == url:
            return dict(rec.get("headers") or {}), rec.get("req", "") or "", "page"
    return {}, "", ""


# =================================================================== Traffic
class TrafficModel(QAbstractTableModel):
    COLS = ["Time", "Method", "Type", "Host", "Path", "Scope"]
    MAX = 5000

    def __init__(self):
        super().__init__()
        self.rows: list[dict] = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.COLS)

    def headerData(self, s, o, role=Qt.ItemDataRole.DisplayRole):
        if o == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.COLS[s]

    def data(self, idx, role=Qt.ItemDataRole.DisplayRole):
        r = self.rows[idx.row()]
        c = idx.column()
        if role == Qt.ItemDataRole.DisplayRole:
            scope = {True: "in", False: "OUT", None: "–"}[r["in_scope"]] + (" ⛔" if r["blocked"] else "")
            return [r["time"], r["method"], r["type"], r["host"], r["path"], scope][c]
        if role == Qt.ItemDataRole.ForegroundRole:
            if r["blocked"]:
                return QBrush(QColor("#ea4335"))
            if c == 1:   # Method column — colour the verb (GET green, POST blue, DELETE red, …)
                return QBrush(QColor(method_color(r["method"])))
            if c == 5 and r["in_scope"] is True:
                return QBrush(QColor("#1e8e3e"))
            if c == 5 and r["in_scope"] is False:
                return QBrush(QColor("#fa7b17"))
        if role == Qt.ItemDataRole.ToolTipRole:
            return r["url"]
        if role == Qt.ItemDataRole.UserRole:
            return r

    def add(self, entry):
        if len(self.rows) >= self.MAX:
            self.beginRemoveRows(QModelIndex(), 0, 499)
            del self.rows[:500]
            self.endRemoveRows()
        n = len(self.rows)
        self.beginInsertRows(QModelIndex(), n, n)
        self.rows.append(entry)
        self.endInsertRows()

    def clear(self):
        self.beginResetModel()
        self.rows.clear()
        self.endResetModel()


class TrafficFilter(QSortFilterProxyModel):
    STATIC = {"Image", "FontResource", "Stylesheet", "Media", "Favicon"}

    def __init__(self):
        super().__init__()
        self.text = ""
        self.in_scope_only = False
        self.hide_static = True
        self.focus_domain = ""   # when set, show only this registered domain (the target under test)

    def filterAcceptsRow(self, row, parent):
        r = self.sourceModel().rows[row]
        if self.focus_domain and registered_domain(r["host"]) != self.focus_domain:
            return False
        if self.in_scope_only and r["in_scope"] is not True:
            return False
        if self.hide_static and r["type"] in self.STATIC:
            return False
        return not self.text or self.text in r["url"].lower() or self.text in r["method"].lower()


class TrafficTab(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.model = TrafficModel()
        self.proxy = TrafficFilter()
        self.proxy.setSourceModel(self.model)
        v = QVBoxLayout(self)
        # site focus: look at one target's traffic, or all
        site_row = QHBoxLayout()
        site_row.addWidget(QLabel("Site"))
        self.site_box = QComboBox()
        self.site_box.addItem("All traffic", "")
        self.site_box.currentIndexChanged.connect(self._refilter)
        site_row.addWidget(self.site_box, 1)
        self.b_focus = QPushButton("Focus current site")
        self.b_focus.clicked.connect(self.focus_current)
        site_row.addWidget(self.b_focus)
        v.addLayout(site_row)
        self._domains: set[str] = set()

        row = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter URL / method…")
        self.filter.textChanged.connect(self._refilter)
        row.addWidget(self.filter, 1)
        self.c_scope = QCheckBox("In-scope only")
        self.c_scope.toggled.connect(self._refilter)
        self.c_static = QCheckBox("Hide static")
        self.c_static.setChecked(True)
        self.c_static.toggled.connect(self._refilter)
        row.addWidget(self.c_scope)
        row.addWidget(self.c_static)
        b_int = QPushButton("Intercept…")
        b_int.setToolTip("Hold page requests to edit, forward or drop them (Burp-style), Ctrl+Alt+I")
        b_int.clicked.connect(lambda: self.win.open_intercept())
        row.addWidget(b_int)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.clear)
        row.addWidget(clear)
        v.addLayout(row)
        self.table = mono(QTableView())
        self.table.setModel(self.proxy)
        keep_cell_colors(self.table)   # keep the method colour on the selected row
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(22)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        h = self.table.horizontalHeader()
        for c, mode in enumerate([QHeaderView.ResizeMode.ResizeToContents] * 4 + [QHeaderView.ResizeMode.Stretch,
                                                                                  QHeaderView.ResizeMode.ResizeToContents]):
            h.setSectionResizeMode(c, mode)
        # ResizeToContents normally scans up to 1000 rows to size each column — with ~1k live flows that made
        # dragging the panel recompute hundreds of rows per frame. Sample only a few rows so resizing stays smooth.
        h.setResizeContentsPrecision(16)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        set_empty_hint(self.table, "No requests yet",
                       "Browse and every request the page makes is logged here — filter by method, host or status.")
        self.table.doubleClicked.connect(lambda idx: self._send_to_repeater(self._row(idx)))
        v.addWidget(self.table, 1)
        self.count = QLabel("")
        self.count.setObjectName("Muted")
        v.addWidget(self.count)
        self._follow = True
        # Coalesce bursts of new flows: a busy page fires hundreds of requests, and doing the domain scan +
        # O(n) count + auto-scroll on every single row made the panel crawl. Batch it to ~5×/second instead.
        self._insert_timer = QTimer(self, singleShot=True, interval=180)
        self._insert_timer.timeout.connect(self._refresh_after_inserts)
        self.model.rowsInserted.connect(self._queue_refresh)
        sb = self.table.verticalScrollBar()
        sb.valueChanged.connect(lambda v: setattr(self, "_follow", v >= sb.maximum() - 30))

    def _refilter(self):
        self.proxy.text = self.filter.text().lower().strip()
        self.proxy.in_scope_only = self.c_scope.isChecked()
        self.proxy.hide_static = self.c_static.isChecked()
        self.proxy.focus_domain = self.site_box.currentData() or ""
        self.proxy.invalidateFilter()
        self._update_count()

    def focus_current(self):
        v = self.win.current_view() if hasattr(self.win, "tabbar") else None
        host = v.url().host() if v and v.url().scheme().startswith("http") else ""
        if not host:
            self.win.toast("Open the site you're testing first, then focus it")
            return
        dom = registered_domain(host)
        self._ensure_domain(dom)
        self.site_box.setCurrentIndex(max(0, self.site_box.findData(dom)))

    def _ensure_domain(self, dom: str):
        if dom and dom not in self._domains:
            self._domains.add(dom)
            pos = sorted(self._domains).index(dom) + 1   # insert alphabetically (keep "All traffic" at 0)
            self.site_box.blockSignals(True)             # inserting must not fire a refilter mid-burst
            self.site_box.insertItem(pos, dom, dom)
            self.site_box.blockSignals(False)

    def _queue_refresh(self, *_):
        if not self._insert_timer.isActive():
            self._insert_timer.start()   # fires once ~180 ms later, coalescing a burst of inserts

    def _refresh_after_inserts(self):
        for r in self.model.rows[-200:]:  # pick up new domains (a set lookup — cheap when already known)
            self._ensure_domain(registered_domain(r["host"]))
        self._update_count()
        if self._follow:
            self.table.scrollToBottom()

    def _update_count(self):
        rows = self.model.rows
        blocked = sum(1 for r in rows if r["blocked"])
        focus = self.proxy.focus_domain
        shown = self.proxy.rowCount()
        label = f"{shown} shown" + (f" · focused on {focus}" if focus else "")
        self.count.setText(f"{label} · {len(rows)} total · {blocked} blocked")

    def clear(self):
        self.model.clear()
        self._domains.clear()
        self.site_box.blockSignals(True)
        self.site_box.clear()
        self.site_box.addItem("All traffic", "")
        self.site_box.blockSignals(False)
        self._update_count()

    def add(self, entry):
        self.model.add(entry)

    def _row(self, idx) -> dict:
        return self.proxy.data(idx, Qt.ItemDataRole.UserRole)

    def _menu(self, pos):
        idx = self.table.indexAt(pos)
        if not idx.isValid():
            return
        r = self._row(idx)
        m = QMenu(self)
        m.addAction("Send to Repeater", lambda: self._send_to_repeater(r))
        m.addAction("Send to Intruder", lambda: self._send_to_intruder(r))
        m.addAction("Send to Comparer", lambda: self._send_to_comparer(r))
        m.addAction("Open in new tab", lambda: self.win.open_url(r["url"], new_tab=True))
        m.addSeparator()
        m.addAction("Copy URL", lambda: QGuiApplication.clipboard().setText(r["url"]))
        copy = m.addMenu("Copy as code")
        for lang in reqexport.LANGS:
            copy.addAction(lang, lambda l=lang, row=r: self._copy_as(row, l))
        m.exec(self.table.viewport().mapToGlobal(pos))

    def _copy_as(self, r, lang):
        method, url, headers, body, source = self._full_request(r)
        req = {"method": method, "url": url, "headers": headers, "body": body}
        try:
            QGuiApplication.clipboard().setText(reqexport.to_code(req, lang))
        except ValueError as e:
            self.win.toast(str(e), 3000)
            return
        self._body_hint(method, body, source)
        self.win.toast(f"Copied request as {lang}", 3000)

    def _full_request(self, r):
        """Best-effort full request (method, url, headers dict, body, source). The Traffic list comes from
        Chromium's request interceptor, which can't see request bodies — so the body is filled in from the
        intercepting proxy (if on) or the passive in-page fetch/XHR capture (no proxy needed). See match_body."""
        method, url = r["method"], r["url"]
        headers = dict(r.get("headers") or {})
        flows = []
        try:
            from ..security import mitm
            if mitm.ACTIVE is not None:
                flows = mitm.ACTIVE.flows
        except Exception:  # noqa: BLE001 - enrichment is best-effort
            pass
        override, body, source = match_body(method, url, flows, getattr(self.win, "captures", None))
        if override:
            headers = override if source == "proxy" else {**headers, **override}
        return method, url, headers, body, source

    def _body_hint(self, method, body, source):
        """Hint once when a body-bearing request had no body to capture. fetch/XHR (API) calls are captured
        automatically by the in-page hook; a full-page form submit (navigation) still needs the proxy."""
        if not source and not body and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            self.win.toast("No request body captured for this one. fetch/XHR API calls are captured automatically; "
                           "a full-page form submit needs the intercepting proxy (Proxy tab).", 6000)

    def _send_to_comparer(self, r):
        method, url, headers, body, _ = self._full_request(r)
        hdrs = "".join(f"{k}: {v}\n" for k, v in headers.items())
        text = f"{method} {url}\n" + hdrs + (f"\n{body}" if body else "")
        self.win.security.tools_tab.compare_add(text)
        self.win.security.show_tab("Tools")

    def _send_to_intruder(self, r):
        method, url, headers, body, source = self._full_request(r)
        self.win.security.intruder.load_request(method, url, headers, body)
        self._body_hint(method, body, source)
        self.win.security.show_tab("Intruder")

    def _send_to_repeater(self, r):
        method, url, headers, body, source = self._full_request(r)
        self.win.security.tools_tab.load_request(method, url, headers, body)
        self._body_hint(method, body, source)
        self.win.security.show_tab("Tools")
