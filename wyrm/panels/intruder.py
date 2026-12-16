#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/intruder.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Security panel → Intruder: scope-gated, rate-limited payload testing."""
from __future__ import annotations

from html import escape
from urllib.parse import urlparse

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QGuiApplication, QTextCursor, QTextOption
from PySide6.QtWidgets import QDoubleSpinBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QSplitter, QTreeWidget, QVBoxLayout, QWidget

from .common import BodyHighlighter, RawRequestHighlighter, STATUS_COLOR, _SortItem, _pane, compose_request, mono, split_request
from ..security import fuzzer, tools


# =================================================================== Intruder (fuzzer.py frontend)
class IntruderTab(QWidget):
    """Frontend for the throttled, scope-gated fuzzer backend. Does NOT implement its own engine —
    every request goes through fuzzer.run(), which enforces in-scope-only, a max rate and a budget."""
    result = Signal(dict)

    def __init__(self, win):
        super().__init__()
        self.win = win
        self._stop = False
        self._running = False
        self._results: list[dict] = []
        self._n = 0
        v = QVBoxLayout(self)
        intro = QLabel("Responsible <b>Intruder</b>: mark payload positions with <b>§</b>…<b>§</b> in the URL, "
                       "headers or body — select the text and click <b>Add §</b> (no need to type the symbol). "
                       "One payload per line is substituted at every mark. The backend enforces "
                       "<b>in-scope-only</b> targets, a maximum request rate, and a hard request budget — there is "
                       "no unthrottled / credential-stuffing / brute-force mode.")
        intro.setWordWrap(True)
        intro.setObjectName("Muted")
        v.addWidget(intro)
        self.scope_lbl = QLabel("")
        self.scope_lbl.setObjectName("Muted")
        self.scope_lbl.setWordWrap(True)
        v.addWidget(self.scope_lbl)

        split = QSplitter(Qt.Orientation.Vertical)
        # Burp-style raw request: the method + URL are the FIRST line of the request editor (no separate combo /
        # field), with the headers below — the whole request reads as one raw message. §marks§ work anywhere.
        self.req = mono(QPlainTextEdit())
        self.req.setPlaceholderText("GET https://target/search?q=§FUZZ§\nHeader: value (one per line, may contain §marks§)")
        self._req_hl = RawRequestHighlighter(self.req, marks=True)   # colour method/URL + header names, mark §…§
        self.req.textChanged.connect(self._update_positions)
        self.body = mono(QPlainTextEdit())
        self.body.setPlaceholderText("Request body — may contain §marks§")
        self._body_hl = BodyHighlighter(self.body, marks=True)       # colour JSON/XML/form payloads, mark §…§
        self.body.textChanged.connect(self._update_positions)
        self._last_mark_editor = self.req   # which editor the § buttons act on when nothing is selected
        for _ed in (self.req, self.body):                            # soft-wrap long lines like Repeater
            _ed.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
            _ed.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
            _ed.installEventFilter(self)                             # track focus for the § buttons
        self.payloads = mono(QPlainTextEdit())
        self.payloads.setPlaceholderText("One payload per line")
        self.payloads.textChanged.connect(self._update_budget)
        def mark_tools(head):
            addb = QPushButton("Add §")
            addb.setObjectName("Segment")
            addb.setFixedHeight(24)
            addb.setToolTip("Mark a payload position: select text in the request or body and click to wrap it in "
                            "§…§ (like Burp's 'Add §'). With nothing selected, drops a §FUZZ§ position at the cursor.")
            addb.clicked.connect(self._wrap_mark)
            head.addWidget(addb)
            clearb = QPushButton("Clear §")
            clearb.setObjectName("Segment")
            clearb.setFixedHeight(24)
            clearb.setToolTip("Remove every § payload marker from the request and body")
            clearb.clicked.connect(self._clear_marks)
            head.addWidget(clearb)

        split.addWidget(_pane("Request", self.req, mark_tools))
        split.addWidget(_pane("Request body", self.body))

        def payload_tools(head):
            b = QPushButton("Load from file…")
            b.setObjectName("Segment")
            b.setFixedHeight(24)
            b.setToolTip("Load payloads from a wordlist/text file (one payload per line)")
            b.clicked.connect(self._load_payloads)
            head.addWidget(b)
            add = QPushButton("Add ▾")
            add.setObjectName("Segment")
            add.setFixedHeight(24)
            add.setToolTip("Append a built-in payload set (grouped by category) or a number range")
            from ..security import payloads as _pl
            menu = QMenu(add)
            menu.addAction("Numbers…", self._add_numbers)
            menu.addSeparator()
            for cat, names in _pl.CATEGORIES:   # grouped submenus keep the list readable as it grows
                sub = menu.addMenu(cat)
                sub.setToolTipsVisible(True)   # show each set's description on hover
                for name in names:
                    act = sub.addAction(f"{name}  ({len(_pl.LISTS[name])})",
                                        lambda _c=False, n=name: self._add_list(n))
                    act.setToolTip(_pl.META.get(name, ""))
            add.setMenu(menu)
            head.addWidget(add)
        split.addWidget(_pane("Payloads (one per line)", self.payloads, payload_tools))
        split.setSizes([110, 90, 150])
        v.addWidget(split, 1)

        cfg = QHBoxLayout()
        cfg.setSpacing(10)
        rate_lbl = QLabel("Rate")
        rate_lbl.setStyleSheet("font-weight:600")
        cfg.addWidget(rate_lbl)
        self.rate = QDoubleSpinBox()
        self.rate.setRange(0.2, fuzzer.MAX_RATE)
        self.rate.setSingleStep(0.5)
        self.rate.setValue(5.0)
        self.rate.setSuffix(" req/s")
        self.rate.setToolTip("How fast requests are sent (requests per second)")
        cfg.addWidget(self._stepper(self.rate, 110))
        cfg.addSpacing(18)
        max_lbl = QLabel("Max requests")
        max_lbl.setStyleSheet("font-weight:600")
        cfg.addWidget(max_lbl)
        self.maxreq = QSpinBox()
        self.maxreq.setRange(1, fuzzer.MAX_REQUESTS_CEILING)
        self.maxreq.setValue(200)
        self.maxreq.setToolTip("The ceiling on how many requests this run may send in total")
        self.maxreq.valueChanged.connect(self._update_budget)
        cfg.addWidget(self._stepper(self.maxreq, 100))
        cfg.addStretch(1)
        v.addLayout(cfg)
        # one tidy status line instead of two cramped labels on the control row
        self.status_line = QLabel("")
        self.status_line.setObjectName("Muted")
        v.addWidget(self.status_line)

        runrow = QHBoxLayout()
        self.b_start = QPushButton("Start attack")
        self.b_start.setObjectName("Primary")
        self.b_start.setToolTip("Begin sending the payloads to the §-marked positions (in-scope targets only)")
        self.b_start.clicked.connect(self._start)
        self.b_stop = QPushButton("Stop")
        self.b_stop.setEnabled(False)
        self.b_stop.setToolTip("Stop the running attack after the request in flight finishes")
        self.b_stop.clicked.connect(self._stop_now)
        self.progress = QProgressBar()
        self.progress.setTextVisible(True)
        runrow.addWidget(self.b_start)
        runrow.addWidget(self.b_stop)
        runrow.addWidget(self.progress, 1)
        v.addLayout(runrow)

        fr = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter results: status / payload / location…")
        self.filter.textChanged.connect(self._apply_filter)
        fr.addWidget(self.filter, 1)
        v.addLayout(fr)
        self.table = QTreeWidget()
        self.table.setHeaderLabels(["#", "Payload", "Status", "Length", "Time (ms)", "Location / Error"])
        self.table.setRootIsDecorated(False)
        self.table.setSortingEnabled(True)
        self.table.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        self.table.itemDoubleClicked.connect(lambda *_: self._to_repeater())
        v.addWidget(self.table, 1)
        self.summary = QLabel("")
        self.summary.setObjectName("Muted")
        v.addWidget(self.summary)

        self.result.connect(self._on_result)
        self._update_positions()
        self._update_budget()

    def _stepper(self, spin, width: int):
        """A number field with the up/down steppers stacked on its right, like a standard spin box — but drawn by
        us (the native steppers are cramped and can't be restyled without blanking their glyphs, see theme.py).
        ▲ increases, ▼ decreases; both sit in one soft-bordered grey box to the right of the value."""
        spin.setButtonSymbols(spin.ButtonSymbols.NoButtons)   # hide the native steppers; we add our own
        spin.setAlignment(Qt.AlignmentFlag.AlignCenter)
        spin.setFixedHeight(32)
        spin.setMinimumWidth(width)

        def _arrow(text, slot):
            b = QPushButton(text)
            b.setFixedHeight(14)                           # width fills the stack so it lines up with the divider
            b.setAutoRepeat(True)                          # hold to keep stepping
            b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            # transparent arrows inside the bordered stack; the glyph colour follows the theme text colour.
            b.setStyleSheet(
                "QPushButton{background:transparent;color:palette(text);border:none;"
                "padding:0;min-width:0;font-size:9px;font-weight:700;}"
                "QPushButton:hover{background:rgba(141,141,141,0.40);}")
            b.clicked.connect(slot)
            return b

        # the two arrows stacked (▲ over ▼) in one soft-bordered, slightly rounded grey box, split by a straight
        # full-width divider line (a 1px widget, so it spans edge-to-edge instead of being inset like a border)
        stack = QWidget()
        stack.setObjectName("SpinStack")
        stack.setFixedSize(24, 32)
        stack.setStyleSheet("#SpinStack{background:rgba(141,141,141,0.22);"
                            "border:1px solid rgba(141,141,141,0.55);border-radius:2px;}")
        sv = QVBoxLayout(stack)
        sv.setContentsMargins(0, 0, 0, 0)
        sv.setSpacing(0)
        divider = QWidget()
        divider.setFixedHeight(1)
        divider.setStyleSheet("background:rgba(141,141,141,0.45);")
        sv.addWidget(_arrow("▲", spin.stepUp), 1)     # ▲ up = increase
        sv.addWidget(divider)
        sv.addWidget(_arrow("▼", spin.stepDown), 1)   # ▼ down = decrease

        box = QWidget()
        h = QHBoxLayout(box)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(4)
        h.addWidget(spin, 1)
        h.addWidget(stack)
        return box

    def load_request(self, method: str, url: str, headers: dict, body: str = ""):
        """Fill Intruder from another tool (Traffic, Intercept). Mark what to fuzz with §…§ (e.g. select a value
        and press the §-button), then Start."""
        lines = [f"{k}: {v}" for k, v in headers.items() if k.lower() not in ("content-length", "host")]
        self.req.setPlainText(compose_request(method or "GET", url, "\n".join(lines)))
        self.body.setPlainText(body or "")

    def eventFilter(self, obj, event):
        """Remember which editor last had focus so the § buttons know where to drop a mark."""
        if event.type() == QEvent.Type.FocusIn and obj in (self.req, self.body):
            self._last_mark_editor = obj
        return super().eventFilter(obj, event)

    def _wrap_mark(self):
        """Burp-style 'Add §': wrap the current selection (in whichever editor holds it) in §…§, or drop a
        ready-made §FUZZ§ position at the cursor when nothing is selected."""
        for ed in (self.req, self.body):
            cur = ed.textCursor()
            if cur.hasSelection():
                cur.insertText(f"§{cur.selectedText()}§")
                ed.setFocus()
                self._update_positions()
                return
        ed = self._last_mark_editor or self.req
        cur = ed.textCursor()
        start = cur.position()
        cur.insertText("§FUZZ§")
        cur.setPosition(start + 1)                                   # select the "FUZZ" so it's easy to rename
        cur.setPosition(start + 5, QTextCursor.MoveMode.KeepAnchor)
        ed.setTextCursor(cur)
        ed.setFocus()
        self._update_positions()

    def _clear_marks(self):
        """Strip every § payload marker from the request and body editors."""
        for ed in (self.req, self.body):
            if "§" in ed.toPlainText():
                ed.setPlainText(ed.toPlainText().replace("§", ""))
        self._update_positions()

    def showEvent(self, e):
        super().showEvent(e)
        self._refresh_scope()

    # ---------------------------------------------------------- helpers
    def _refresh_scope(self):
        eng = self.win.engagement
        if eng and eng.scope:
            self.scope_lbl.setText(f"Authorized scope — <b>{escape(eng.name)}</b>: {escape(', '.join(eng.scope))}")
        elif eng:
            self.scope_lbl.setText(f"Engagement <b>{escape(eng.name)}</b> has no scope set. Add a target scope "
                                   "(toolbar → engagement) before testing.")
        else:
            self.scope_lbl.setText("No engagement selected. Active testing requires an authorized engagement with "
                                   "a target scope (toolbar, left of the address bar).")

    def _live(self):
        """Parse the raw request editor (line 1 = 'METHOD url', rest = headers) and the body pane.
        Returns (method, url, headers_text, body)."""
        method, url, headers = split_request(self.req.toPlainText())
        return method, url, headers, self.body.toPlainText()

    def _templates(self):
        """The three fuzzable parts (url, headers, body) — each may carry §marks§."""
        _m, url, headers, body = self._live()
        return url, headers, body

    def _update_positions(self):
        n = sum(fuzzer.positions(t) for t in self._templates())
        self._update_status()
        return n

    def _payload_lines(self):
        return [ln for ln in self.payloads.toPlainText().splitlines() if ln.strip() != ""]

    def _append_payloads(self, lines):
        if not lines:
            return
        cur = self.payloads.toPlainText()
        prefix = cur + ("\n" if cur and not cur.endswith("\n") else "")
        self.payloads.setPlainText(prefix + "\n".join(lines))

    def _add_list(self, name):
        from ..security import payloads as _pl
        self._append_payloads(_pl.LISTS.get(name, []))

    def _add_numbers(self):
        from PySide6.QtWidgets import QInputDialog
        from ..security import payloads as _pl
        txt, ok = QInputDialog.getText(self, "Number payloads",
                                       "Range as from,to[,step] (e.g. 1,100 or 0,1000,10):")
        if not ok or not txt.strip():
            return
        parts = [p.strip() for p in txt.replace("-", ",").split(",") if p.strip() != ""]
        try:
            a, b = int(parts[0]), int(parts[1])
            step = int(parts[2]) if len(parts) > 2 else 1
        except (ValueError, IndexError):
            QMessageBox.information(self, "Number payloads", "Enter a range like 1,100 or 0,1000,10.")
            return
        self._append_payloads(_pl.numbers(a, b, step)[:5000])   # cap to keep the list manageable

    def _update_budget(self):
        self._update_status()

    def _update_status(self):
        n_pos = sum(fuzzer.positions(t) for t in self._templates())
        n_pay = len(self._payload_lines())
        eff = min(n_pay, self.maxreq.value(), fuzzer.MAX_REQUESTS_CEILING)
        cap = " · budget-capped" if eff < n_pay else ""
        self.status_line.setText(
            f"{n_pos} payload position{'' if n_pos == 1 else 's'} · "
            f"will send <b>{eff}</b> of {n_pay} payload{'' if n_pay == 1 else 's'}{cap}")

    def _load_payloads(self):
        path, _ = QFileDialog.getOpenFileName(self, "Load payload list", "", "Text files (*.txt);;All files (*)")
        if path:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    self.payloads.setPlainText(fh.read())
            except OSError as e:
                QMessageBox.warning(self, "Payloads", f"Could not read file: {e}")

    # ---------------------------------------------------------- run / stop
    def _start(self):
        if self._running:
            return
        method, url, _hdrs, _body = self._live()
        url = url.strip()
        host = urlparse(url).hostname or ""
        if not host:
            QMessageBox.information(self, "Intruder", "Enter a target URL first.")
            return
        if self._update_positions() == 0:
            QMessageBox.information(self, "Intruder", "Add at least one payload position: wrap it in §marks§, "
                                                      "e.g. https://target/search?q=§FUZZ§")
            return
        payloads = self._payload_lines()
        if not payloads:
            QMessageBox.information(self, "Intruder", "Add at least one payload (one per line).")
            return
        eng = self.win.engagement
        if not eng or not eng.scope:
            QMessageBox.warning(self, "Authorization required",
                                "Active testing requires an engagement with a target scope. Create or select one "
                                "(toolbar) and add the target to its scope before running the Intruder.")
            return
        in_scope = lambda h: bool(eng.in_scope(h))  # noqa: E731
        if not in_scope(host):
            QMessageBox.warning(self, "Out of scope",
                                f"{host} is not in the scope of engagement '{eng.name}'. The Intruder only tests "
                                "in-scope hosts. Add it to the engagement scope if you are authorized to test it.")
            return
        eff = min(len(payloads), self.maxreq.value())
        ok = QMessageBox.question(
            self, "Confirm authorized test",
            f"Send up to <b>{eff}</b> requests to <b>{escape(host)}</b> at {self.rate.value():.1f} req/s?\n\n"
            "Only test systems you are explicitly authorized to test.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if ok != QMessageBox.StandardButton.Yes:
            return

        self._stop = False
        self._running = True
        self._results = []
        self._n = 0
        self.table.setSortingEnabled(False)
        self.table.clear()
        self.b_start.setEnabled(False)
        self.b_stop.setEnabled(True)
        self.progress.setRange(0, eff)
        self.progress.setValue(0)
        self.summary.setText("Running…")
        u, h, b = self._templates()
        rate, maxreq = self.rate.value(), self.maxreq.value()
        px, verify = self.win.proxies(), self.win.verify_tls()

        def worker():
            return fuzzer.run(method, u, h, b, payloads, in_scope=in_scope, rate_per_sec=rate,
                              max_requests=maxreq, proxies=px, verify=verify,
                              on_result=lambda r: self.result.emit(r), should_stop=lambda: self._stop)

        def finished(okk, res):
            self._running = False
            self.b_start.setEnabled(True)
            self.b_stop.setEnabled(False)
            self.table.setSortingEnabled(True)
            if okk:
                self.summary.setText(f"Done — sent {res.get('sent', 0)} request(s)"
                                     + (" · budget reached" if res.get("capped") else "")
                                     + (" · stopped" if self._stop else ""))
                self._highlight_outliers()
            else:
                self.summary.setText(f"Failed: {res}")
                QMessageBox.warning(self, "Intruder", f"Attack failed:\n{res}")
        self.win.runner.run(worker, finished)

    def _highlight_outliers(self):
        """After an attack, bold the rows whose response length or status differs from the common value —
        that's usually where the interesting payload landed (a different page, an error, a successful login)."""
        from collections import Counter
        from PySide6.QtGui import QFont
        rows = [self.table.topLevelItem(i) for i in range(self.table.topLevelItemCount())]
        if len(rows) < 4:
            return
        lengths, statuses = Counter(), Counter()
        for it in rows:
            r = it.data(0, Qt.ItemDataRole.UserRole) or {}
            lengths[r.get("length")] += 1
            statuses[r.get("status")] += 1
        modal_len = lengths.most_common(1)[0][0]
        modal_status = statuses.most_common(1)[0][0]
        n_out = 0
        for it in rows:
            r = it.data(0, Qt.ItemDataRole.UserRole) or {}
            len_out = r.get("length") != modal_len
            stat_out = r.get("status") != modal_status
            if len_out or stat_out:
                n_out += 1
                f = it.font(0)
                f.setBold(True)
                for c in range(it.columnCount()):
                    it.setFont(c, f)
                if len_out:
                    it.setForeground(3, QBrush(QColor("#f0883e")))
        if n_out:
            self.summary.setText(self.summary.text() + f" · {n_out} stand out (length/status differs)")

    def _stop_now(self):
        self._stop = True
        self.b_stop.setEnabled(False)
        self.summary.setText("Stopping after the current request…")

    def _on_result(self, r):
        self._results.append(r)
        self._n += 1
        self.progress.setValue(self._n)
        status = r.get("status")
        row = _SortItem([str(self._n), r.get("payload", ""), str(status) if status is not None else "ERR",
                         str(r.get("length", 0)), str(r.get("ms", 0)),
                         r.get("location") or r.get("error") or ""])
        if status:
            row.setForeground(2, QBrush(QColor(STATUS_COLOR.get(status // 100, "#8d8d8d"))))
        else:
            row.setForeground(2, QBrush(QColor("#8d8d8d")))
        row.setData(0, Qt.ItemDataRole.UserRole, r)
        self.table.addTopLevelItem(row)
        self._filter_row(row)
        self.summary.setText(f"{self._n} sent")

    def _apply_filter(self):
        for i in range(self.table.topLevelItemCount()):
            self._filter_row(self.table.topLevelItem(i))

    def _filter_row(self, row):
        f = self.filter.text().lower().strip()
        hay = " ".join(row.text(c) for c in range(row.columnCount())).lower()
        row.setHidden(bool(f) and f not in hay)

    def _current(self):
        it = self.table.currentItem()
        return it.data(0, Qt.ItemDataRole.UserRole) if it else None

    def _concrete(self, r):
        p = r.get("payload", "")
        u, h, b = self._templates()
        return (fuzzer.apply_payload(u, p), fuzzer.apply_payload(h, p), fuzzer.apply_payload(b, p))

    def _to_repeater(self):
        r = self._current()
        if not r:
            return
        u, h, b = self._concrete(r)
        method, _u, _h, _b = self._live()
        self.win.security.tools_tab.load_request(method, u, tools.parse_headers(h), b or "")
        self.win.security.show_tab("Tools")

    def _menu(self, pos):
        it = self.table.itemAt(pos)
        if not it:
            return
        r = it.data(0, Qt.ItemDataRole.UserRole)
        m = QMenu(self)
        m.addAction("Send to Repeater", self._to_repeater)
        m.addAction("Add as finding…", lambda: self._add_finding(r))
        m.addAction("Copy payload", lambda: QGuiApplication.clipboard().setText(r.get("payload", "")))
        m.exec(self.table.viewport().mapToGlobal(pos))

    def _add_finding(self, r):
        u, h, b = self._concrete(r)
        method, _u, _h, _b = self._live()
        evidence = (f"Request: {method} {u}\n{h}\n\n{b}\n\n"
                    f"Response: status={r.get('status')} length={r.get('length')} time={r.get('ms')}ms "
                    f"{r.get('location') or r.get('error') or ''}").strip()
        self.win.add_finding_dialog(title=f"Intruder result: payload {r.get('payload','')[:40]}",
                                    severity="info", url=u, description="Captured during authorized Intruder testing.",
                                    evidence=evidence)
