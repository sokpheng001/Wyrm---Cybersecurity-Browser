#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/tools.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Security panel → Tools: Decoder, JWT, Hash, Repeater, Match & Replace, Comparer, Sequencer, AI Triage."""
from __future__ import annotations

import json
from html import escape
from urllib.parse import quote, urlparse

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut, QTextOption
from PySide6.QtWidgets import QButtonGroup, QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QSplitter, QStackedWidget, QTabBar, QTextBrowser, QToolButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

# split_request / compose_request are shared (also used by Intruder and the Proxy intercept editor).
from .common import BodyHighlighter, RawRequestHighlighter, _format_response, _pane, compose_request, mono, split_request
from ..security import reqexport, tools
from ..widgets import SkeletonOverlay, WrapRow


class _Cancelled(Exception):
    """Raised inside an exploit oracle when the user presses Stop, to unwind the extraction loop."""


# =================================================================== Tools
class ToolsTab(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self._confirmed_hosts: set[str] = set()  # out-of-scope hosts the user already OK'd in the Repeater
        v = QVBoxLayout(self)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(6)
        # every sub-tool visible at once as a chip; the row wraps on a narrow panel (a dropdown hid 8 tools, and
        # plain tabs overflowed). Ordered by how often they're used in a test.
        from .toolnav import SUBTOOLS
        chips = QWidget(objectName="ToolChips")
        flow = WrapRow(hspacing=6, vspacing=6)
        self._chip_flow = flow   # keep the Python layout alive: Qt calls its overridden methods
        self._chips: dict[str, QPushButton] = {}
        self._chip_group = QButtonGroup(self)
        self._chip_group.setExclusive(True)
        self._stack = QStackedWidget()
        self._tool_names = []
        for name, builder in (("Repeater", self._repeater), ("Decoder", self._decoder), ("JWT", self._jwt),
                              ("Hash", self._hash), ("Comparer", self._comparer), ("Sequencer", self._sequencer),
                              ("Match & Replace", self._rewrite), ("Exploit", self._exploit),
                              ("AI Triage", self._triage)):
            self._stack.addWidget(builder())
            self._tool_names.append(name)
            b = QPushButton(name.replace("&", "&&"), objectName="ToolChip")
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setToolTip(SUBTOOLS["Tools"].get(name, ("",))[0])
            b.clicked.connect(lambda _c=False, n=name: self._select_tool(n))
            self._chip_group.addButton(b)
            self._chips[name] = b
            flow.addWidget(b)
        chips.setLayout(flow)
        v.addWidget(chips)
        v.addWidget(self._stack, 1)
        settings = getattr(win, "settings", None)
        last = settings.value("tools/last", "Repeater") if settings is not None else "Repeater"
        self._select_tool(last if last in self._tool_names else "Repeater", remember=False)

    def current_tool(self) -> str:
        """Name of the sub-tool in view (Repeater, Decoder…), for the panel's "?" docs link."""
        i = self._stack.currentIndex()
        return self._tool_names[i] if 0 <= i < len(self._tool_names) else ""

    def _select_tool(self, name, remember=True):
        if name not in self._tool_names:
            return
        self._stack.setCurrentIndex(self._tool_names.index(name))
        self._chips[name].setChecked(True)
        settings = getattr(self.win, "settings", None)
        if remember and settings is not None:
            settings.setValue("tools/last", name)   # reopen on the sub-tool used last

    def send_to_decoder(self, text: str):
        """Open the Decoder with `text` filled in and smart-decoded (used by the page's 'Decode selection')."""
        self._select_tool("Decoder")
        self.d_in.setPlainText(text or "")
        self._smart()
        self.win.security.show_tab("Tools")

    def send_to_hash(self, text: str):
        """Open the Hash tool with `text` filled in (identify a hash / hash the text)."""
        self._select_tool("Hash")
        self.h_in.setText((text or "").strip())
        self.win.security.show_tab("Tools")

    # ---------------------------------------------------------------- AI Triage (scope-gated, HITL)
    def _triage(self):
        w = QWidget()
        v = QVBoxLayout(w)
        self.tr_scope = QLabel("")
        self.tr_scope.setObjectName("Muted")
        self.tr_scope.setWordWrap(True)
        v.addWidget(self.tr_scope)
        self.tr_in = mono(QPlainTextEdit())
        self.tr_in.setPlaceholderText("Paste an HTTP request/response pair, API schema, or source code to triage…")
        v.addWidget(self.tr_in, 1)
        row = QHBoxLayout()
        b_load = QPushButton("Load last Repeater request")
        b_load.setToolTip("Copy the request currently open in the Repeater into the box above")
        b_load.clicked.connect(lambda: self.tr_in.setPlainText(
            (lambda m, u, h, b: f"{m} {u}\n{h}\n\n{b}")(*self._r_live())))
        self.tr_go = QPushButton("Analyze (non-destructive)")
        self.tr_go.setObjectName("Primary")
        self.tr_go.setToolTip("Ask the configured AI model to triage this input — reads only, sends no requests")
        self.tr_go.clicked.connect(self._do_triage)
        row.addWidget(b_load)
        row.addStretch(1)
        row.addWidget(self.tr_go)
        v.addLayout(row)
        self.tr_out = QTextBrowser()
        self.tr_out.setOpenLinks(False)
        v.addWidget(self.tr_out, 1)
        self.tr_busy = SkeletonOverlay(self.tr_out)
        return w

    def _do_triage(self):
        from ..security import triage
        eng = self.win.engagement
        scope = ", ".join(eng.scope) if eng and eng.scope else ""
        self.tr_scope.setText(f"Authorized scope: <b>{escape(scope) or 'none set — set an engagement scope first'}</b> · "
                              "analysis only, no requests are sent, benign verification steps only.")
        from ..security import aiproviders
        cfg = aiproviders.config_from_settings(self.win.settings)
        try:
            aiproviders.validate(cfg)
        except aiproviders.AIError as e:
            self.tr_out.setHtml(f"<p>{escape(e.reason)}</p><p style='color:#8d8d8d'>Any provider works — Claude, "
                                "OpenAI, Gemini, OpenRouter, a local Ollama/LM Studio model or any OpenAI-compatible "
                                "endpoint: <b>Settings → General → AI model</b>.</p>")
            return
        self.tr_scope.setText(self.tr_scope.text() + f" · Model: <b>{escape(cfg.label())}</b>")
        content = self.tr_in.toPlainText()
        self.tr_go.setEnabled(False)
        self.tr_busy.start("Analyzing…")

        def done(ok, r):
            self.tr_go.setEnabled(True)
            self.tr_busy.stop()
            if ok:
                self.tr_out.setHtml("<pre style='white-space:pre-wrap'>" + escape(r) + "</pre>")
            else:
                status = getattr(r, "status", None)
                head = (f"HTTP {status}" if status else "Couldn't reach the AI endpoint") if status is not None \
                    else "Triage failed"
                reason = getattr(r, "reason", None) or str(r) or type(r).__name__
                self.tr_out.setHtml(f"<p style='color:#da1e28'><b>{escape(head)}</b> — {escape(reason)}</p>"
                                    "<p style='color:#8d8d8d'>Check Settings → General → AI model (Test connection).</p>")
        self.win.runner.run(lambda: triage.triage_with(cfg, content, scope), done)

    # ---------------------------------------------------------------- Exploit (proof-of-impact, scope-gated)
    def _exploit(self):
        from ..security import exploit
        w = QWidget()
        v = QVBoxLayout(w)
        v.setSpacing(6)
        # Authorization box — the legal notice + an explicit per-engagement confirmation gate.
        box = QWidget(objectName="ExploitGate")
        box.setStyleSheet("#ExploitGate{border:1px solid #da1e28;border-radius:6px;"
                          "background:rgba(218,30,40,0.06);} #ExploitGate QLabel{background:transparent;}")
        bv = QVBoxLayout(box)
        bv.setContentsMargins(10, 8, 10, 8)
        notice = QLabel("⚠ " + exploit.LEGAL_NOTICE)
        notice.setWordWrap(True)
        bv.addWidget(notice)
        self.exp_scope = QLabel("")
        self.exp_scope.setWordWrap(True)
        self.exp_scope.setObjectName("Muted")
        bv.addWidget(self.exp_scope)
        self.exp_ok = QCheckBox("I am authorized to test this target in the current engagement")
        self.exp_ok.toggled.connect(self._exp_sync)
        bv.addWidget(self.exp_ok)
        v.addWidget(box)

        top = QHBoxLayout()
        top.addWidget(QLabel("Proof"))
        self.exp_mode = QComboBox()
        self.exp_mode.addItems(["SQLi — blind data extraction", "SSRF — prove internal reach"])
        self.exp_mode.currentIndexChanged.connect(lambda i: self.exp_stack.setCurrentIndex(i))
        top.addWidget(self.exp_mode)
        use = QPushButton("Use current page")
        use.setToolTip("Fill the URL below from the page open in the active browser tab")
        use.clicked.connect(self._exp_use_current)
        top.addWidget(use)
        top.addStretch(1)
        v.addLayout(top)

        # Shared request template — mark the injection/target point with § .
        self.exp_method = QComboBox()
        self.exp_method.addItems(["GET", "POST", "PUT", "PATCH", "DELETE"])
        self.exp_method.setEditable(True)
        self.exp_url = mono(QLineEdit())
        self.exp_url.setPlaceholderText("https://target/item?id=§   — put § where the payload goes")
        self.exp_url.textChanged.connect(lambda _t: self._exp_sync())
        r1 = QHBoxLayout()
        r1.addWidget(self.exp_method)
        r1.addWidget(self.exp_url, 1)
        v.addLayout(r1)
        self.exp_headers = mono(QPlainTextEdit())
        self.exp_headers.setPlaceholderText("Header: value (one per line) — § may appear here too")
        self.exp_headers.setMaximumHeight(60)
        v.addWidget(self.exp_headers)
        self.exp_body = mono(QPlainTextEdit())
        self.exp_body.setPlaceholderText("Request body — § may appear here too (e.g. a POST parameter)")
        self.exp_body.setMaximumHeight(60)
        v.addWidget(self.exp_body)

        self.exp_stack = QStackedWidget()
        self.exp_stack.addWidget(self._exp_sqli_cfg())
        self.exp_stack.addWidget(self._exp_ssrf_cfg())
        v.addWidget(self.exp_stack)

        run = QHBoxLayout()
        self.exp_run = QPushButton("Run proof")
        self.exp_run.setObjectName("Primary")
        self.exp_run.setToolTip("Send the benign proof-of-impact probes against the §-marked point (scope-gated)")
        self.exp_run.clicked.connect(self._exp_run)
        self.exp_stop = QPushButton("Stop")
        self.exp_stop.setEnabled(False)
        self.exp_stop.setToolTip("Stop the running proof")
        self.exp_stop.clicked.connect(lambda: setattr(self, "_exp_cancel", True))
        self.exp_add = QPushButton("Add to findings")
        self.exp_add.setEnabled(False)
        self.exp_add.setToolTip("Record this proven result as a finding in the report")
        self.exp_add.clicked.connect(self._exp_add_finding)
        run.addWidget(self.exp_run)
        run.addWidget(self.exp_stop)
        run.addStretch(1)
        run.addWidget(self.exp_add)
        v.addLayout(run)
        self.exp_out = QTextBrowser()
        self.exp_out.setOpenLinks(False)
        v.addWidget(self.exp_out, 1)
        self.exp_busy = SkeletonOverlay(self.exp_out)
        self._exp_cancel = False
        self._exp_result = None
        self._exp_sync()
        return w

    def _exp_sqli_cfg(self):
        from ..security import exploit
        w = QWidget()
        g = QVBoxLayout(w)
        g.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(QLabel("DBMS"))
        self.exp_dbms = QComboBox()
        self.exp_dbms.addItems(list(exploit.SQLI_DBMS.keys()))
        row.addWidget(self.exp_dbms)
        row.addWidget(QLabel("Extract"))
        self.exp_what = QComboBox()
        self.exp_what.addItems(["banner", "user", "db"])
        row.addWidget(self.exp_what)
        row.addStretch(1)
        g.addLayout(row)
        self.exp_inj = mono(QLineEdit("' AND {cond}-- -"))
        self.exp_inj.setToolTip("Injection template; {cond} is replaced with the boolean oracle expression. "
                                "For time-based, use e.g.  ' AND IF({cond},SLEEP(2),0)-- -")
        g.addWidget(self.exp_inj)
        orc = QHBoxLayout()
        orc.addWidget(QLabel("TRUE when response"))
        self.exp_orc = QComboBox()
        self.exp_orc.addItems(["contains text", "status is", "slower than (ms)"])
        orc.addWidget(self.exp_orc)
        self.exp_orc_val = mono(QLineEdit())
        self.exp_orc_val.setPlaceholderText("marker text / 200 / 1500")
        orc.addWidget(self.exp_orc_val, 1)
        g.addLayout(orc)
        hint = QLabel("Encodes the payload for the URL automatically. Recovers a read-only value "
                      "(version/user/db) one character at a time — proof, not mass data.")
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        g.addWidget(hint)
        self.exp_enc = QCheckBox("URL-encode the payload")
        self.exp_enc.setChecked(True)
        g.addWidget(self.exp_enc)
        return w

    def _exp_ssrf_cfg(self):
        w = QWidget()
        g = QVBoxLayout(w)
        g.setContentsMargins(0, 0, 0, 0)
        self.exp_oob = mono(QLineEdit())
        self.exp_oob.setPlaceholderText("OOB canary URL (optional) — copy one from the OOB Interactions tab")
        g.addWidget(self.exp_oob)
        hint = QLabel("Points a confirmed SSRF at an out-of-band canary and at cloud-metadata / localhost "
                      "targets, then reports which answered — proof the server reaches internal networks. "
                      "Put § where the URL goes in the request above.")
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        g.addWidget(hint)
        return w

    def _exp_host(self) -> str:
        return urlparse(self.exp_url.text().strip()).hostname or ""

    def _exp_sync(self):
        """Keep the authorization state and Run button in step with scope + the confirmation checkbox."""
        from ..security import exploit
        host = self._exp_host()
        allowed, reason = exploit.authorize(getattr(self.win, "engagement", None), host)
        if allowed:
            self.exp_scope.setText(f"✓ “{host}” is in scope. Proof will be recorded.")
        else:
            self.exp_scope.setText("⛔ " + reason)
        self.exp_run.setEnabled(bool(allowed and self.exp_ok.isChecked()))

    def _exp_use_current(self):
        view = self.win.current_view()
        url = view.url().toString() if view else ""
        if url.startswith(("http://", "https://")):
            self.exp_url.setText(url)

    def _exp_oracle(self, cfg, cond: str):
        """Issue one injected request and return the boolean the oracle reports. Raises _Cancelled on Stop."""
        if self._exp_cancel:
            raise _Cancelled()
        payload = cfg["inj"].replace("{cond}", cond)
        if cfg["enc"]:
            payload = quote(payload, safe="")
        marker = "§"
        url = cfg["url"].replace(marker, payload)
        headers = cfg["headers"].replace(marker, payload)
        body = cfg["body"].replace(marker, payload)
        cfg["count"][0] += 1
        r = tools.timed_request(cfg["method"], url, tools.parse_headers(headers), body,
                                cfg["proxies"], cfg["verify"])
        kind, val = cfg["orc_kind"], cfg["orc_val"]
        if kind == "contains text":
            return val in r["body"]
        if kind == "status is":
            return str(r["status"]) == val.strip()
        return r["ms"] > float(val or "0")   # slower than (ms) — time-based

    def _exp_run(self):
        from ..security import exploit
        host = self._exp_host()
        allowed, reason = exploit.authorize(getattr(self.win, "engagement", None), host)
        if not (allowed and self.exp_ok.isChecked()):
            QMessageBox.warning(self, "Not authorized", reason or "Tick the authorization box first.")
            return
        mode = self.exp_mode.currentIndex()
        cfg = {"method": self.exp_method.currentText(), "url": self.exp_url.text().strip(),
               "headers": self.exp_headers.toPlainText(), "body": self.exp_body.toPlainText(),
               "proxies": self.win.proxies(), "verify": self.win.verify_tls(), "count": [0]}
        if "§" not in (cfg["url"] + cfg["headers"] + cfg["body"]):
            QMessageBox.warning(self, "No injection point", "Mark where the payload goes with § in the URL, "
                                "headers or body.")
            return
        self._exp_cancel = False
        self._exp_result = None
        self.exp_add.setEnabled(False)
        self.exp_run.setEnabled(False)
        self.exp_stop.setEnabled(True)
        self.exp_busy.start("Running proof — sending probes…")
        if mode == 0:
            cfg.update(dbms=self.exp_dbms.currentText(), what=self.exp_what.currentText(),
                       inj=self.exp_inj.text(), enc=self.exp_enc.isChecked(),
                       orc_kind=self.exp_orc.currentText(), orc_val=self.exp_orc_val.text())
            self.win.runner.run(lambda: self._exp_sqli_work(cfg), self._exp_done)
        else:
            cfg.update(oob=self.exp_oob.text().strip())
            self.win.runner.run(lambda: self._exp_ssrf_work(cfg), self._exp_done)

    def _exp_sqli_work(self, cfg) -> dict:
        from ..security import exploit
        d = exploit.SQLI_DBMS[cfg["dbms"]]
        expr = exploit.sqli_probe_expr(cfg["dbms"], cfg["what"])
        length_expr = d["length"].format(expr=expr)
        # Calibrate: the oracle must tell a true condition from a false one, or extraction is meaningless.
        if not self._exp_oracle(cfg, "1=1") or self._exp_oracle(cfg, "1=2"):
            return {"ok": False, "title": "SQLi proof",
                    "evidence": "The oracle could not tell a TRUE condition (1=1) from a FALSE one (1=2). "
                                "Check the injection point (§), the injection template, and the TRUE-when rule.",
                    "count": cfg["count"][0]}
        length_gt = lambda n: self._exp_oracle(cfg, f"{length_expr}>{n}")
        code_gt = lambda i, v: self._exp_oracle(cfg, f"{d['asc'].format(expr=expr, i=i)}>{v}")
        value = exploit.recover_string(length_gt, code_gt, max_len=64)
        ev = (f"Blind SQL injection confirmed and {cfg['what']} extracted read-only from the {cfg['dbms']} "
              f"database:\n\n    {cfg['what']} = {value!r}\n\nvia {cfg['count'][0]} boolean probes "
              f"(template: {cfg['inj']}). This is proof of impact — no data was altered or dumped at scale.")
        return {"ok": bool(value), "title": f"SQL injection — {cfg['what']} extracted ({cfg['dbms']})",
                "evidence": ev, "data": {"value": value, "dbms": cfg["dbms"], "what": cfg["what"]},
                "severity": "high", "count": cfg["count"][0], "url": cfg["url"]}

    def _exp_ssrf_work(self, cfg) -> dict:
        from ..security import exploit
        rows, reached = [], []
        for t in exploit.ssrf_proof_targets(cfg["oob"] or None):
            if self._exp_cancel:
                break
            tgt = quote(t["url"], safe="") if cfg.get("enc", True) else t["url"]
            url = cfg["url"].replace("§", tgt)
            headers = cfg["headers"].replace("§", tgt)
            body = cfg["body"].replace("§", tgt)
            cfg["count"][0] += 1
            try:
                r = tools.timed_request(cfg["method"], url, tools.parse_headers(headers), body,
                                        cfg["proxies"], cfg["verify"])
                hit = r["status"] == 200 and r["len"] > 0
                rows.append(f"{'✓' if hit else '·'} {t['name']}: HTTP {r['status']}, {r['len']} bytes, "
                            f"{int(r['ms'])} ms — {t['impact']}")
                if hit:
                    reached.append(t["name"])
            except Exception as e:  # noqa: BLE001
                rows.append(f"· {t['name']}: no response ({e}) — {t['impact']}")
        oob_note = ("\n\nAlso check the OOB Interactions tab: a hit on the canary proves SSRF even with no "
                    "response shown." if cfg["oob"] else "")
        ev = ("SSRF proof — the server was asked to fetch internal targets:\n\n  " + "\n  ".join(rows)
              + oob_note)
        return {"ok": bool(reached), "title": "SSRF — internal target reached" if reached else "SSRF proof attempt",
                "evidence": ev, "data": {"reached": reached}, "severity": "high",
                "count": cfg["count"][0], "url": cfg["url"]}

    def _exp_done(self, ok, res):
        self.exp_busy.stop()
        self.exp_stop.setEnabled(False)
        self._exp_sync()
        if not ok:
            if isinstance(res, _Cancelled):
                self.exp_out.setHtml("<p style='color:#8d8d8d'>Stopped.</p>")
            else:
                self.exp_out.setHtml(f"<pre style='color:#da1e28'>Error: {escape(str(res))}</pre>")
            return
        self._exp_result = res
        col = "#24a148" if res["ok"] else "#8d8d8d"
        head = "✓ Proven" if res["ok"] else "Not proven"
        self.exp_out.setHtml(
            f"<p style='color:{col}'><b>{head}</b> — {escape(res['title'])} "
            f"<span style='color:#8d8d8d'>({res.get('count', 0)} requests)</span></p>"
            f"<pre style='white-space:pre-wrap'>{escape(res['evidence'])}</pre>")
        self.exp_add.setEnabled(bool(res["ok"]))

    def _exp_add_finding(self):
        res = self._exp_result
        if not res:
            return
        self.win.add_finding_dialog(title=res["title"], severity=res.get("severity", "high"),
                                    url=res.get("url", ""),
                                    description="Confirmed by Wyrm's proof-of-impact exploitation (scope-gated).",
                                    evidence=res["evidence"])

    # ---------------------------------------------------------------- Comparer
    def _comparer(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.addWidget(QLabel("Diff two requests/responses word-by-word (paste or send from Repeater/Traffic)."))
        split = QSplitter(Qt.Orientation.Horizontal)
        self.cmp_a = mono(QPlainTextEdit())
        self.cmp_a.setPlaceholderText("A")
        self.cmp_b = mono(QPlainTextEdit())
        self.cmp_b.setPlaceholderText("B")
        split.addWidget(self.cmp_a)
        split.addWidget(self.cmp_b)
        v.addWidget(split, 1)
        row = QHBoxLayout()
        b = QPushButton("Compare")
        b.setObjectName("Primary")
        b.setToolTip("Diff the two sides and highlight what changed")
        b.clicked.connect(self._do_compare)
        row.addWidget(b)
        row.addWidget(QLabel("View"))
        self.cmp_mode = QComboBox()
        self.cmp_mode.addItems(["Side by side (lines)", "Inline (words)"])
        self.cmp_mode.currentIndexChanged.connect(lambda _i: self._do_compare())
        row.addWidget(self.cmp_mode)
        row.addStretch(1)
        v.addLayout(row)
        self.cmp_out = QTextBrowser()
        v.addWidget(self.cmp_out, 1)
        return w

    _DEL_BG = "rgba(218,30,40,.28)"
    _INS_BG = "rgba(36,161,72,.28)"

    def _do_compare(self):
        a, b = self.cmp_a.toPlainText(), self.cmp_b.toPlainText()
        st = tools.diff_stats(a, b)
        head = (f"<p style='color:#8d8d8d;margin:0 0 6px'>Similarity {st['ratio']}% · "
                f"A {st['len_a']} chars · B {st['len_b']} chars</p>")
        if self.cmp_mode.currentIndex() == 0:
            self.cmp_out.setHtml(head + self._side_by_side_html(a, b))
        else:
            self.cmp_out.setHtml(head + self._inline_html(a, b))

    def _inline_html(self, a, b):
        parts = ["<pre style='white-space:pre-wrap;margin:0'>"]
        for op, text in tools.word_diff(a, b):
            t = escape(text)
            if op == "equal":
                parts.append(t)
            elif op == "insert":
                parts.append(f"<span style='background:{self._INS_BG}'>{t}</span>")
            else:  # delete
                parts.append(f"<span style='background:{self._DEL_BG};text-decoration:line-through'>{t}</span>")
        parts.append("</pre>")
        return "".join(parts)

    def _side_by_side_html(self, a, b):
        def cell(no, text, bg):
            n = "" if no is None else str(no)
            body = "" if text is None else escape(text).replace(" ", "&nbsp;")
            style = f"background:{bg};" if bg else ""
            return (f"<td style='color:#8d8d8d;text-align:right;padding:0 6px;user-select:none'>{n}</td>"
                    f"<td style='{style}white-space:pre-wrap;padding:0 6px;width:50%'>{body}</td>")
        rows = ["<table style='border-collapse:collapse;width:100%;font-family:monospace;font-size:12.5px'>"]
        bg = {"delete": (self._DEL_BG, ""), "insert": ("", self._INS_BG),
              "replace": (self._DEL_BG, self._INS_BG), "equal": ("", "")}
        for r in tools.line_diff(a, b):
            lb, rb = bg[r["kind"]]
            rows.append("<tr>" + cell(r["lno_a"], r["left"], lb) + cell(r["lno_b"], r["right"], rb) + "</tr>")
        rows.append("</table>")
        return "".join(rows)

    # ---------------------------------------------------------------- Sequencer
    def _sequencer(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.addWidget(QLabel("Assess the randomness of session / CSRF / reset tokens. Paste tokens, one per line."))
        self.seq_in = mono(QPlainTextEdit())
        self.seq_in.setPlaceholderText("one token per line…")
        v.addWidget(self.seq_in, 1)
        b = QPushButton("Analyze randomness")
        b.setObjectName("Primary")
        b.setToolTip("Estimate the entropy / predictability of the pasted tokens")
        b.clicked.connect(self._do_sequence)
        v.addWidget(b)
        self.seq_out = QTextBrowser()
        v.addWidget(self.seq_out, 1)
        return w

    def _do_sequence(self):
        r = tools.analyze_tokens(self.seq_in.toPlainText().splitlines())
        if r.get("error"):
            self.seq_out.setHtml(f"<p style='color:#da1e28'>{escape(r['error'])}</p>")
            return
        vq = r["quality_pct"]
        color = "#24a148" if vq >= 85 else "#ff832b" if vq >= 60 else "#da1e28"
        self.seq_out.setHtml(
            f"<p style='font-size:15px;color:{color};font-weight:600'>{escape(r['verdict'])}</p>"
            f"<p><b>{r['entropy_bits']} bits</b> of entropy (of ~{r['max_bits']} max) · quality {vq}%</p>"
            f"<p class='meta' style='color:#8d8d8d'>{r['count']} tokens · {r['duplicates']} duplicates · "
            f"length {r['common_length']}{'' if r['length_consistent'] else ' (varies)'} · "
            f"charset {r['charset_size']} chars</p>"
            f"<p class='meta' style='color:#8d8d8d'>Per-character entropy (bits): {escape(str(r['pos_entropy']))}</p>")

    def _decoder(self):
        w = QWidget()
        v = QVBoxLayout(w)
        self.d_in = mono(QPlainTextEdit())
        self.d_in.setPlaceholderText("Paste text to encode / decode")
        v.addWidget(self.d_in, 1)
        row = QHBoxLayout()
        self.d_op = QComboBox()
        self.d_op.addItems(list(tools.TRANSFORMS))
        row.addWidget(self.d_op, 1)
        d_tips = {"Apply": "Run the selected transform on the input",
                  "Smart decode": "Auto-detect and peel back layers of encoding (base64, URL, hex…)",
                  "↑ Use output": "Move the output back up into the input to chain another transform"}
        for label, fn in (("Apply", self._apply), ("Smart decode", self._smart), ("↑ Use output", self._swap)):
            b = QPushButton(label)
            b.setToolTip(d_tips[label])
            b.clicked.connect(fn)
            row.addWidget(b)
        v.addLayout(row)
        self.d_out = mono(QPlainTextEdit())
        self.d_out.setReadOnly(True)
        v.addWidget(self.d_out, 1)
        return w

    def _apply(self):
        self.d_out.setPlainText(tools.transform(self.d_op.currentText(), self.d_in.toPlainText()))

    def _smart(self):
        steps = tools.smart_decode(self.d_in.toPlainText())
        self.d_out.setPlainText("\n\n".join(f"── {name} ──\n{val}" for name, val in steps) or "Nothing to decode.")

    def _swap(self):
        out = self.d_out.toPlainText()
        if "── " in out:
            out = out.rsplit("──\n", 1)[-1]
        self.d_in.setPlainText(out)

    def _jwt(self):
        w = QWidget()
        v = QVBoxLayout(w)
        self.j_in = mono(QPlainTextEdit())
        self.j_in.setPlaceholderText("Paste a JWT (eyJ…)")
        self.j_in.setMaximumHeight(110)
        self.j_in.textChanged.connect(self._decode_jwt)
        v.addWidget(self.j_in)
        self.j_out = mono(QPlainTextEdit())
        self.j_out.setReadOnly(True)
        v.addWidget(self.j_out, 1)
        words = QHBoxLayout()
        words.addWidget(QLabel("Extra secrets"))
        self.j_words = mono(QLineEdit())
        self.j_words.setPlaceholderText("optional wordlist — comma or space separated")
        words.addWidget(self.j_words, 1)
        v.addLayout(words)
        self.j_pub = mono(QPlainTextEdit())
        self.j_pub.setPlaceholderText("RSA/EC public key (PEM) — for alg-confusion (RS→HS); paste the server's "
                                      "published key (JWKS / .well-known / cert)")
        self.j_pub.setMaximumHeight(72)
        v.addWidget(self.j_pub)
        brow = QHBoxLayout()
        self.j_crack = QPushButton("Crack HS secret")
        self.j_crack.setToolTip("Try to recover the HMAC signing secret from a wordlist (offline)")
        self.j_crack.clicked.connect(self._jwt_crack)
        self.j_none = QPushButton("Forge alg:none")
        self.j_none.setToolTip("Re-issue this token with alg:none (no signature) to test if the server accepts it")
        self.j_none.clicked.connect(self._jwt_forge_none)
        self.j_confusion = QPushButton("Forge RS→HS (alg-confusion)")
        self.j_confusion.setToolTip("Re-sign the token as HS256 using the server's public key — tests the RS→HS algorithm-confusion flaw")
        self.j_confusion.clicked.connect(self._jwt_forge_confusion)
        brow.addWidget(self.j_crack)
        brow.addWidget(self.j_none)
        brow.addWidget(self.j_confusion)
        brow.addStretch(1)
        v.addLayout(brow)
        return w

    def _jwt_crack(self):
        from ..security import authcrack
        t = self.j_in.toPlainText().strip()
        if not t:
            return
        extra = [s for s in re.split(r"[,\s]+", self.j_words.text().strip()) if s]
        secrets = list(dict.fromkeys(list(authcrack.DEFAULT_SECRETS) + extra))
        self.j_crack.setEnabled(False)
        self.j_crack.setText("Cracking…")

        def done(ok, res):
            self.j_crack.setEnabled(True)
            self.j_crack.setText("Crack HS secret")
            if ok and res:
                self.j_out.setPlainText(f"✓ SECRET CRACKED: {res!r}\n\nThis token is signed with a guessable "
                                        "HMAC secret — you can forge any claims. Rotate to a long random secret.\n\n"
                                        + self.j_out.toPlainText())
            elif ok:
                self.j_out.setPlainText("No secret found in the wordlist (tried "
                                        f"{len(secrets)}). Add more candidates in Extra secrets.\n\n"
                                        + self.j_out.toPlainText())
            else:
                QMessageBox.warning(self, "Crack failed", str(res))
        self.win.runner.run(lambda: authcrack.crack_hs(t, secrets), done)

    def _jwt_forge_none(self):
        from ..security import authcrack
        t = self.j_in.toPlainText().strip()
        if not t:
            return
        try:
            forged = authcrack.forge_alg_none(t)
        except Exception as e:  # noqa: BLE001
            QMessageBox.warning(self, "Can't forge", str(e))
            return
        QGuiApplication.clipboard().setText(forged)
        self.j_out.setPlainText(f"FORGED alg:none TOKEN (copied to clipboard):\n\n{forged}\n\n"
                                "Send it from Repeater to test whether the server accepts an unsigned token "
                                "(a server that does is critically broken).\n\n" + self.j_out.toPlainText())

    def _jwt_forge_confusion(self):
        from ..security import authcrack
        t = self.j_in.toPlainText().strip()
        if not t:
            return
        pub = self.j_pub.toPlainText().strip()
        if not pub:
            QMessageBox.information(self, "Public key needed",
                                    "Paste the server's RSA/EC public key (PEM) — the one it publishes (JWKS, a "
                                    "/.well-known document, or a TLS/signing certificate). Alg-confusion re-signs "
                                    "the token as HS256 using that public key as the HMAC secret.")
            return
        try:
            variants = authcrack.alg_confusion_variants(t, None, pub)   # keep the original claims for a clean proof
        except Exception as e:  # noqa: BLE001
            QMessageBox.warning(self, "Can't forge", str(e))
            return
        QGuiApplication.clipboard().setText(variants[0][1])
        blocks = "\n".join(f"— {lbl}:\n{tok}\n" for lbl, tok in variants)
        self.j_out.setPlainText(
            "FORGED RS→HS ALG-CONFUSION TOKENS (first variant copied to clipboard):\n\n" + blocks +
            "\nServers differ on the exact key bytes they HMAC-verify with, so try each variant from Repeater. "
            "If one is accepted, the server trusts the token's own alg header and verifies an attacker-signed "
            "HS256 token with its own public key — full token forgery from public material. Fix: pin the expected "
            "algorithm server-side.\n\n" + self.j_out.toPlainText())

    def _decode_jwt(self):
        t = self.j_in.toPlainText().strip()
        if not t:
            self.j_out.clear()
            return
        try:
            d = tools.decode_jwt(t)
            notes = list(d["notes"])
            weak = tools.jwt_weak_secret(t)   # offline HS* common-secret check
            if weak is not None:
                notes.insert(0, f"⚠ WEAK SIGNING SECRET: this token is signed with {weak!r} — forge/tamper at will. "
                                "Rotate to a long random secret.")
            self.j_out.setPlainText("NOTES\n" + "\n".join(f"• {n}" for n in notes) +
                                    "\n\nHEADER\n" + json.dumps(d["header"], indent=2) +
                                    "\n\nPAYLOAD\n" + json.dumps(d["payload"], indent=2) +
                                    f"\n\nSignature present: {d['signature_present']} (not verified)")
        except Exception as e:  # noqa: BLE001
            self.j_out.setPlainText(f"Can't decode: {e}")

    def _hash(self):
        w = QWidget()
        v = QVBoxLayout(w)
        self.h_in = mono(QLineEdit())
        self.h_in.setPlaceholderText("Paste a hash to identify, or text to hash")
        self.h_in.textChanged.connect(self._hash_update)
        v.addWidget(self.h_in)
        krow = QHBoxLayout()
        krow.addWidget(QLabel("HMAC key"))
        self.h_key = mono(QLineEdit())
        self.h_key.setPlaceholderText("optional — adds HMAC-* rows")
        self.h_key.textChanged.connect(self._hash_update)
        krow.addWidget(self.h_key, 1)
        v.addLayout(krow)
        self.h_out = mono(QPlainTextEdit())
        self.h_out.setReadOnly(True)
        v.addWidget(self.h_out, 1)
        return w

    def _hash_update(self):
        s = self.h_in.text()
        if not s:
            self.h_out.clear()
            return
        lines = ["IDENTIFY (if this is a hash)", "  " + " / ".join(tools.identify_hash(s))]
        from ..security import payloads as _pl
        hit = tools.crack_hint(s, _pl.LISTS.get("Common passwords", []) + _pl.LISTS.get("Common usernames", []))
        if hit:
            lines.append(f"  ⚠ WEAK: matches {hit[0]!r} ({hit[1].upper()}) — a known common password")
        lines += ["", "HASH OF THIS TEXT"]
        lines += [f"  {k:10} {v}" for k, v in tools.compute_hashes(s).items()]
        hm = tools.hmac_hashes(s, self.h_key.text())
        if hm:
            lines += ["", f"HMAC (key {self.h_key.text()!r})"]
            lines += [f"  {k:12} {v}" for k, v in hm.items()]
        self.h_out.setPlainText("\n".join(lines))

    def _repeater(self):
        w = QWidget()
        v = QVBoxLayout(w)
        # --- session tabs: each request is its own tab, like Burp/Caido Repeater, so opening a new
        #     one (or sending from Traffic) never overwrites an existing test. State is kept per tab.
        self.r_sessions: list[dict] = []
        self.r_current = -1
        self._r_switching = False
        tabrow = QHBoxLayout()
        tabrow.setSpacing(2)
        self.r_tabs = QTabBar()
        self.r_tabs.setTabsClosable(True)
        self.r_tabs.setExpanding(False)
        self.r_tabs.setElideMode(Qt.TextElideMode.ElideRight)
        self.r_tabs.setUsesScrollButtons(True)
        self.r_tabs.currentChanged.connect(self._r_tab_changed)
        self.r_tabs.tabCloseRequested.connect(self._r_close_tab)
        tabrow.addWidget(self.r_tabs, 1)
        r_add = QToolButton()
        r_add.setText("+")
        r_add.setToolTip("New Repeater tab")
        r_add.setFixedSize(26, 24)
        r_add.clicked.connect(lambda: self._r_new_session())
        tabrow.addWidget(r_add, 0)
        v.addLayout(tabrow)
        # Burp/Caido-style: the method + URL live on the FIRST line of the request editor (no separate combo/field),
        # so the whole HTTP request reads as one raw message. This row is just the actions.
        row = QHBoxLayout()
        row.setSpacing(8)
        self.r_send = QPushButton("Send")
        self.r_send.setObjectName("Primary")
        self.r_send.setToolTip("Send this request and show the response below  (Ctrl+Enter)")
        self.r_send.clicked.connect(self._send)
        row.addWidget(self.r_send)
        r_paste = QPushButton("Paste raw")
        r_paste.setToolTip("Fill this request from a raw HTTP request OR a curl command on the clipboard "
                           "(e.g. copied from Proxy/Burp, or the Network tab's 'Copy as cURL')")
        r_paste.clicked.connect(self._r_paste_raw)
        row.addWidget(r_paste)
        r_import = QPushButton("Import API")
        r_import.setToolTip("Import an OpenAPI/Swagger, Postman or GraphQL description and load a request into "
                            "the Repeater")
        r_import.clicked.connect(self._r_import_api)
        row.addWidget(r_import)
        row.addStretch(1)
        v.addLayout(row)

        pane = _pane  # shared helper: same spacing everywhere

        split = QSplitter(Qt.Orientation.Vertical)
        self.r_req = mono(QPlainTextEdit())   # line 1 = "METHOD url"; the rest = request headers (Burp-style)
        self.r_req.setPlaceholderText("GET https://target/api/…\nHeader: value (one per line)")
        self._req_hl = RawRequestHighlighter(self.r_req)   # colour the method/URL line and header names
        self.r_body = mono(QPlainTextEdit())
        self.r_body.setPlaceholderText("Request body")
        self._body_hl = BodyHighlighter(self.r_body)       # colour JSON / XML / form payloads
        for _ed in (self.r_req, self.r_body):              # Ctrl+Enter sends from the editor (Burp/Caido muscle memory)
            _sc = QShortcut(QKeySequence("Ctrl+Return"), _ed)
            _sc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            _sc.activated.connect(self._send)
        # Soft-wrap long lines so a minified payload / long URL flows onto the next line (Burp-style) instead of
        # scrolling off to the right. Wrap at a word boundary where possible, else anywhere.
        for _ed in (self.r_req, self.r_body):
            _ed.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
            _ed.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        # response area with a Raw / Preview toggle (Preview renders HTML with JavaScript OFF — safe)
        from PySide6.QtWebEngineWidgets import QWebEngineView
        from PySide6.QtWebEngineCore import QWebEngineSettings
        self.r_resp = mono(QTextBrowser())
        self.r_resp.setOpenLinks(False)
        self.r_preview = None  # web view created on first Preview click (keeps startup fast)
        self.r_resp_stack = QStackedWidget()
        self.r_resp_stack.addWidget(self.r_resp)
        self.r_busy = SkeletonOverlay(self.r_resp_stack)
        # Preview: spinner while the HTML (and its images/CSS) renders; a timer stops it if a resource hangs
        self._preview_timeout = QTimer(self, singleShot=True, interval=15000)
        self._preview_timeout.timeout.connect(self._preview_done)
        self.r_seg = {}

        def resp_toggle(head):
            tips = {"raw": "Show the raw response text (headers and body)",
                    "preview": "Render the response body as a page (JavaScript off — safe)"}
            for key, label in (("raw", "Raw"), ("preview", "Preview")):
                b = QPushButton(label)
                b.setObjectName("Segment")
                b.setCheckable(True)
                b.setFixedHeight(24)
                b.setMaximumWidth(80)
                b.setToolTip(tips[key])
                b.clicked.connect(lambda _c, k=key: self._resp_view(k))
                head.addWidget(b)
                self.r_seg[key] = b
            self.r_seg["raw"].setChecked(True)

        def body_tools(head):
            b = QPushButton("Beautify JSON")
            b.setObjectName("Segment")
            b.setFixedHeight(24)
            b.setMaximumWidth(110)
            b.setToolTip("Pretty-print the request body if it's JSON")
            b.clicked.connect(self._r_beautify_body)
            head.addWidget(b)

        split.addWidget(pane("Request", self.r_req))
        split.addWidget(pane("Request body", self.r_body, body_tools))
        split.addWidget(pane("Response", self.r_resp_stack, resp_toggle))
        split.setSizes([140, 80, 320])
        v.addWidget(split, 1)
        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self.r_follow = QCheckBox("Follow redirects")
        row2.addWidget(self.r_follow)
        row2.addStretch(1)
        # Group the three request actions in one container so they stay TOGETHER and wrap as a single unit when the
        # panel is narrow (the panel auto-wraps wide rows via make_rows_wrap; its own QHBoxLayout isn't re-wrapped
        # because its parent is this QWidget, not a box layout — so the three never split across lines).
        actions = QWidget()
        arow = QHBoxLayout(actions)
        arow.setContentsMargins(0, 0, 0, 0)
        arow.setSpacing(10)
        # Plain buttons in the app's normal colour — same as every other action button, at the standard height.
        scan = QPushButton("Active scan")
        scan.setToolTip("Audit this request for XSS / SQLi / SSTI / traversal / open redirect / CRLF (in-scope only)")
        scan.clicked.connect(lambda: self._r_active_scan())
        arow.addWidget(scan)
        self.r_race = QPushButton("Race ×20")
        self.r_race.setToolTip("Fire 20 copies of this request at once to test for a race condition (TOCTOU) — "
                               "e.g. redeeming a single-use coupon twice. In-scope targets only.")
        self.r_race.clicked.connect(self._r_race)
        arow.addWidget(self.r_race)
        # A themed QPushButton (not a bare QToolButton) so it matches the other buttons and gets a clean chevron
        # drop-down arrow (QPushButton::menu-indicator in the theme) instead of the platform's default triangle.
        copy = QPushButton("Copy as")
        copy.setToolTip("Copy this request as code for another tool (cURL, Python, fetch, PowerShell)")
        cmenu = QMenu(copy)
        for lang in reqexport.LANGS:
            cmenu.addAction(lang, lambda l=lang: self._r_copy_as(l))
        copy.setMenu(cmenu)
        # The themed chevron is drawn in the text colour (dark on a light theme), which disappears on this dark
        # button. Give Copy as its own WHITE chevron so the drop-down arrow is clearly visible.
        try:
            from pathlib import Path
            ui_dir = Path(self.win.data_dir) / "ui"
            ui_dir.mkdir(parents=True, exist_ok=True)
            wchev = ui_dir / "chevron-white.svg"
            if not wchev.exists():
                wchev.write_text("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'>"
                                 "<path d='M3 6l5 5 5-5' fill='none' stroke='#ffffff' stroke-width='1.4'/></svg>",
                                 encoding="utf-8")
            copy.setStyleSheet(
                f"QPushButton::menu-indicator{{image:url('{wchev.as_posix()}');subcontrol-origin:padding;"
                "subcontrol-position:right center;width:11px;height:11px;left:-8px;}")
        except Exception:   # noqa: BLE001 - if the asset can't be written, fall back to the themed chevron
            pass
        arow.addWidget(copy)
        row2.addWidget(actions)
        v.addLayout(row2)
        # relabel the active tab as the request line changes, so tabs stay recognizable
        self.r_req.textChanged.connect(self._r_relabel)
        self._r_new_session()  # start with one empty session
        return w

    # ---------------------------------------------------------------- raw request parse / compose
    def _r_live(self):
        """Parse the raw request editor (line 1 = 'METHOD url', rest = headers) and the body pane.
        Returns (method, url, headers_text, body)."""
        method, url, headers = split_request(self.r_req.toPlainText())
        return method, url, headers, self.r_body.toPlainText()

    @staticmethod
    def _r_compose(method, url, headers):
        return compose_request(method, url, headers)

    def _r_active_scan(self):
        method, url, headers, body = self._r_live()
        self.win.security.audit.scan_request(method, url, tools.parse_headers(headers), body)

    # ---------------------------------------------------------------- Repeater sessions
    def _r_label(self, method, url):
        host = urlparse(url).hostname or ""
        tail = ((host + (urlparse(url).path or "")).rstrip("/"))[:24]
        return (f"{method} {tail}".strip() if tail else f"{method} (empty)")

    def _r_blank(self):
        return {"method": "GET", "url": "", "headers": "", "body": "", "follow": False,
                "resp_html": "", "last_body": ""}

    def _r_capture(self):
        """Write the live editors into the current session dict."""
        if 0 <= self.r_current < len(self.r_sessions):
            s = self.r_sessions[self.r_current]
            s["method"], s["url"], s["headers"], s["body"] = self._r_live()
            s["follow"] = self.r_follow.isChecked()
            s["resp_html"] = self.r_resp.toHtml()
            s["last_body"] = getattr(self, "_last_body", "")

    def _r_restore(self, i):
        """Load session i into the live editors."""
        s = self.r_sessions[i]
        self.r_req.setPlainText(self._r_compose(s["method"], s["url"], s["headers"]))
        self.r_body.setPlainText(s["body"])
        self.r_follow.setChecked(s["follow"])
        self._last_body = s["last_body"]
        if s["resp_html"]:
            self.r_resp.setHtml(s["resp_html"])
        else:
            self.r_resp.clear()
        self._resp_view("raw")

    def _r_tab_changed(self, i):
        if self._r_switching or i < 0 or i >= len(self.r_sessions):
            return
        self.r_current = i
        self._r_switching = True   # suppress relabel churn while we repopulate the editors
        self._r_restore(i)
        self._r_switching = False

    def _r_new_session(self, method="GET", url="", headers="", body=""):
        self._r_capture()
        self.r_sessions.append({**self._r_blank(), "method": method or "GET",
                                "url": url, "headers": headers, "body": body})
        self._r_switching = True
        idx = self.r_tabs.addTab(self._r_label(method or "GET", url))
        self.r_tabs.setCurrentIndex(idx)
        self.r_current = idx
        self._r_restore(idx)
        self._r_switching = False

    def _r_close_tab(self, i):
        if i < 0 or i >= len(self.r_sessions):
            return
        if len(self.r_sessions) == 1:  # keep one tab alive — just reset it
            self.r_sessions[0] = self._r_blank()
            self._last_body = ""
            self._r_restore(0)
            self.r_tabs.setTabText(0, self._r_label("GET", ""))
            return
        del self.r_sessions[i]
        self._r_switching = True
        self.r_tabs.removeTab(i)
        self._r_switching = False
        self.r_current = self.r_tabs.currentIndex()
        if 0 <= self.r_current < len(self.r_sessions):
            self._r_restore(self.r_current)

    def _r_relabel(self):
        if self._r_switching:
            return
        if 0 <= self.r_current < self.r_tabs.count():
            method, url, _h, _b = self._r_live()
            self.r_tabs.setTabText(self.r_current, self._r_label(method, url))

    # ---------------------------------------------------------------- Match & Replace
    def _rewrite(self):
        from ..security.rewrite import Rule
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("Rewrite request headers for hosts <b>in the active engagement's scope</b> (like Burp/Caido "
                      "Match &amp; Replace). Useful for a custom User-Agent, an auth header, or X-Forwarded-For tests.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)
        self.rw_table = QTreeWidget()
        self.rw_table.setHeaderLabels(["On", "Name", "Host", "Header", "Match (regex)", "Value", ""])
        self.rw_table.setRootIsDecorated(False)
        for i, wdt in enumerate((40, 110, 130, 130, 130, 140, 70)):
            self.rw_table.setColumnWidth(i, wdt)
        v.addWidget(self.rw_table, 1)
        row = QHBoxLayout()
        rw_tips = {"Add rule": "Add a new header-rewrite rule (edit its cells inline)",
                   "Remove": "Delete the selected rule",
                   "Import…": "Load rules from a JSON file (appended to your list)",
                   "Export…": "Save your rules to a JSON file"}
        for label, fn in (("Add rule", self._rw_add), ("Remove", self._rw_remove),
                          ("Import…", self._rw_import), ("Export…", self._rw_export)):
            b = QPushButton(label)
            b.setToolTip(rw_tips[label])
            b.clicked.connect(fn)
            row.addWidget(b)
        row.addStretch(1)
        self.rw_status = QLabel("")
        self.rw_status.setObjectName("Muted")
        row.addWidget(self.rw_status)
        v.addLayout(row)
        self._rw_refresh()
        return w

    def _rw_refresh(self):
        self.rw_table.clear()
        if not hasattr(self.win, "rules"):
            return
        for idx, r in enumerate(self.win.rules.rules):
            it = QTreeWidgetItem(["", r.name, r.host_glob, r.header, r.match, r.replace])
            it.setData(0, Qt.ItemDataRole.UserRole, idx)
            it.setCheckState(0, Qt.CheckState.Checked if r.enabled else Qt.CheckState.Unchecked)
            it.setFlags(it.flags() | Qt.ItemFlag.ItemIsEditable | Qt.ItemFlag.ItemIsUserCheckable)
            self.rw_table.addTopLevelItem(it)
        eng = self.win.engagement
        self.rw_status.setText(f"Scope: {eng.name}" if eng else "No engagement — rules apply to no hosts until you pick one")
        try:
            self.rw_table.itemChanged.disconnect()
        except RuntimeError:
            pass
        self.rw_table.itemChanged.connect(self._rw_edited)

    def _rw_edited(self, item, col):
        from ..security.rewrite import Rule
        idx = item.data(0, Qt.ItemDataRole.UserRole)
        if idx is None or idx >= len(self.win.rules.rules):
            return
        r: Rule = self.win.rules.rules[idx]
        r.enabled = item.checkState(0) == Qt.CheckState.Checked
        r.name, r.host_glob, r.header, r.match, r.replace = (item.text(i) for i in range(1, 6))
        self.win.save_rules()

    def _rw_add(self):
        from ..security.rewrite import Rule
        self.win.rules.rules.append(Rule(True, "New rule", "*", "User-Agent", "", "Wyrm/1.0"))
        self.win.save_rules()
        self._rw_refresh()

    def _rw_remove(self):
        it = self.rw_table.currentItem()
        if it is not None:
            idx = it.data(0, Qt.ItemDataRole.UserRole)
            if idx is not None and idx < len(self.win.rules.rules):
                del self.win.rules.rules[idx]
                self.win.save_rules()
                self._rw_refresh()

    def _rw_export(self):
        if not getattr(self.win, "rules", None) or not self.win.rules.rules:
            self.win.toast("No rules to export yet — add one first.", 3000)
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Match & Replace rules", "match-replace-rules.json",
                                              "JSON (*.json);;All files (*)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.win.rules.export_text())
            self.win.toast(f"Exported {len(self.win.rules.rules)} rule(s)")
        except OSError as e:
            QMessageBox.warning(self, "Export", f"Could not write file: {e}")

    def _rw_import(self):
        from ..security.rewrite import RuleSet
        path, _ = QFileDialog.getOpenFileName(self, "Import Match & Replace rules", "",
                                              "JSON (*.json);;All files (*)")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as fh:
                new_rules = RuleSet.parse_rules(fh.read())
        except (OSError, ValueError) as e:
            QMessageBox.warning(self, "Import", f"Couldn't import rules: {e}")
            return
        if not new_rules:
            self.win.toast("That file has no rules.", 3000)
            return
        self.win.rules.rules.extend(new_rules)   # append, so existing rules aren't clobbered
        self.win.save_rules()
        self._rw_refresh()
        self.win.toast(f"Imported {len(new_rules)} rule(s) — appended to your list")

    def compare_add(self, text: str):
        """Send a request/response into the Comparer (fills A first, then B)."""
        self._select_tool("Comparer")
        if not self.cmp_a.toPlainText().strip():
            self.cmp_a.setPlainText(text)
        else:
            self.cmp_b.setPlainText(text)

    @staticmethod
    def _pretty_json(body: str) -> str:
        """Pretty-print a JSON body so it's readable in the editor; unchanged if it isn't JSON."""
        t = (body or "").strip()
        if not t or t[0] not in "{[":
            return body or ""
        import json
        try:
            return json.dumps(json.loads(t), indent=2, ensure_ascii=False)
        except ValueError:
            return body or ""

    def _r_beautify_body(self):
        t = self.r_body.toPlainText().strip()
        if not t:
            return
        pretty = self._pretty_json(t)
        if pretty.strip() == t:
            self.win.toast("Request body isn't valid JSON — nothing to format.", 3000)
            return
        self.r_body.setPlainText(pretty)

    def _r_paste_raw(self):
        raw = QGuiApplication.clipboard().text()
        if not raw.strip():
            self.win.toast("Clipboard is empty — copy a raw HTTP request or a curl command first.", 3000)
            return
        is_curl = raw.lstrip().lower().startswith("curl ")
        try:
            req = reqexport.parse_curl(raw) if is_curl else reqexport.parse_raw(raw)
        except ValueError as e:
            self.win.toast(f"Couldn't parse the clipboard ({'curl command' if is_curl else 'raw HTTP request'}): {e}", 4000)
            return
        self._r_new_session(req["method"], req["url"],
                            "\n".join(f"{k}: {v}" for k, v in req["headers"].items()),
                            self._pretty_json(req["body"]))
        self._r_relabel()
        self.win.toast(f"Loaded {'curl command' if is_curl else 'raw request'} into a new Repeater tab.")

    def _r_race(self, n: int = 20):
        """Fire n copies of the current request concurrently and report whether a single-use action raced."""
        from ..security import desync
        method, url, headers_text, body = self._r_live()
        url = url.strip()
        host = urlparse(url).hostname or ""
        if not host:
            return
        eng = self.win.engagement
        if not (eng and eng.scope and eng.in_scope(host) is True) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Race test an out-of-scope host?",
                f"<b>{host}</b> is not confirmed in scope. A race test sends {n} requests at once. "
                "Only test systems you are authorized to. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return
            self._confirmed_hosts.add(host)
        headers = tools.parse_headers(headers_text)
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.r_race.setEnabled(False)
        self.r_busy.start(f"Racing {n} parallel requests…")

        def work():
            from concurrent.futures import ThreadPoolExecutor
            def one(_i):
                try:
                    return tools.timed_request(method, url, headers, body, px, verify)["status"]
                except Exception:  # noqa: BLE001
                    return 0
            with ThreadPoolExecutor(max_workers=n) as ex:
                codes = list(ex.map(one, range(n)))
            return codes, desync.analyze_race(codes)

        def done(ok, res):
            self.r_race.setEnabled(True)
            self.r_busy.stop()
            if not ok:
                self.r_resp.setHtml(f"<pre style='color:#da1e28'>Race failed: {escape(str(res))}</pre>")
                return
            codes, verdict = res
            from collections import Counter
            dist = ", ".join(f"{c}×{n}" for c, n in sorted(Counter(codes).items()))
            col = "#da1e28" if verdict["raced"] else "#24a148"
            self.r_resp.setHtml(
                f"<p style='color:{col}'><b>{'⚠ Race condition' if verdict['raced'] else 'No race observed'}</b></p>"
                f"<p>{escape(verdict['note'])}</p>"
                f"<p style='color:#8d8d8d'>Status codes: {escape(dist)}</p>"
                "<p style='color:#8d8d8d'>Concurrent-burst test; for a tighter window confirm with a single-packet "
                "(HTTP/2) attack.</p>")
        self.win.runner.run(work, done)

    def _r_import_api(self):
        """Import an OpenAPI/Swagger, Postman or GraphQL description → pick a request → load it into Repeater."""
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QListWidget
        from ..security import apispec
        dlg = QDialog(self)
        dlg.setWindowTitle("Import API description")
        lay = QVBoxLayout(dlg)
        lay.addWidget(QLabel("Paste an OpenAPI/Swagger (JSON), Postman collection, or GraphQL introspection result "
                             "— or load a file."))
        base_row = QHBoxLayout()
        base_row.addWidget(QLabel("Base URL"))
        base = mono(QLineEdit())
        base.setPlaceholderText("optional — overrides the spec's server, e.g. https://api.target.com")
        base_row.addWidget(base, 1)
        lay.addLayout(base_row)
        src = mono(QPlainTextEdit())
        src.setPlaceholderText("Paste the API description here…")
        lay.addWidget(src, 1)
        listw = QListWidget()
        lay.addWidget(listw, 1)
        status = QLabel("")
        status.setObjectName("Muted")
        status.setWordWrap(True)
        lay.addWidget(status)
        reqs: list = []

        def do_parse():
            listw.clear()
            reqs.clear()
            try:
                parsed = apispec.parse(src.toPlainText(), base.text().strip() or None)
            except ValueError as e:
                status.setText(f"⛔ {e}")
                return
            reqs.extend(parsed)
            for r in parsed:
                listw.addItem(f"{r.method:6} {r.name}  —  {r.full_url()[:80]}")
            status.setText(f"Parsed {len(parsed)} request(s) ({parsed[0].source if parsed else '—'}). "
                           "Select one and Load, or double-click.")

        def do_load():
            i = listw.currentRow()
            if not (0 <= i < len(reqs)):
                return
            r = reqs[i]
            hdrs = dict(r.headers)
            self._r_new_session(r.method, r.full_url(),
                                "\n".join(f"{k}: {v}" for k, v in hdrs.items()), r.body or "")
            self._r_relabel()
            self.win.toast(f"Loaded “{r.name}” into a new Repeater tab.")
            dlg.accept()

        btn_row = QHBoxLayout()
        b_file = QPushButton("Load file")
        b_file.setToolTip("Read an API description from a .json/.yaml file into the box above")
        b_file.clicked.connect(lambda: self._api_load_file(src))
        b_parse = QPushButton("Parse")
        b_parse.setObjectName("Primary")
        b_parse.setToolTip("Parse the description and list the requests it defines")
        b_parse.clicked.connect(do_parse)
        btn_row.addWidget(b_file)
        btn_row.addWidget(b_parse)
        btn_row.addStretch(1)
        lay.addLayout(btn_row)
        listw.itemDoubleClicked.connect(lambda _i: do_load())
        bb = QDialogButtonBox()
        load_btn = bb.addButton("Load into Repeater", QDialogButtonBox.ButtonRole.AcceptRole)
        load_btn.setToolTip("Open the selected request in a new Repeater tab")
        bb.addButton(QDialogButtonBox.StandardButton.Close)
        load_btn.clicked.connect(do_load)
        bb.rejected.connect(dlg.reject)
        lay.addWidget(bb)
        dlg.resize(640, 520)
        dlg.exec()

    def _api_load_file(self, target: QPlainTextEdit):
        path, _ = QFileDialog.getOpenFileName(self, "Open API description", "",
                                              "API specs (*.json *.yaml *.yml);;All files (*)")
        if path:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    target.setPlainText(fh.read())
            except OSError as e:
                self.win.toast(f"Couldn't read the file: {e}", 3000)

    def _r_copy_as(self, lang):
        method, url, headers_text, body = self._r_live()
        req = {"method": method, "url": url.strip(),
               "headers": tools.parse_headers(headers_text), "body": body}
        if not req["url"]:
            self.win.toast("Nothing to copy — enter a URL first.", 3000)
            return
        try:
            QGuiApplication.clipboard().setText(reqexport.to_code(req, lang))
            self.win.toast(f"Request copied as {lang}.")
        except ValueError as e:
            self.win.toast(str(e), 3000)

    def load_request(self, method, url, headers: dict, body: str = ""):
        self._select_tool("Repeater")
        # open each sent request in its own tab so earlier ones are never lost; show JSON bodies pretty-printed
        self._r_new_session(method or "GET", url, "\n".join(f"{k}: {v}" for k, v in headers.items()),
                            self._pretty_json(body or ""))
        self._r_relabel()

    def _send(self):
        method, url, headers_text, body = self._r_live()
        url = url.strip()
        host = urlparse(url).hostname or ""
        if not host:
            return
        eng = self.win.engagement
        # allow any target; if an engagement is set and the host is out of scope, confirm once (don't hard-block)
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send to out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only send requests to systems you are authorized to test. Send anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return
            self._confirmed_hosts.add(host)
        self.r_send.setEnabled(False)
        self.r_resp.clear()
        self.r_busy.start("Sending request…")
        args = (method, url, headers_text, body,
                self.win.proxies(), self.win.verify_tls(), self.r_follow.isChecked())

        def done(ok, r):
            self.r_send.setEnabled(True)
            self.r_busy.stop()
            if ok:
                self.r_resp.setHtml(_format_response(r))
                self._last_body = r.get("body", "")
            else:
                self.r_resp.setHtml(f"<pre style='color:#da1e28'>Error: {escape(str(r))}</pre>")
                self._last_body = ""
            self._resp_view("raw")
            self._r_capture()   # keep the response with its session tab
            self._r_relabel()
        self.win.runner.run(lambda: tools.send_request(*args), done)

    def _resp_view(self, key):
        for k, b in self.r_seg.items():
            b.setChecked(k == key)
        if key == "preview":
            if self.r_preview is None:
                from PySide6.QtGui import QColor
                from PySide6.QtWebEngineWidgets import QWebEngineView
                from PySide6.QtWebEngineCore import QWebEngineSettings
                self.r_preview = QWebEngineView()
                self.r_preview.settings().setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, False)
                # macOS composites an unpainted web-view surface as BLACK (Windows fills it): force an opaque white
                # page background so a response with no background of its own renders white, like a browser.
                self.r_preview.page().setBackgroundColor(QColor("white"))
                self.r_preview.loadFinished.connect(self._preview_done)
                self.r_resp_stack.addWidget(self.r_preview)
            self.r_resp_stack.setCurrentWidget(self.r_preview)
            body = getattr(self, "_last_body", "")
            if body:
                self._previewing = True
                self.r_busy.start("Rendering preview…")
                self._preview_timeout.start()
            self.r_preview.setHtml(body or "<p style='color:gray'>No response yet.</p>")
        else:
            self._preview_done()
            self.r_resp_stack.setCurrentWidget(self.r_resp)

    def _preview_done(self, *_):
        # only our own spinner: never hide the "Sending request…" one
        if getattr(self, "_previewing", False):
            self._previewing = False
            self._preview_timeout.stop()
            self.r_busy.stop()
