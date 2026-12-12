#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/overview.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Security panel → Overview: passive security grade of the current page."""
from __future__ import annotations

import json
from html import escape
from urllib.parse import urlparse

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QGuiApplication
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QHeaderView, QLabel, QPushButton, QSplitter, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from .common import PAGEINFO_JS, SEV_COLOR, sev_badge, sev_title
from .. import theme
from ..security import analyzer, intel
from ..widgets import BusyOverlay


# =================================================================== Overview
class OverviewTab(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.result = None
        self.url = ""
        v = QVBoxLayout(self)
        head = QHBoxLayout()
        self.grade = QLabel("–")
        self.grade.setFixedSize(56, 56)
        self.grade.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._paint_grade("–")
        head.addWidget(self.grade)
        col = QVBoxLayout()
        self.target = QLabel("Open a page and press Analyze")
        self.target.setWordWrap(True)
        self.target.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.summary = QLabel("")
        self.summary.setObjectName("Muted")
        col.addWidget(self.target)
        col.addWidget(self.summary)
        head.addLayout(col, 1)
        v.addLayout(head)
        # auto-suggested next tools for this page (filled after an analysis); a wrapping row of clickable chips
        from ..widgets import WrapRow
        self.suggest_box = QWidget()
        self._suggest_flow = WrapRow(hspacing=6, vspacing=6)
        self.suggest_box.setLayout(self._suggest_flow)
        self.suggest_box.setVisible(False)
        v.addWidget(self.suggest_box)
        row = QHBoxLayout()
        self.btn = QPushButton("Analyze this page")
        self.btn.setObjectName("Primary")
        self.btn.clicked.connect(self.analyze_current)
        row.addWidget(self.btn)
        self.cbtn = QPushButton("Client-side scan")
        self.cbtn.setToolTip("Scan the live page's DOM for client-side attack surface — DOM-XSS source→sink flows, "
                             "unchecked postMessage handlers, prototype-pollution and client-side path-traversal "
                             "leads. Read-only, nothing is sent.")
        self.cbtn.clicked.connect(self.client_scan)
        row.addWidget(self.cbtn)
        self.auto = QCheckBox("Auto-analyze in-scope pages")
        self.auto.setChecked(win.settings.value("sec/auto", True, type=bool))
        self.auto.toggled.connect(lambda b: win.settings.setValue("sec/auto", b))
        row.addWidget(self.auto)
        row.addStretch(1)
        v.addLayout(row)

        split = QSplitter(Qt.Orientation.Vertical)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Issue", "Severity"])
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.currentItemChanged.connect(self._show_detail)
        self.tree.itemDoubleClicked.connect(self._open_item)
        split.addWidget(self.tree)
        self.busy = BusyOverlay(self.tree)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(lambda u: win.open_url(u.toString(), new_tab=True))
        split.addWidget(self.detail)
        split.setSizes([360, 200])
        v.addWidget(split, 1)
        btns = QHBoxLayout()
        self.b_add = QPushButton("Add to findings")
        self.b_add.clicked.connect(self._add_finding)
        self.b_cve = QPushButton("Look up CVEs")
        self.b_cve.clicked.connect(self._lookup_cves)
        self.b_stack = QPushButton("Scan stack for CVEs")
        self.b_stack.setToolTip("Look up known CVEs for every detected component at once, ranked by real-world "
                                "risk (CISA KEV, then EPSS exploit probability, then CVSS)")
        self.b_stack.clicked.connect(self._scan_stack_cves)
        self.b_std = QPushButton("Standards")
        self.b_std.setToolTip("OWASP Top 10 coverage of this target — what's been tested, what passed/failed, and "
                              "what still needs manual review (combines this page's passive analysis, the active "
                              "Audit, and the stack CVE scan)")
        self.b_std.clicked.connect(self._standards)
        self.b_copy = QPushButton("Copy")
        self.b_copy.clicked.connect(self._copy)
        for b in (self.b_add, self.b_cve, self.b_stack, self.b_std, self.b_copy):
            btns.addWidget(b)
        v.addLayout(btns)
        self._show_detail(None)

    def _paint_grade(self, g):
        color = theme.GRADE.get(g, "#8d8d8d")
        fg = "#161616" if g == "C" else "#ffffff"
        self.grade.setText(g)
        self.grade.setStyleSheet(f"background:{color};color:{fg};border-radius:6px;font-size:28px;font-weight:300")

    def page_loaded(self, view):
        url = view.url().toString()
        if not url.startswith("http"):
            return
        host = urlparse(url).hostname or ""
        if self.auto.isChecked() and self.win.engagement and self.win.engagement.in_scope(host):
            self.analyze_current()

    def reflect_current(self):
        """Keep the single Overview panel tracking the active tab: when the user switches tabs (and is looking at
        Overview), show which page is current and, if auto-analyze is on and the page already changed, analyze it."""
        view = self.win.current_view()
        url = view.url().toString() if view else ""
        if not url.startswith("http"):
            self.target.setText("Open an http(s) page to analyze it.")
            self._paint_grade("–")
            self.summary.setText("")
            return
        if url == getattr(self, "url", None):
            return                               # already showing this page
        if self.auto.isChecked():
            self.analyze_current()
        else:                                    # show which page is current; let the user press Analyze
            self.target.setText(f"<b>{escape(urlparse(url).hostname or url)}</b><br><span style='color:gray'>"
                                f"{escape(url[:120])}</span>")
            self._paint_grade("–")
            self.summary.setText("Press <b>Analyze this page</b> for the current tab.")

    def analyze_current(self):
        view = self.win.current_view()
        if not view:
            return
        url = view.url().toString()
        if not url.startswith("http"):
            self.target.setText("Open an http(s) page to analyze it.")
            return
        self.url = url
        self.target.setText(f"<b>{escape(urlparse(url).hostname or url)}</b><br><span style='color:gray'>"
                            f"{escape(url[:120])}</span>")
        self.summary.setText("Collecting page data…")
        self.btn.setEnabled(False)
        self._paint_grade("…")
        self.busy.start("Scanning page")
        view.page().runJavaScript(PAGEINFO_JS, 0, lambda res, u=url: self._got_page(u, res))

    def _got_page(self, url, res):
        try:
            page = json.loads(res) if isinstance(res, str) else (res or {})
        except ValueError:
            page = {}
        page.setdefault("url", url)
        page.setdefault("https", url.startswith("https"))
        self.summary.setText("Checking headers, cookies, TLS, technologies, JavaScript…")
        self._page_info = page   # kept so _done can suggest tools from the page's forms/scripts/iframes
        eng = self.win.engagement
        in_scope = (lambda h: bool(eng.in_scope(h))) if eng and eng.scope else \
            (lambda h, base=urlparse(url).hostname: h == base)  # personal mode: same host only
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.win.runner.run(lambda: analyzer.analyze(url, page, in_scope, px, verify),
                            lambda ok, r, u=url: self._done(u, ok, r))

    def _done(self, url, ok, r):
        self.btn.setEnabled(True)
        self.busy.stop()
        if url != self.url:
            return
        if not ok:
            self._paint_grade("?")
            self.summary.setText(f"Analysis failed: {r}")
            return
        self.result = r
        self._paint_grade(r["grade"])
        counts = {}
        for i in r["issues"]:
            counts[i["severity"]] = counts.get(i["severity"], 0) + 1
        parts = [f"<span style='color:{SEV_COLOR[s]}'>{counts[s]} {s}</span>"
                 for s in ("critical", "high", "medium", "low", "info") if counts.get(s)]
        from urllib.parse import urlparse
        pu = urlparse(url)
        loc = ((pu.netloc + pu.path) or url)[:60]   # QA-L1: show which URL these results are for
        from html import escape as _esc
        status = f"<b>{_esc(loc)}</b> · " + (f"HTTP {r.get('status')} · " if r.get("status") else "")
        self.summary.setText(status + " · ".join(parts) + ("  ⚠ " + "; ".join(r["errors"]) if r["errors"] else ""))
        self.tree.clear()
        groups: dict[str, QTreeWidgetItem] = {}
        order = ["Content-Security-Policy", "Security headers", "Cookies", "TLS", "Page", "CORS",
                 "JavaScript: possible secrets", "Information disclosure", "Technologies", "JavaScript: endpoints"]
        for i in sorted(r["issues"], key=lambda i: order.index(i["category"]) if i["category"] in order else 99):
            g = groups.get(i["category"])
            if not g:
                g = QTreeWidgetItem([i["category"], ""])
                f = g.font(0)
                f.setBold(True)
                g.setFont(0, f)
                self.tree.addTopLevelItem(g)
                groups[i["category"]] = g
            it = QTreeWidgetItem([i["title"], sev_title(i["severity"])])
            it.setForeground(1, QBrush(QColor(SEV_COLOR.get(i["severity"], "#888"))))
            it.setData(0, Qt.ItemDataRole.UserRole, i)
            g.addChild(it)
        for cat, g in groups.items():
            worst = min((g.child(k).text(1) for k in range(g.childCount())),
                        key=lambda s: analyzer.SEV_ORDER.get(s, 9))
            g.setText(0, f"{cat}  ({g.childCount()})")
            g.setText(1, worst)
            g.setForeground(1, QBrush(QColor(SEV_COLOR.get(worst, "#888"))))
            g.setExpanded(analyzer.SEV_ORDER.get(worst, 9) <= 2 and g.childCount() < 25)
        self._build_suggestions(r)

    def _standards(self):
        """OWASP Top 10 coverage for this target, assembled from passive analysis + active Audit + stack CVE scan."""
        from PySide6.QtWidgets import QDialog, QDialogButtonBox
        from ..security import standards
        passive_cats: dict = {}
        for i in (getattr(self, "result", None) or {}).get("issues", []):
            passive_cats.setdefault(i["category"], []).append(i)
        audit = getattr(self.win.security, "audit", None)
        ci = audit.coverage_inputs() if audit else {"ran_keys": [], "findings": []}
        stack = getattr(self, "_stack_result", None)
        tested, failed = standards.signals_from(
            active_findings=ci["findings"], active_ran=ci["ran_keys"], passive_categories=passive_cats,
            cve_stack_ran=bool(stack), cve_count=len(stack["cves"]) if stack else 0)
        matrix = standards.assess(tested, failed)

        dlg = QDialog(self)
        dlg.setWindowTitle("Standards coverage")
        lay = QVBoxLayout(dlg)
        view = QTextBrowser()
        view.setOpenLinks(False)
        view.setHtml(self._render_standards(matrix, bool(passive_cats), bool(ci["ran_keys"]), bool(stack)))
        lay.addWidget(view, 1)
        note = QLabel("")
        note.setObjectName("Muted")
        note.setWordWrap(True)
        lay.addWidget(note)
        bb = QDialogButtonBox()
        b_new = bb.addButton("Check for newer edition", QDialogButtonBox.ButtonRole.ActionRole)
        bb.addButton(QDialogButtonBox.StandardButton.Close)

        def check_new():
            b_new.setEnabled(False)
            note.setText("Checking OWASP for a newer edition…")
            px, verify = self.win.proxies(), self.win.verify_tls()
            def done(ok, res):
                b_new.setEnabled(True)
                if not ok or res.get("error"):
                    note.setText("⚠ " + (res.get("error", str(res)) if isinstance(res, dict) else str(res)))
                elif res["newer"]:
                    note.setText(f"🔔 OWASP Top 10 {res['latest_year']} is out — Wyrm ships the "
                                 f"{res['shipped_year']} edition. The coverage mapping should be updated to it.")
                else:
                    note.setText(f"✓ Up to date — the shipped {res['shipped_year']} edition is the newest OWASP "
                                 "Top 10.")
            self.win.runner.run(lambda: standards.check_for_new_edition(px, verify), done)

        b_new.clicked.connect(check_new)
        bb.rejected.connect(dlg.reject)
        lay.addWidget(bb)
        dlg.resize(640, 560)
        dlg.exec()

    def _render_standards(self, m, had_passive, had_active, had_stack) -> str:
        colors = {"pass": "#24a148", "fail": "#da1e28", "not_tested": "#8d8d8d", "manual": "#ff832b"}
        labels = {"pass": "PASS", "fail": "FAIL", "not_tested": "not tested", "manual": "manual review"}
        src = []
        if had_passive:
            src.append("passive analysis")
        if had_active:
            src.append("active Audit")
        if had_stack:
            src.append("stack CVE scan")
        src_txt = ", ".join(src) if src else "nothing yet — run an analysis, the Audit, and the stack CVE scan"
        html = [f"<h3 style='margin:4px 0'>{escape(m['standard'])}</h3>",
                f"<p>Coverage <b>{m['coverage_pct']}%</b> &nbsp; "
                f"<span style='color:#24a148'>{m['passed']} pass</span> · "
                f"<span style='color:#da1e28'>{m['failed']} fail</span> · "
                f"<span style='color:#8d8d8d'>{m['not_tested']} not tested</span> · "
                f"<span style='color:#ff832b'>{m['manual']} manual</span></p>",
                f"<p style='color:#8d8d8d'>Based on: {escape(src_txt)}. "
                "<i>Not tested is not the same as safe</i> — it means Wyrm hasn't checked it here yet.</p>"]
        for r in m["requirements"]:
            c = colors.get(r["status"], "#8d8d8d")
            html.append(f"<p style='margin:8px 0 2px'><b>{escape(r['id'])} {escape(r['title'])}</b> &nbsp;"
                        f"<span style='color:{c}'>{labels.get(r['status'], r['status'])}</span></p>")
            if r["findings"]:
                for f in r["findings"][:4]:
                    html.append(f"<p style='margin:0 0 0 14px;color:#da1e28'>• {escape(str(f.get('title', '')))}</p>")
            if r["guidance"]:
                html.append(f"<p style='margin:0 0 0 14px;color:#8d8d8d'>{escape(r['guidance'])}</p>")
        return "".join(html)

    def client_scan(self):
        """Inject the client-side taint collector into the live page and classify what it finds. Browser-native:
        this is the one scan a proxy can't do — it reads the real DOM, sources, sinks and postMessage handlers."""
        from ..security import domtaint
        view = self.win.current_view()
        if not view:
            return
        url = view.url().toString()
        if not url.startswith("http"):
            self.summary.setText("Open an http(s) page to scan the DOM.")
            return
        self.url = url
        self.cbtn.setEnabled(False)
        self.busy.start("Scanning the DOM")
        view.page().runJavaScript(domtaint.TAINT_JS, 0, lambda res, u=url: self._client_done(u, res))

    def _client_done(self, url, res):
        from ..security import domtaint
        self.cbtn.setEnabled(True)
        self.busy.stop()
        if url != self.url:
            return
        try:
            report = json.loads(res) if isinstance(res, str) else (res or {})
        except (ValueError, TypeError):
            report = {}
        findings = domtaint.classify(report)
        issues = []
        for f in findings:
            flow = " → ".join(x for x in (f.get("source"), f.get("sink")) if x)
            issues.append({"category": "Client-side (DOM)", "title": f["title"], "severity": f["severity"],
                           "detail": f.get("advice", ""),
                           "evidence": (flow + ("  —  " if flow and f.get("evidence") else "")
                                        + str(f.get("evidence", ""))).strip(), "url": url})
        endpoints = (getattr(self, "_page_info", {}) or {}).get("endpoints", []) or []
        cspt = domtaint.cspt_candidates(endpoints)
        if cspt:
            issues.append({"category": "Client-side (DOM)", "title": "Client-side path-traversal candidates",
                           "severity": "low", "detail": "These endpoints build a path from a parameter — test for "
                           "client-side path traversal (CSPT).", "evidence": "\n".join(cspt[:12]), "url": url})
        issues.append({"category": "Client-side (DOM)", "title": "Prototype-pollution probe URLs",
                       "severity": "info", "detail": "Open these, then re-run the client-side scan: if a finding "
                       "appears for a polluted Object.prototype, the page is vulnerable.",
                       "evidence": "\n".join(domtaint.proto_pollution_urls(url)[:6]), "url": url})
        self._render_client(url, issues, domtaint.summarize(findings))

    def _render_client(self, url, issues, headline):
        from urllib.parse import urlparse as _up
        self._paint_grade("•")
        loc = ((_up(url).netloc + _up(url).path) or url)[:60]
        self.summary.setText(f"<b>{escape(loc)}</b> · Client-side (DOM) scan — "
                             + (escape(headline) if headline else "no high-signal client-side findings"))
        # Replace any previous Client-side group, keep other analyzer groups intact.
        for k in range(self.tree.topLevelItemCount() - 1, -1, -1):
            if self.tree.topLevelItem(k).text(0).startswith("Client-side (DOM)"):
                self.tree.takeTopLevelItem(k)
        g = QTreeWidgetItem(["Client-side (DOM)", ""])
        f = g.font(0)
        f.setBold(True)
        g.setFont(0, f)
        self.tree.insertTopLevelItem(0, g)
        for i in issues:
            it = QTreeWidgetItem([i["title"], sev_title(i["severity"])])
            it.setForeground(1, QBrush(QColor(SEV_COLOR.get(i["severity"], "#888"))))
            it.setData(0, Qt.ItemDataRole.UserRole, i)
            g.addChild(it)
        worst = min((g.child(k).text(1) for k in range(g.childCount())),
                    key=lambda s: analyzer.SEV_ORDER.get(s, 9)) if g.childCount() else ""
        g.setText(0, f"Client-side (DOM)  ({g.childCount()})")
        g.setText(1, worst)
        g.setForeground(1, QBrush(QColor(SEV_COLOR.get(worst, "#888"))))
        g.setExpanded(True)

    def _build_suggestions(self, result):
        """Fill the 'Suggested next steps' chip row from the page info + analysis result."""
        from ..security import suggest
        flow = self._suggest_flow
        while flow.count():                     # clear old chips
            w = flow.takeAt(0).widget()
            if w is not None:
                w.deleteLater()
        tips = suggest.suggest_tools(getattr(self, "_page_info", {}) or {}, result)
        if not tips:
            self.suggest_box.setVisible(False)
            return
        cap = QLabel("Suggested next steps:")
        cap.setObjectName("Muted")
        flow.addWidget(cap)
        for t in tips:
            label = t["tool"] + (f" · {t['sub']}" if t["sub"] else "")
            b = QPushButton(label.replace("&", "&&"))
            b.setObjectName("ToolChip")
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setToolTip(t["reason"])
            b.clicked.connect(lambda _c=False, tip=t: self._open_suggestion(tip))
            flow.addWidget(b)
        self.suggest_box.setVisible(True)

    def _open_suggestion(self, tip):
        self.win.security.show_tab(tip["tool"])
        sub = tip.get("sub")
        if sub and tip["tool"] == "Tools":
            self.win.security.tools_tab._select_tool(sub)

    def _issue(self) -> dict | None:
        it = self.tree.currentItem()
        return it.data(0, Qt.ItemDataRole.UserRole) if it else None

    def _show_detail(self, *_):
        i = self._issue()
        self.b_add.setEnabled(bool(i) and bool(self.win.engagement))
        # L-6: explain on hover why a disabled action is disabled, instead of a silently greyed-out button
        self.b_add.setToolTip("Save this check as a finding in the current engagement" if self.win.engagement
                              else "Add this host to an engagement's scope to save findings")
        self.b_cve.setEnabled(bool(i and i.get("tech") and i["tech"].get("version")))
        self.b_cve.setToolTip("Look up known CVEs for this component's version"
                              if (i and i.get("tech") and i["tech"].get("version"))
                              else "Select a detected technology with a known version to look up its CVEs")
        self.b_copy.setEnabled(bool(i))
        self.b_stack.setEnabled(bool(self._versioned_techs()))
        if not i:
            self.detail.setHtml("<p style='color:gray'>Passive checks only: one normal request for headers, a TLS "
                                "handshake, and the scripts the page already loads. Select an issue for details.</p>")
            return
        html = f"<p>{sev_badge(i['severity'])} <b>{escape(i['title'])}</b></p>"
        if i.get("detail"):
            html += f"<p>{escape(i['detail'])}</p>"
        if i.get("evidence"):
            html += f"<pre style='white-space:pre-wrap'>{escape(i['evidence'])}</pre>"
        if i.get("url"):
            html += f"<p><a href='{escape(i['url'], quote=True)}'>Open {escape(i['url'][:80])}</a> (double-click)</p>"
        if i.get("cves") is not None:
            if not i["cves"]:
                html += "<p>No known vulnerabilities found for this exact version.</p>"
            for c in i["cves"][:25]:
                sc = f" · CVSS {c['score']}" if c.get("score") else ""
                html += (f"<p>{sev_badge(c.get('severity') or 'info')} <a href='{escape(c['url'], quote=True)}'>{escape(c['id'])}</a>{sc}"
                         f"<br><span style='color:gray'>{escape(c['summary'][:240])}</span></p>")
        self.detail.setHtml(html)

    def _open_item(self, item, _col):
        i = item.data(0, Qt.ItemDataRole.UserRole)
        if i and i.get("url"):
            self.win.open_url(i["url"], new_tab=True)

    def _copy(self):
        i = self._issue()
        if i:
            QGuiApplication.clipboard().setText(f"[{i['severity'].upper()}] {i['title']}\n{i.get('detail', '')}\n{i.get('evidence', '')}".strip())

    def _add_finding(self):
        i = self._issue()
        if i:
            sev = i["severity"] if i["severity"] != "info" else "low"
            self.win.add_finding_dialog(title=i["title"], severity=sev, url=self.url,
                                        description=i.get("detail", ""), evidence=i.get("evidence", ""))

    def _lookup_cves(self):
        it = self.tree.currentItem()
        i = self._issue()
        if not i or not i.get("tech"):
            return
        self.b_cve.setEnabled(False)
        self.detail.setHtml(f"<p>Looking up known vulnerabilities for <b>{escape(i['title'])}</b>…</p>")

        def done(ok, res):
            self.b_cve.setEnabled(True)
            if not ok:
                self.detail.setHtml(f"<p style='color:#ea4335'>CVE lookup failed: {escape(str(res))}</p>")
                return
            i["cves"] = res
            if res:
                worst = "high" if any((c.get("severity") or "") in ("high", "critical") for c in res) else "medium"
                i["severity"] = worst
                i["detail"] = f"{len(res)} known vulnerabilit{'y' if len(res) == 1 else 'ies'} affect this version."
                it.setText(1, worst)
                it.setForeground(1, QBrush(QColor(SEV_COLOR[worst])))
                it.setText(0, f"{i['title']}  ({len(res)} CVEs)")
            it.setData(0, Qt.ItemDataRole.UserRole, i)
            self._show_detail()
        self.win.runner.run(intel.lookup_cves, done, i["tech"])

    def _versioned_techs(self) -> list[dict]:
        """Every detected component that carries a version, from the current analysis — the input to a whole-stack
        CVE scan. De-duplicated by name+version."""
        out, seen = [], set()
        for i in (getattr(self, "result", None) or {}).get("issues", []):
            t = i.get("tech")
            if t and t.get("name") and t.get("version"):
                key = (t["name"].lower(), t["version"])
                if key not in seen:
                    seen.add(key)
                    out.append(t)
        return out

    def _scan_stack_cves(self):
        """Look up known CVEs for the whole detected stack at once (OSV across ecosystems + NVD), ranked by CISA
        KEV, then EPSS exploit probability, then CVSS — so the components exploited in the wild surface first."""
        techs = self._versioned_techs()
        if not techs:
            return
        self.b_stack.setEnabled(False)
        self.detail.setHtml(f"<p>Scanning {len(techs)} detected component"
                            f"{'' if len(techs) == 1 else 's'} for known CVEs…</p>")

        def done(ok, res):
            self.b_stack.setEnabled(True)
            if not ok:
                self.detail.setHtml(f"<p style='color:#ea4335'>Stack CVE scan failed: {escape(str(res))}</p>")
                return
            self._stack_result = res
            self.detail.setHtml(self._render_stack_cves(res))

        self.win.runner.run(intel.enrich_stack, done, techs)

    def _render_stack_cves(self, res: dict) -> str:
        """Render the ranked whole-stack CVE result as HTML for the detail pane."""
        from ..security import trending as _trending
        cves, comps, errs = res.get("cves", []), res.get("components", []), res.get("errors", [])
        vuln = [c for c in comps if c.get("cves")]
        kevs = sum(1 for c in cves if c.get("kev"))
        hot = _trending.classify(cves)
        html = [f"<p><b>Stack CVE scan</b> — {len(comps)} component{'' if len(comps) == 1 else 's'}, "
                f"<b>{len(cves)}</b> known CVE{'' if len(cves) == 1 else 's'}"
                + (f", <span style='color:#da1e28'><b>{kevs} known-exploited (KEV)</b></span>" if kevs else "")
                + ".</p>"]
        if hot:
            box = ["<div style='border-left:3px solid #da1e28;background:rgba(218,30,40,0.08);"
                   "padding:8px 12px;margin:8px 0'>"
                   f"<p style='margin:0 0 6px'>🔥 <b>Trending — exploited right now</b> &nbsp;"
                   f"<span style='color:#8d8d8d'>{escape(_trending.summarize(hot))}</span></p>"]
            for t in hot[:12]:
                cid = escape(t.id)
                url = escape(str(t.cve.get("url", "")))
                box.append(f"<p style='margin:4px 0'><a href='{url}'><b>{cid}</b></a> "
                           f"<span style='color:#8d8d8d'>— {escape(t.why)}</span></p>")
            if len(hot) > 12:
                box.append(f"<p style='margin:4px 0;color:#8d8d8d'>…and {len(hot) - 12} more trending.</p>")
            box.append("<p style='margin:6px 0 0;color:#8d8d8d;font-size:12px'>From live feeds — CISA KEV "
                       "(exploited in the wild) and EPSS (exploit probability), not a static list.</p></div>")
            html.append("".join(box))
        if not cves:
            html.append("<p style='color:#24a148'>No known CVEs matched the detected versions. "
                        "(Absence of a match isn't proof a component is safe — detection may miss a version.)</p>")
        for c in cves[:40]:
            cid = escape(str(c.get("id", "")))
            url = escape(str(c.get("url", "")))
            sev = (c.get("severity") or "").lower()
            col = SEV_COLOR.get(sev, "#8d8d8d")
            tags = []
            if c.get("kev"):
                tags.append("<span style='color:#fff;background:#da1e28;padding:0 5px;border-radius:3px'>KEV</span>")
            if c.get("epss") is not None:
                tags.append(f"EPSS {round(c['epss'] * 100)}%")
            if c.get("score") is not None:
                tags.append(f"CVSS {c['score']}")
            affects = escape(", ".join(c.get("affects", [])))
            meta = " · ".join(tags)
            html.append(f"<p style='margin:8px 0'><a href='{url}'><b>{cid}</b></a> "
                        f"<span style='color:{col}'>{escape(sev) or 'unrated'}</span>"
                        + (f" &nbsp; {meta}" if meta else "")
                        + f"<br><span style='color:#8d8d8d'>{affects}</span>"
                        + (f"<br>{escape(str(c.get('summary', ''))[:240])}" if c.get("summary") else "")
                        + "</p>")
        if len(cves) > 40:
            html.append(f"<p style='color:#8d8d8d'>…and {len(cves) - 40} more.</p>")
        if vuln:
            html.append("<p style='color:#8d8d8d'>Affected components: "
                        + escape(", ".join(f"{c['name']} {c['version']}" for c in vuln)) + ".</p>")
        if errs:
            html.append("<p style='color:#ea4335'>Some lookups failed: " + escape("; ".join(errs[:6])) + "</p>")
        return "".join(html)
