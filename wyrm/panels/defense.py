#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/defense.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Blue-team Defense workspace: the defender's side of Wyrm.

Two roles, both built on data Wyrm already gathers (passive analysis, stack CVEs, the trending KEV/EPSS feeds):

  * **Hardening report** — assess your own site and get a prioritised "what to fix" list, with the things being
    exploited right now at the top and a concrete fix for each.
  * **Asset watch** — a saved list of your domains; scan them and get told which of their components are on the
    live trending-exploit feeds (CISA KEV / high EPSS) — "your stack is being attacked in the wild."
"""
from __future__ import annotations

import json
from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QButtonGroup, QHBoxLayout, QLabel, QLineEdit, QListWidget, QPushButton,
                               QStackedWidget, QTextBrowser, QVBoxLayout, QWidget)

from .common import PAGEINFO_JS
from ..security import defense
from ..widgets import SkeletonOverlay, WrapRow

_SEV_COLOR = {"critical": "#da1e28", "high": "#da1e28", "medium": "#ff832b", "low": "#f1c21b", "info": "#8d8d8d"}


class DefenseTab(QWidget):
    """Blue-team workspace — assess and harden your own assets."""

    def __init__(self, win):
        super().__init__()
        self.win = win
        v = QVBoxLayout(self)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(6)
        banner = QLabel("🔵 <b>Defense</b> — assess and harden your own assets. Point these at systems you operate.")
        banner.setWordWrap(True)
        banner.setStyleSheet("QLabel{border-left:3px solid #0f62fe;background:rgba(15,98,254,0.08);"
                             "padding:6px 10px;border-radius:4px}")
        v.addWidget(banner)
        chips = QWidget()
        flow = WrapRow(hspacing=6, vspacing=6)
        self._flow = flow
        self._chip_group = QButtonGroup(self)
        self._chip_group.setExclusive(True)
        self._stack = QStackedWidget()
        self._names = []
        for name, builder in (("Hardening report", self._harden), ("Asset watch", self._assets)):
            self._stack.addWidget(builder())
            self._names.append(name)
            b = QPushButton(name, objectName="ToolChip")
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _c=False, n=name: self._select(n))
            self._chip_group.addButton(b)
            flow.addWidget(b)
        chips.setLayout(flow)
        v.addWidget(chips)
        v.addWidget(self._stack, 1)
        self._select("Hardening report")

    def _select(self, name):
        if name in self._names:
            self._stack.setCurrentIndex(self._names.index(name))
            for b in self._chip_group.buttons():
                if b.text() == name:
                    b.setChecked(True)

    # ---------------------------------------------------------------- Hardening report
    def _harden(self):
        w = QWidget()
        v = QVBoxLayout(w)
        self.h_target = QLabel("Open an http(s) page, then assess it.")
        self.h_target.setWordWrap(True)
        v.addWidget(self.h_target)
        row = QHBoxLayout()
        self.h_btn = QPushButton("Assess current page")
        self.h_btn.setObjectName("Primary")
        self.h_btn.clicked.connect(self._assess)
        row.addWidget(self.h_btn)
        row.addStretch(1)
        v.addLayout(row)
        self.h_out = QTextBrowser()
        self.h_out.setOpenLinks(False)
        v.addWidget(self.h_out, 1)
        self.h_busy = SkeletonOverlay(self.h_out)
        return w

    def _assess(self):
        view = self.win.current_view()
        url = view.url().toString() if view else ""
        if not url.startswith("http"):
            self.h_target.setText("Open an http(s) page to assess it.")
            return
        self._url = url
        self.h_target.setText(f"<b>{escape(url[:100])}</b>")
        self.h_btn.setEnabled(False)
        self.h_busy.start("Assessing — headers, TLS, cookies, components…")
        view.page().runJavaScript(PAGEINFO_JS, 0, lambda res, u=url: self._assess_got(u, res))

    def _assess_got(self, url, res):
        from ..security import analyzer, intel
        try:
            page = json.loads(res) if isinstance(res, str) else (res or {})
        except (ValueError, TypeError):
            page = {}
        page.setdefault("url", url)
        page.setdefault("https", url.startswith("https"))
        px, verify = self.win.proxies(), self.win.verify_tls()

        def work():
            analysis = analyzer.analyze(url, page, None, px, verify)
            techs = [i["tech"] for i in analysis.get("issues", [])
                     if i.get("tech") and i["tech"].get("version")]
            stack = intel.enrich_stack(techs) if techs else {"cves": [], "components": [], "errors": []}
            return defense.report(analysis, stack)
        self.win.runner.run(work, lambda ok, r, u=url: self._assess_done(u, ok, r))

    def _assess_done(self, url, ok, rep):
        self.h_btn.setEnabled(True)
        self.h_busy.stop()
        if url != getattr(self, "_url", None):
            return
        if not ok:
            self.h_out.setHtml(f"<p style='color:#da1e28'>Assessment failed: {escape(str(rep))}</p>")
            return
        self.h_out.setHtml(self._render_report(rep))

    def _render_report(self, rep) -> str:
        def item(x):
            c = _SEV_COLOR.get(x["severity"], "#8d8d8d")
            tag = " <span style='color:#fff;background:#da1e28;padding:0 5px;border-radius:3px'>exploited now</span>" \
                if x["exploited_now"] else ""
            return (f"<p style='margin:8px 0 2px'><b>{escape(x['title'])}</b> "
                    f"<span style='color:{c}'>{escape(x['severity'])}</span>{tag}</p>"
                    + (f"<p style='margin:0 0 0 12px;color:#8d8d8d'>{escape(x['why'][:200])}</p>" if x['why'] else "")
                    + f"<p style='margin:0 0 0 12px'>→ {escape(x['fix'])}</p>")
        html = [f"<h3 style='margin:4px 0'>Hardening report</h3>",
                f"<p>Grade <b>{escape(str(rep['grade']))}</b> · {rep['total']} item(s) to fix"
                + (f" · <span style='color:#da1e28'><b>{rep['exploited_now']} exploited right now</b></span>"
                   if rep['exploited_now'] else "") + "</p>"]
        if rep["fix_now"]:
            html.append("<h4 style='color:#da1e28;margin:10px 0 2px'>Fix first</h4>")
            html += [item(x) for x in rep["fix_now"]]
        if rep["harden"]:
            html.append("<h4 style='color:#ff832b;margin:12px 0 2px'>Then harden</h4>")
            html += [item(x) for x in rep["harden"]]
        if not rep["items"]:
            html.append("<p style='color:#24a148'>No hardening items found from the passive checks — good. "
                        "Keep components patched and re-check regularly.</p>")
        return "".join(html)

    # ---------------------------------------------------------------- Asset watch
    def _assets(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.addWidget(QLabel("Watch your own domains: Wyrm checks each one's components against the live "
                           "trending-exploit feeds (CISA KEV / high EPSS)."))
        row = QHBoxLayout()
        self.a_in = QLineEdit()
        self.a_in.setPlaceholderText("add a domain or URL you operate (example.com)")
        self.a_in.returnPressed.connect(self._asset_add)
        row.addWidget(self.a_in, 1)
        b_add = QPushButton("Add")
        b_add.clicked.connect(self._asset_add)
        row.addWidget(b_add)
        v.addLayout(row)
        self.a_list = QListWidget()
        v.addWidget(self.a_list, 1)
        brow = QHBoxLayout()
        self.a_scan = QPushButton("Scan all")
        self.a_scan.setObjectName("Primary")
        self.a_scan.clicked.connect(self._asset_scan)
        b_del = QPushButton("Remove")
        b_del.clicked.connect(self._asset_remove)
        brow.addWidget(self.a_scan)
        brow.addWidget(b_del)
        brow.addStretch(1)
        v.addLayout(brow)
        self.a_out = QTextBrowser()
        self.a_out.setOpenLinks(False)
        v.addWidget(self.a_out, 1)
        self.a_busy = SkeletonOverlay(self.a_out)
        self._load_assets()
        return w

    def _assets_list(self) -> list[str]:
        raw = self.win.settings.value("defense/assets", "", type=str) if hasattr(self.win, "settings") else ""
        try:
            return [str(x) for x in json.loads(raw)] if raw else []
        except (ValueError, TypeError):
            return []

    def _save_assets(self, items):
        if hasattr(self.win, "settings"):
            self.win.settings.setValue("defense/assets", json.dumps(items))

    def _load_assets(self):
        self.a_list.clear()
        self.a_list.addItems(self._assets_list())

    def _asset_add(self):
        d = self.a_in.text().strip()
        if not d:
            return
        items = self._assets_list()
        if d not in items:
            items.append(d)
            self._save_assets(items)
            self._load_assets()
        self.a_in.clear()

    def _asset_remove(self):
        it = self.a_list.currentItem()
        if not it:
            return
        items = [x for x in self._assets_list() if x != it.text()]
        self._save_assets(items)
        self._load_assets()

    def _asset_scan(self):
        assets = self._assets_list()
        if not assets:
            self.a_out.setHtml("<p style='color:#8d8d8d'>Add a domain first.</p>")
            return
        px, verify = self.win.proxies(), self.win.verify_tls()
        self.a_scan.setEnabled(False)
        self.a_busy.start(f"Scanning {len(assets)} asset(s)…")
        self.win.runner.run(lambda: _scan_assets(assets, px, verify), self._asset_done)

    def _asset_done(self, ok, res):
        self.a_scan.setEnabled(True)
        self.a_busy.stop()
        if not ok:
            self.a_out.setHtml(f"<p style='color:#da1e28'>Scan failed: {escape(str(res))}</p>")
            return
        rows = []
        for r in res:
            if r.get("error"):
                rows.append(f"<p>· <b>{escape(r['asset'])}</b> — <span style='color:#8d8d8d'>"
                            f"{escape(r['error'])}</span></p>")
                continue
            exp = r["exposure"]
            if exp["trending_count"]:
                rows.append(f"<p>⚠ <b>{escape(r['asset'])}</b> — "
                            f"<span style='color:#da1e28'>{escape(exp['headline'])}</span></p>")
                for t in exp["trending"][:6]:
                    rows.append(f"<p style='margin:0 0 0 14px'>{escape(t.id)} — {escape(t.why)}</p>")
            else:
                rows.append(f"<p>✓ <b>{escape(r['asset'])}</b> — "
                            f"<span style='color:#24a148'>no component on the trending feeds "
                            f"({exp['total_cves']} CVE(s) known)</span></p>")
        self.a_out.setHtml("<h3 style='margin:4px 0'>Asset exposure</h3>" + "".join(rows))


def _scan_assets(assets, proxies, verify) -> list[dict]:
    """Headless: fetch each asset, detect its components from headers/HTML, match CVEs, classify trending. Pure of
    the panel — kept at module level so it runs cleanly in the worker thread."""
    import re
    import requests
    from ..security import analyzer, intel
    out = []
    for a in assets:
        url = a if "://" in a else "https://" + a
        try:
            r = requests.get(url, headers={"User-Agent": "Wyrm"}, timeout=15, proxies=proxies, verify=verify,
                             allow_redirects=True)
            scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', r.text[:500000], re.I)
            gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text[:200000], re.I)
            page = {"scripts": scripts, "generator": gen.group(1) if gen else "", "globals": {}}
            techs = [i["tech"] for i in analyzer.detect_tech(page, dict(r.headers))
                     if i.get("tech") and i["tech"].get("version")]
            stack = intel.enrich_stack(techs) if techs else {"cves": [], "components": [], "errors": []}
            out.append({"asset": a, "exposure": defense.exposure(stack)})
        except Exception as e:  # noqa: BLE001
            out.append({"asset": a, "error": str(e)})
    return out
