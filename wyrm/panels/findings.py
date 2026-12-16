#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/findings.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Security panel → Findings: engagement findings and report export."""
from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QFileDialog, QHeaderView, QLabel, QMessageBox, QPushButton, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from .common import FlowLayout, SEV_COLOR, keep_cell_colors, set_empty_hint
from ..dialogs import FindingDialog
from ..security import report


# =================================================================== Findings
class FindingsTab(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        v = QVBoxLayout(self)
        self.header = QLabel("")
        self.header.setWordWrap(True)
        v.addWidget(self.header)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Severity", "Finding", "URL"])
        keep_cell_colors(self.tree)   # keep the severity colour on the selected row
        self.tree.setRootIsDecorated(False)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tree.itemDoubleClicked.connect(lambda *_: self._edit())
        self.tree.itemSelectionChanged.connect(self._sync_buttons)   # grey out actions that can't act right now
        set_empty_hint(self.tree, "No findings yet",
                       "Run a scan, or click “Add finding” to record one. Findings you add here go into the report.")
        v.addWidget(self.tree, 1)
        # A flow layout so this cluster of actions wraps neatly to the next line on a narrow panel instead of
        # overflowing or forcing the panel wider — the primary action stays first, destructive/export read by colour.
        row = FlowLayout()
        self.b_add = QPushButton("Add finding")
        self.b_add.setObjectName("Primary")
        self.b_add.clicked.connect(lambda: self.win.add_finding_dialog())
        self.b_edit = QPushButton("Edit")
        self.b_edit.clicked.connect(self._edit)
        self.b_del = QPushButton("Delete")
        self.b_del.setObjectName("Danger")   # destructive → red, so it stands apart from the neutral actions
        self.b_del.clicked.connect(self._delete)
        self.b_ai = QPushButton("Explain with AI")
        self.b_ai.setToolTip("Scope-gated: ask the configured AI model to explain, verify and remediate the selected finding")
        self.b_ai.clicked.connect(self._explain_ai)
        self.b_export = QPushButton("Export report…")
        self.b_export.clicked.connect(self._export)
        for b in (self.b_add, self.b_edit, self.b_del, self.b_ai, self.b_export):
            row.addWidget(b)
        v.addLayout(row)
        self.refresh()

    def _sync_buttons(self):
        """Enable each action only when it can actually do something, so no button silently no-ops:
        Add needs an engagement; Edit / Delete / Explain need a finding selected; Export needs at least one
        finding to put in the report. Called after every refresh and whenever the selection changes."""
        eng = self.win.engagement
        has_rows = bool(eng) and self.tree.topLevelItemCount() > 0
        has_sel = self.tree.currentItem() is not None
        self.b_add.setEnabled(bool(eng))
        self.b_export.setEnabled(has_rows)   # nothing to export with no findings
        for b in (self.b_edit, self.b_del, self.b_ai):
            b.setEnabled(has_sel)            # act on the selected finding only

    def refresh(self):
        eng = self.win.engagement
        self.tree.clear()
        if not eng:
            self._sync_buttons()
            self.header.setText("<span style='color:gray'>Select or create an engagement (toolbar) to record "
                                "findings and export a report.</span>")
            return
        rows = self.win.store.findings(eng.id)
        counts = self.win.store.counts(eng.id)
        chips = " ".join(f"<span style='color:{SEV_COLOR[s]}'>{counts[s]} {s}</span>"
                         for s in ("critical", "high", "medium", "low", "info") if counts.get(s))
        self.header.setText(f"<b>{escape(eng.name)}</b> · {len(rows)} findings {('· ' + chips) if chips else ''}")
        for f in rows:
            it = QTreeWidgetItem([f["severity"].upper(), f["title"], f["url"] or ""])
            it.setForeground(0, QBrush(QColor(SEV_COLOR.get(f["severity"], "#888"))))
            it.setData(0, Qt.ItemDataRole.UserRole, f["id"])
            if f.get("screenshot"):
                it.setToolTip(1, "Has screenshot")
            self.tree.addTopLevelItem(it)
        self._sync_buttons()   # list rebuilt (selection cleared): re-evaluate which actions are usable

    def _selected(self):
        it = self.tree.currentItem()
        if not it:
            return None
        fid = it.data(0, Qt.ItemDataRole.UserRole)
        return next((f for f in self.win.store.findings(self.win.engagement.id) if f["id"] == fid), None)

    def _selected_or_warn(self, action: str):
        """The selected finding, or None after telling the user why nothing happened — so Edit/Delete/Explain
        never silently do nothing on an empty list or with no row selected."""
        f = self._selected()
        if f:
            return f
        eng = self.win.engagement
        rows = self.win.store.findings(eng.id) if eng else []
        if not rows:
            QMessageBox.information(self, f"{action} finding",
                                   f"There are no findings yet. Add a finding first, then you can {action.lower()} it.")
        else:
            QMessageBox.information(self, f"{action} finding",
                                   f"Select a finding in the list first, then click {action}.")
        return None

    def _edit(self):
        f = self._selected_or_warn("Edit")
        if not f:
            return
        d = FindingDialog(self, f["title"], f["severity"], f["url"], f["description"], f["evidence"], edit=True)
        if d.exec():
            self.win.store.update_finding(f["id"], **d.values())
            self.refresh()

    def _delete(self):
        f = self._selected_or_warn("Delete")
        if f and QMessageBox.question(self, "Delete finding", f"Delete '{f['title']}'?") == QMessageBox.StandardButton.Yes:
            self.win.store.delete_finding(f["id"])
            self.refresh()

    def _explain_ai(self):
        """Ask the configured AI model to explain / verify / remediate the selected finding (scope-gated, HITL)."""
        f = self._selected_or_warn("Explain")
        if not f:
            return
        from ..security import aiproviders, triage
        cfg = aiproviders.config_from_settings(self.win.settings)
        try:
            aiproviders.validate(cfg)
        except aiproviders.AIError as e:
            QMessageBox.information(self, "AI model not configured",
                                   f"{e.reason}\n\nAny provider works (Claude, OpenAI, Gemini, OpenRouter, a local "
                                   "Ollama/LM Studio model, or any OpenAI-compatible endpoint): set one in "
                                   "Settings → General → AI model.")
            return
        eng = self.win.engagement
        scope = list(eng.scope) if eng and eng.scope else []
        self.b_ai.setEnabled(False)
        self.win.toast(f"Asking {cfg.label()} about “{f['title']}”…")

        def done(ok, r):
            self.b_ai.setEnabled(True)
            if ok:
                self._show_text(f"AI triage — {f['title']}", r)
            else:
                reason = getattr(r, "reason", None) or str(r) or type(r).__name__
                QMessageBox.warning(self, "AI triage failed", reason)
        self.win.runner.run(lambda: triage.explain_finding(cfg, f, scope), done)

    def _show_text(self, title: str, text: str):
        d = QDialog(self)
        d.setWindowTitle(title)
        d.resize(620, 520)
        lay = QVBoxLayout(d)
        view = QTextBrowser()
        view.setMarkdown(text)                 # the model replies in markdown sections
        lay.addWidget(view, 1)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        bb.rejected.connect(d.reject)
        bb.accepted.connect(d.accept)
        lay.addWidget(bb)
        d.exec()

    def _export(self):
        eng = self.win.engagement
        rows = self.win.store.findings(eng.id)
        safe = "".join(c if c.isalnum() else "_" for c in eng.name)
        path, _ = QFileDialog.getSaveFileName(
            self, "Export report", f"{safe}_report_{datetime.now():%Y%m%d}.pdf",
            "PDF report (*.pdf);;HTML report (*.html);;Markdown (*.md);;JSON (*.json);;CSV (*.csv);;SARIF (*.sarif)")
        if not path:
            return
        low = path.lower()
        if low.endswith(".pdf"):   # client-ready deliverable, rendered off-screen by QtWebEngine (async)
            from ..ui.pdfexport import html_to_pdf
            self.win.toast("Rendering PDF report…")

            def done(ok, info):
                if ok:
                    self.win.toast(f"Report saved: {info}")
                    self.win.register_local_download(path)   # show it in Downloads like any file
                else:
                    QMessageBox.warning(self, "Export report", f"Could not render the PDF: {info}")
            html_to_pdf(report.to_html(eng, rows), path, done)
            return
        if low.endswith(".md"):
            text = report.to_markdown(eng, rows)
        elif low.endswith(".sarif"):
            text = report.to_sarif(eng, rows)
        elif low.endswith(".json"):
            text = report.to_json(eng, rows)
        elif low.endswith(".csv"):
            text = report.to_csv(eng, rows)
        else:
            text = report.to_html(eng, rows)
        Path(path).write_text(text, encoding="utf-8")
        if low.endswith(".html"):
            self.win.open_url(Path(path).as_uri(), new_tab=True)
        self.win.toast(f"Report saved: {path}")
        self.win.register_local_download(path)   # show it in Downloads like any file
