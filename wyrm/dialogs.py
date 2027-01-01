#------------------------------------------------------------------------------
# Wyrm — wyrm/dialogs.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Dialogs: engagement editor, finding editor, settings (proxy)."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QStackedWidget,
    QToolButton, QVBoxLayout, QWidget,
)

from .security.store import SEVERITIES, Engagement
from .widgets import WrapCheckBox, WrapRow


class CollapsibleSection(QWidget):
    """A Brave-style expandable group: a header row with a chevron that reveals its body **on hover**, and
    toggles it open/closed (pinned) **on click**. Keeps Settings pages short — advanced sub-features stay tucked
    away until the user hovers or clicks the header. Add rows to ``content_layout()``. The Settings search box
    calls ``force_open`` so a collapsed group still reveals a matching setting."""

    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self._pinned = False
        self._forced = False
        v = QVBoxLayout(self)
        v.setContentsMargins(0, 2, 0, 0)
        v.setSpacing(0)
        self.header = QToolButton(objectName="SettingsDisclosure")
        self.header.setText(title)
        self.header.setCheckable(True)
        self.header.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.header.setArrowType(Qt.ArrowType.RightArrow)
        self.header.setCursor(Qt.CursorShape.PointingHandCursor)
        self.header.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        # theme-agnostic: neutral translucent hover so it reads the same in light and dark themes
        self.header.setStyleSheet(
            "QToolButton#SettingsDisclosure{border:none;padding:7px 4px;font-weight:600;text-align:left;}"
            "QToolButton#SettingsDisclosure:hover{background:rgba(128,128,128,0.16);border-radius:6px;}")
        self.header.clicked.connect(self._toggle_pin)
        v.addWidget(self.header)
        self.body = QWidget()
        self._body_lay = QVBoxLayout(self.body)
        self._body_lay.setContentsMargins(16, 2, 0, 6)
        self._body_lay.setSpacing(6)
        self.body.setVisible(False)
        v.addWidget(self.body)

    def content_layout(self) -> QVBoxLayout:
        return self._body_lay

    def _apply(self):
        on = self._pinned or self._forced
        self.body.setVisible(on)
        self.header.setChecked(on)
        self.header.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)

    def _set_hover(self, on: bool):
        # hover opens/closes only when not pinned and not forced open by an active search
        if self._pinned or self._forced:
            return
        self.body.setVisible(on)
        self.header.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)

    def _toggle_pin(self):
        self._pinned = not self._pinned
        self._apply()

    def force_open(self, on: bool):
        self._forced = on
        self._apply()

    def enterEvent(self, e):    # noqa: N802 — Qt override
        self._set_hover(True)
        super().enterEvent(e)

    def leaveEvent(self, e):    # noqa: N802 — Qt override
        self._set_hover(False)
        super().leaveEvent(e)


class EngagementDialog(QDialog):
    def __init__(self, parent=None, engagement: Engagement | None = None):
        super().__init__(parent)
        self.setWindowTitle("Edit engagement" if engagement and engagement.id else "New engagement")
        self.setMinimumWidth(520)
        self.e = engagement or Engagement(0, "")
        v = QVBoxLayout(self)
        intro = QLabel("An engagement keeps cookies, logins and findings for one authorized target separate from "
                       "everything else. Active features (JS fetching, repeater, recon) only run against in-scope hosts.")
        intro.setWordWrap(True)
        intro.setStyleSheet("color: gray")
        v.addWidget(intro)
        f = QFormLayout()
        self.name = QLineEdit(self.e.name)
        self.name.setPlaceholderText("e.g. ACME bug bounty, Client X web app pentest")
        f.addRow("Name", self.name)
        self.scope = QPlainTextEdit("\n".join(self.e.scope))
        self.scope.setPlaceholderText("One per line:\nexample.com\n*.example.com   (the domain AND every subdomain)\n"
                                      "10.0.0.0/24\napi-*.example.com\n!admin.example.com   (exclude)")
        self.scope.setMinimumHeight(120)
        f.addRow("Scope", self.scope)
        scope_hint = QLabel("One wildcard covers a whole target: <b>*.example.com</b> puts <b>example.com</b> itself "
                            "<i>and</i> every subdomain (sub.example.com, a.b.example.com) in scope — no need to list "
                            "them. Also supported: a bare host, a CIDR (10.0.0.0/24), a middle wildcard "
                            "(api-*.example.com), and <b>!</b> to exclude (!admin.example.com). You can put several "
                            "on one line separated by commas or spaces, too.")
        scope_hint.setWordWrap(True)
        scope_hint.setStyleSheet("color: gray")
        f.addRow("", scope_hint)
        self.block = WrapCheckBox("Block requests to out-of-scope hosts (strict mode; may break third-party assets)")
        self.block.setChecked(self.e.block_out_of_scope)
        f.addRow("", self.block)
        self.notes = QPlainTextEdit(self.e.notes)
        self.notes.setPlaceholderText("Program rules, test accounts, out-of-scope vulnerability types, contacts…")
        self.notes.setMaximumHeight(90)
        f.addRow("Notes", self.notes)
        v.addLayout(f)
        self.auth = WrapCheckBox("I have written authorization to test the targets in this scope")
        self.auth.setChecked(bool(self.e.id))
        v.addWidget(self.auth)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self._accept)
        bb.rejected.connect(self.reject)
        v.addWidget(bb)

    def _accept(self):
        from .security.store import scope_tokens
        # split on newlines AND commas/spaces/semicolons so "*.a.com, *.b.com" becomes two real entries
        scope = scope_tokens(self.scope.toPlainText().splitlines())
        if not self.name.text().strip() or not scope:
            QMessageBox.warning(self, "Engagement", "Give the engagement a name and at least one in-scope target.")
            return
        if not self.auth.isChecked():
            QMessageBox.warning(self, "Authorization required",
                                "Only test systems you own or have explicit written permission to test.")
            return
        self.e.name = self.name.text().strip()
        self.e.scope = scope
        self.e.block_out_of_scope = self.block.isChecked()
        self.e.notes = self.notes.toPlainText().strip()
        self.accept()


class FindingDialog(QDialog):
    def __init__(self, parent=None, title="", severity="medium", url="", description="", evidence="",
                 can_screenshot=True, edit=False):
        super().__init__(parent)
        self.setWindowTitle("Edit finding" if edit else "Add finding")
        self.setMinimumWidth(560)
        f = QFormLayout(self)
        self.title = QLineEdit(title)
        f.addRow("Title", self.title)
        self.sev = QComboBox()
        self.sev.addItems([s.title() for s in SEVERITIES])
        self.sev.setCurrentIndex(SEVERITIES.index(severity) if severity in SEVERITIES else 2)
        f.addRow("Severity", self.sev)
        self.url = QLineEdit(url)
        f.addRow("URL", self.url)
        self.desc = QPlainTextEdit(description)
        self.desc.setPlaceholderText("What is the issue, how to reproduce, impact, recommended fix")
        f.addRow("Description", self.desc)
        self.evidence = QPlainTextEdit(evidence)
        self.evidence.setPlaceholderText("Request/response, headers, payload output…")
        self.evidence.setMaximumHeight(120)
        f.addRow("Evidence", self.evidence)
        self.shot = WrapCheckBox("Attach a screenshot of the current page")
        self.shot.setChecked(can_screenshot and not edit)
        self.shot.setVisible(can_screenshot and not edit)
        f.addRow("", self.shot)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(lambda: self.title.text().strip() and self.accept())
        bb.rejected.connect(self.reject)
        f.addRow(bb)

    def values(self) -> dict:
        return {"title": self.title.text().strip(), "severity": SEVERITIES[self.sev.currentIndex()],
                "url": self.url.text().strip(), "description": self.desc.toPlainText().strip(),
                "evidence": self.evidence.toPlainText().strip()}


class SettingsDialog(QDialog):
    """Full browser settings with a left sidebar and a search box (type to find any setting)."""

    def __init__(self, win, parent=None):
        super().__init__(parent or win)
        self.win = win
        self.settings = win.settings
        self.setWindowTitle("Settings")
        self.setMinimumSize(600, 400)
        self.resize(820, 560)   # pages are short now (Brave-style categories), so it opens more compact
        self._rows: list[tuple] = []       # (page_idx, row_widget, search_text, section_header_or_None)
        self._sections: list[tuple] = []   # (page_idx, header_widget)
        self._collapsibles: list[CollapsibleSection] = []   # expand-on-hover groups, force-opened during search
        root = QVBoxLayout(self)
        # search box — find any setting fast
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search settings…  (e.g. proxy, theme, DNS, downloads, location)")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._do_search)
        root.addWidget(self.search)
        body = QHBoxLayout()
        self.nav = QListWidget(objectName="SettingsNav")
        self.nav.setFixedWidth(184)
        self.stack = QStackedWidget()
        self.nav.currentRowChanged.connect(self._nav_changed)
        body.addWidget(self.nav)
        body.addWidget(self.stack, 1)
        root.addLayout(body, 1)
        # Brave-style: many focused categories, each a short page — instead of three very tall scrolling pages.
        for title, builder in (("General", self._general), ("Appearance", self._appearance),
                               ("Search", self._search), ("Performance", self._performance),
                               ("Downloads", self._downloads), ("AI model", self._ai_model),
                               ("AI agents", self._ai_agents), ("Privacy & Security", self._privacy),
                               ("Location", self._location), ("Network", self._network)):
            self._begin_page(title, builder)
        # QA-U5: a page shown when a search matches nothing, instead of a blank dialog
        self._empty_page = QLabel("", objectName="Muted", alignment=Qt.AlignmentFlag.AlignCenter, wordWrap=True)
        self._empty_idx = self.stack.addWidget(self._empty_page)
        self.nav.setCurrentRow(0)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self._save)
        bb.rejected.connect(self.reject)
        root.addWidget(bb)

    # ---- page-building helpers (each row is registered so the search box can show/hide it) ----
    def _begin_page(self, title, builder):
        """Create one Brave-style category page (short, single-purpose), add it to the sidebar, and run its
        builder. Each builder adds rows to ``self._cur_lay``."""
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(14, 10, 14, 12)
        lay.setSpacing(6)
        self._cur_page = self.stack.count()
        self._cur_section = None
        self._cur_lay = lay
        builder(lay)
        lay.addStretch(1)
        sa = QScrollArea()
        sa.setWidgetResizable(True)
        sa.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)  # never scroll sideways
        sa.setFrameShape(QFrame.Shape.NoFrame)
        sa.setWidget(page)
        self.stack.addWidget(sa)
        self.nav.addItem(title)

    def _page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(10, 8, 10, 10)
        lay.setSpacing(6)
        return page, lay

    def _section(self, lay, title):
        hw = QLabel(f"<b>{title}</b>")
        hw.setContentsMargins(0, 10, 0, 0)
        lay.addWidget(hw)
        self._cur_section = hw
        self._sections.append((self._cur_page, hw))

    def _collapsible(self, lay, title):
        """An expand-on-hover / click-to-pin group (see CollapsibleSection). Returns its content layout so the
        caller adds rows to it with ``self._row(inner, …)``. Rows inside are registered to this page and revealed
        by the search box (which force-opens every group while a query is active)."""
        cs = CollapsibleSection(title)
        lay.addWidget(cs)
        self._collapsibles.append(cs)
        # a collapsible header behaves like a section header for search grouping
        self._cur_section = cs.header
        self._sections.append((self._cur_page, cs.header))
        return cs.content_layout()

    def _row(self, lay, label, widget, extra=""):
        rw = QWidget()
        h = QHBoxLayout(rw)
        h.setContentsMargins(0, 2, 0, 2)
        h.setSpacing(10)
        if label:
            lb = QLabel(label)
            lb.setFixedWidth(150)
            lb.setWordWrap(True)
            h.addWidget(lb, 0, Qt.AlignmentFlag.AlignVCenter)
        # keep simple controls a tidy width instead of stretching across the whole dialog (less empty feel)
        if isinstance(widget, (QComboBox, QLineEdit, QSpinBox)):
            widget.setMaximumWidth(360)
        h.addWidget(widget, 1)
        lay.addWidget(rw)
        terms = f"{label} {extra}"
        if isinstance(widget, QCheckBox):
            terms += " " + widget.text()
        self._rows.append((self._cur_page, rw, terms.lower(), self._cur_section))
        return rw

    def _note(self, lay, text):
        lb = QLabel(text)
        lb.setObjectName("Muted")
        lb.setWordWrap(True)
        lay.addWidget(lb)
        self._rows.append((self._cur_page, lb, text.lower(), self._cur_section))

    def _nav_changed(self, i):
        if i >= 0:
            self.stack.setCurrentIndex(i)

    def _do_search(self, text):
        q = text.lower().strip()
        for cs in self._collapsibles:   # while searching, reveal collapsed groups so a match is never hidden
            cs.force_open(bool(q))
        titles = [self.nav.item(i).text().lower() for i in range(self.nav.count())]
        title_hit = [bool(q) and q in t for t in titles]
        page_has = [not q or title_hit[i] for i in range(self.nav.count())]   # real pages only (not the empty one)
        sec_hit: dict = {}
        for pidx, rw, terms, sec in self._rows:
            m = (not q) or title_hit[pidx] or (q in terms)
            rw.setVisible(m)
            if m:
                page_has[pidx] = True
                if sec is not None:
                    sec_hit[sec] = True
        for pidx, hw in self._sections:
            hw.setVisible((not q) or title_hit[pidx] or sec_hit.get(hw, False))
        for i in range(self.nav.count()):
            self.nav.item(i).setHidden(bool(q) and not page_has[i])
        if q and not any(page_has):   # QA-U5: nothing matched -> show a message, not a blank page
            self._empty_page.setText(f'No settings match “{text.strip()}”.')
            self.stack.setCurrentIndex(self._empty_idx)
        elif q and (self.nav.currentRow() < 0 or not page_has[self.nav.currentRow()]):
            for i in range(self.nav.count()):
                if page_has[i]:
                    self.nav.setCurrentRow(i)
                    break

    # ----------------------------------------------------- General
    def _general(self, lay):
        from .mainwindow.session import restore_tabs_on
        self.restore_tabs = QComboBox()
        self.restore_tabs.addItem("Reopen the tabs from last time", True)
        self.restore_tabs.addItem("Start fresh with the home page", False)
        self.restore_tabs.setCurrentIndex(0 if restore_tabs_on(self.settings) else 1)
        self.restore_tabs.setToolTip("Reopen: the tabs you had open come back when you start Wyrm Browser (default).\n"
                                     "Start fresh: previous tabs are never kept after you close the browser.\n"
                                     "Tor and private windows are never saved either way.")
        self._row(lay, "On startup", self.restore_tabs, "startup session restore reopen tabs last time previous")
        from . import updater as _upd
        self.freeze_updates = WrapCheckBox("Freeze updates")   # QA-U6: short label + a note below (was clipped)
        self.freeze_updates.setChecked(self.settings.value("updates/freeze", False, type=bool))
        if _upd.updates_frozen(None):
            self.freeze_updates.setChecked(True)
            self.freeze_updates.setEnabled(False)
            self.freeze_updates.setToolTip("Frozen by the WYRM_NO_UPDATE environment variable.")
        self._row(lay, "", self.freeze_updates, "freeze updates demo engagement pdtools templates")
        self._note(lay, "No automatic app installs and no daily tool/template refresh (for demos and engagements).")
        self.autoanalyze = WrapCheckBox("Auto-analyze in-scope pages (security grade)")
        self.autoanalyze.setChecked(self.settings.value("sec/auto", True, type=bool))
        self._row(lay, "", self.autoanalyze, "analysis grade")
        from .mainwindow.media import background_play_on
        self.bg_play = WrapCheckBox("Keep YouTube playing in the background")
        self.bg_play.setChecked(background_play_on(self.settings))
        self.bg_play.setToolTip("Audio and video keep going when you switch tabs, minimise the window or switch apps.")
        self._row(lay, "", self.bg_play, "youtube background play music audio listen minimise media")

    # ----------------------------------------------------- Appearance
    def _appearance(self, lay):
        self.theme = QComboBox()
        for key, label in (("venom", "Venom (emerald)"), ("system", "Follow system"), ("dark", "Dark"),
                           ("light", "Light"), ("hacker", "Hacker (pro dark)")):
            self.theme.addItem(label, key)
        self.theme.setCurrentIndex(max(0, self.theme.findData(self.settings.value("theme", "venom"))))
        self._row(lay, "Theme", self.theme, "appearance dark light colour theme")

    # ----------------------------------------------------- Search
    def _search(self, lay):
        from . import engines
        self.engine = QComboBox()
        self.engine.setIconSize(QSize(18, 18))
        for key, e in engines.ENGINES.items():
            self.engine.addItem(e.name, key)
        self.engine.setCurrentIndex(max(0, self.engine.findData(self.settings.value("search/engine", engines.DEFAULT_ENGINE))))
        self._load_engine_icons()
        self._row(lay, "Default search engine", self.engine, "search provider query engine")

    # ----------------------------------------------------- Performance
    def _performance(self, lay):
        self.hw_accel = WrapCheckBox("Use hardware (GPU) acceleration")
        self.hw_accel.setChecked(self.settings.value("perf/hardware_acceleration", True, type=bool))
        self.hw_accel.setToolTip("Renders pages, scrolling and video on the GPU instead of the CPU — much smoother. "
                                 "Turn it off only if the GPU driver causes glitches or crashes.")
        self._row(lay, "", self.hw_accel, "performance gpu graphics acceleration speed smooth fast lag slow render")
        self.force_gpu = WrapCheckBox("Force GPU even if the driver is blocklisted")
        self.force_gpu.setChecked(self.settings.value("perf/force_gpu", False, type=bool))
        self.force_gpu.setToolTip("If pages still feel slow with acceleration on, your GPU may be on Chromium's "
                                  "blocklist. This uses it anyway — faster on most laptops, but revert it if you see "
                                  "visual glitches.")
        self._row(lay, "", self.force_gpu, "performance gpu force blocklist slow laptop")
        self._note(lay, "Changes to hardware acceleration take effect after you restart Wyrm.")

    # ----------------------------------------------------- Downloads
    def _downloads(self, lay):
        from PySide6.QtCore import QDir, QStandardPaths
        self.dl_ask = WrapCheckBox("Ask where to save each file")
        self.dl_ask.setChecked(self.settings.value("downloads/ask", True, type=bool))
        self._row(lay, "", self.dl_ask, "download save prompt")
        default_dir = self.settings.value("downloads/folder", "", type=str) \
            or QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
        self.dl_folder = QLineEdit(QDir.toNativeSeparators(default_dir))   # QA-U6: native path separators
        self.dl_folder.setReadOnly(True)
        browse = QPushButton("Change…")
        browse.clicked.connect(self._pick_download_folder)
        dl_row = QWidget()
        dl_h = QHBoxLayout(dl_row)
        dl_h.setContentsMargins(0, 0, 0, 0)
        dl_h.addWidget(self.dl_folder, 1)
        dl_h.addWidget(browse)
        self._row(lay, "Save files to", dl_row, "download folder location")
        self._note(lay, "When “Ask where to save” is off, files go straight to this folder.")

    # ----------------------------------------------------- AI model
    def _ai_model(self, lay):
        from . import secretstore
        from .security import aiproviders as _aip
        self.ai_provider = QComboBox()
        for key, (label, *_rest) in _aip.PROVIDERS.items():
            self.ai_provider.addItem(label, key)
        cur = self.settings.value("ai/provider", _aip.DEFAULT_PROVIDER, type=str)
        self.ai_provider.setCurrentIndex(max(0, self.ai_provider.findData(cur)))
        self._row(lay, "Provider", self.ai_provider, "ai llm provider openai gemini ollama openrouter groq mistral "
                                                     "deepseek xai lm studio local model any")
        self.ai_base = QLineEdit(self.settings.value("ai/base_url", "", type=str))
        self._row(lay, "Base URL", self.ai_base, "ai endpoint base url api server")
        # one key per provider. Opening Settings never reads the keychain (on macOS every read after an update asks
        # for the login password): a saved key shows as a placeholder, and only keys you type are written on Save.
        self._ai_keys = {}            # provider -> what was typed this time (unsaved until Save)
        self._ai_key_for = self.ai_provider.currentData()
        self.ai_key = QLineEdit()
        self.ai_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.ai_key.textEdited.connect(lambda t: self._ai_keys.__setitem__(self._ai_key_for, t))
        kr_ok, kr_text = secretstore.keyring_status()   # F4: OS keyring, never plain text on disk
        self._ai_key_hint = ("API key (stored in your system keyring)" if kr_ok
                             else "API key (kept for this session only)")
        self._row(lay, "API key", self.ai_key, "ai triage llm key")
        if kr_ok:
            self._note(lay, kr_text + ".")
        else:
            warn = QLabel("⚠ " + kr_text)
            warn.setWordWrap(True)
            warn.setStyleSheet("color:#da1e28")
            lay.addWidget(warn)
        self.ai_model = QLineEdit(self.settings.value("ai/model", "", type=str))
        self._row(lay, "Model", self.ai_model, "ai triage llm model")
        # Advanced (expand on hover / click): custom headers, parameters and the connection test
        adv = self._collapsible(lay, "Advanced")
        self.ai_headers = QPlainTextEdit()   # keyring (may hold a key): not read just to open Settings
        self.ai_headers.setPlaceholderText(
            "Saved in your keychain (hidden) — type to replace" if secretstore.is_saved(self.settings, "ai/headers")
            else 'Optional extra HTTP headers as JSON, e.g. {"HTTP-Referer": "https://…"}')
        self._ai_headers_edited = False
        self.ai_headers.textChanged.connect(lambda: setattr(self, "_ai_headers_edited", True))
        self.ai_headers.setFixedHeight(54)
        self._row(adv, "Extra headers", self.ai_headers, "ai headers json custom")
        self.ai_params = QPlainTextEdit(self.settings.value("ai/params", "", type=str))
        self.ai_params.setPlaceholderText('Optional extra request fields as JSON, e.g. {"temperature": 0.2}')
        self.ai_params.setFixedHeight(54)
        self._row(adv, "Extra parameters", self.ai_params, "ai parameters json temperature top_p custom")
        self.ai_provider.currentIndexChanged.connect(lambda _i: self._ai_provider_changed())
        self._ai_provider_changed()
        test_row = QWidget()   # F5: Test connection
        th = QHBoxLayout(test_row)
        th.setContentsMargins(0, 0, 0, 0)
        self.ai_test = QPushButton("Test connection")
        self.ai_test.clicked.connect(self._test_ai)
        self.ai_test_result = QLabel("")
        self.ai_test_result.setWordWrap(True)
        th.addWidget(self.ai_test)
        th.addWidget(self.ai_test_result, 1)
        self._row(adv, "", test_row, "ai triage test connection")
        self._note(adv, "Any AI model works: Claude, OpenAI, Gemini, OpenRouter, Groq, Mistral, DeepSeek, xAI, a "
                        "local Ollama / LM Studio model, or any OpenAI-compatible endpoint (choose Custom and set its "
                        "base URL). Powers AI Triage (Tools → AI Triage): non-destructive and scope-gated.")

    # ----------------------------------------------------- AI agents (MCP)
    def _ai_agents(self, lay):
        self._mcp_section(lay)

    def _load_engine_icons(self):
        """Show each search engine's logo in the dropdown: our own icon for the built-in security/research engines,
        a cached site favicon for the rest (fetched once in the background, with a coloured-letter placeholder until
        it arrives). Mirrors the address-bar engine picker so the two stay consistent."""
        from . import engines, favicons
        from .ui.common import make_icon
        win = self.win
        cache = win.data_dir / "favicons"
        own = {engines.SECURITY.key: "shield", engines.RESEARCH.key: "book"}
        for i in range(self.engine.count()):
            key = self.engine.itemData(i)
            e = engines.ENGINES.get(key)
            if key in own:
                self.engine.setItemIcon(i, make_icon(own[key], "#0f62fe", 32))
                continue
            icon = favicons.cached_icon(cache, key)
            self.engine.setItemIcon(i, icon or favicons.monogram(e.name if e else key))
            if icon is None and e and not getattr(win, "tor", False):   # fetch once; never from a Tor window
                px, verify = win.proxies(), win.verify_tls()

                def done(ok, data, key=key):
                    ic = favicons.store(cache, key, data) if ok and data else None
                    j = self.engine.findData(key)
                    if ic is not None and j >= 0:
                        self.engine.setItemIcon(j, ic)
                win.runner.run(lambda h=e.home, px=px, verify=verify: favicons.fetch(h, px, verify), done)

    # ----------------------------------------------------- Privacy & Security
    def _privacy(self, lay):
        self.https_only = WrapCheckBox("HTTPS-Only mode — upgrade every connection to HTTPS")
        self.https_only.setChecked(self.settings.value("privacy/https_only", True, type=bool))
        self._row(lay, "Encryption", self.https_only, "https tls secure")
        self.doh_mode = QComboBox()
        for key, label in (("secure", "On (fallback to system DNS)"), ("strict", "Strict (encrypted only)"), ("off", "Off")):
            self.doh_mode.addItem(label, key)
        self.doh_mode.setCurrentIndex(max(0, self.doh_mode.findData(self.settings.value("privacy/doh_mode", "secure"))))
        self._row(lay, "Encrypted DNS (DoH)", self.doh_mode, "dns doh resolver")
        self.doh_prov = QComboBox()
        for key, (label, _u) in self.win.DOH.items():
            self.doh_prov.addItem(label, key)
        self.doh_prov.setCurrentIndex(max(0, self.doh_prov.findData(self.settings.value("privacy/doh_provider", "cloudflare"))))
        self._row(lay, "DNS provider", self.doh_prov, "dns provider cloudflare")
        # Shields — expand on hover / click (8 toggles tucked away so the page stays short)
        shields = self._collapsible(lay, "Shields")
        for key, label in (("ads", "Block ads"), ("trackers", "Block trackers"),
                           ("malware", "Block malware && phishing sites"), ("linkguard", "Smart Link Check"),
                           ("antifp", "Resist fingerprinting"), ("popups", "Block ad pop-ups"),
                           ("params", "Strip tracking parameters"), ("youtube", "Remove YouTube ads")):
            cb = WrapCheckBox(label)
            cb.setChecked(self.settings.value(f"shields/{key}", True, type=bool))
            setattr(self, f"sh_{key}", cb)
            self._row(shields, "", cb, "shields block privacy")
        self._cur_section = None
        self._section(lay, "Intercepting proxy")
        self._note(lay, "Capture full HTTPS requests and responses (with bodies) and edit responses, in Security "
                        "panel → Proxy. It installs a local certificate and restarts Wyrm.")

    # ----------------------------------------------------- Location
    def _location(self, lay):
        self.geo_mode = QComboBox()
        for key, label in (("off", "Normal — let sites ask for my real location"),
                           ("hide", "Hide my location — deny every request (disappear)"),
                           ("custom", "Show a chosen location (appear elsewhere)")):
            self.geo_mode.addItem(label, key)
        cur = self.settings.value("privacy/geo_mode", "", type=str)
        if not cur:
            cur = "custom" if self.settings.value("privacy/geo_spoof", False, type=bool) else "off"
        self.geo_mode.setCurrentIndex(max(0, self.geo_mode.findData(cur)))
        self._row(lay, "Location mode", self.geo_mode, "geolocation spoof hide gps location")
        self.geo_lat = QLineEdit(str(self.settings.value("privacy/geo_lat", "", type=str)))
        self.geo_lat.setPlaceholderText("Latitude e.g. 37.5665")
        self.geo_lon = QLineEdit(str(self.settings.value("privacy/geo_lon", "", type=str)))
        self.geo_lon.setPlaceholderText("Longitude e.g. 126.9780")
        use_ip = QPushButton("Use my IP location")
        use_ip.clicked.connect(self._fill_ip_location)
        geo_row = QWidget()
        gh = QHBoxLayout(geo_row)
        gh.setContentsMargins(0, 0, 0, 0)
        gh.addWidget(self.geo_lat)
        gh.addWidget(self.geo_lon)
        gh.addWidget(use_ip)
        self._row(lay, "Coordinates", geo_row, "geolocation latitude longitude")
        self._note(lay, "A VPN or Tor only changes your IP; this also makes sites that ask for your location see "
                        "the place you choose. Takes effect on new page loads.")

    def _fill_ip_location(self):
        from . import homeinfo
        info = homeinfo.fetch(self.win.proxies(), self.win.verify_tls())
        if info and info.get("lat") is not None:
            self.geo_lat.setText(str(info["lat"]))
            self.geo_lon.setText(str(info["lon"]))
            self.geo_mode.setCurrentIndex(max(0, self.geo_mode.findData("custom")))
        else:
            self.geo_lat.setPlaceholderText("Couldn't fetch — enter manually")

    # ----------------------------------------------------- Network (proxy)
    def _network(self, lay):
        self._note(lay, "Route all browser traffic through a proxy — a testing proxy such as Burp Suite or OWASP "
                        "ZAP, or a VPN/proxy provider's <b>SOCKS5</b> or HTTP endpoint to change the IP and country "
                        "a website sees (browser extensions can't do this on this engine; a native proxy can). "
                        "Proxy changes apply after a restart.")
        self.proxy_enabled = WrapCheckBox("Use an upstream proxy")
        self.proxy_enabled.setChecked(self.settings.value("proxy/enabled", False, type=bool))
        self._row(lay, "", self.proxy_enabled, "proxy burp zap upstream vpn socks")
        # Proxy server details — expand on hover / click
        det = self._collapsible(lay, "Proxy server details")
        self.proxy_scheme = QComboBox()
        for label, val in (("HTTP (Burp / ZAP / HTTP proxy)", "http"), ("SOCKS5 (VPN / SOCKS proxy)", "socks5")):
            self.proxy_scheme.addItem(label, val)
        self.proxy_scheme.setCurrentIndex(max(0, self.proxy_scheme.findData(
            self.settings.value("proxy/scheme", "http", type=str))))
        self._row(det, "Type", self.proxy_scheme, "proxy type scheme http socks5 vpn")
        self.proxy_host = QLineEdit(self.settings.value("proxy/host", "127.0.0.1"))
        self._row(det, "Host", self.proxy_host, "proxy host address")
        self.proxy_port = QSpinBox()
        self.proxy_port.setRange(1, 65535)
        self.proxy_port.setValue(self.settings.value("proxy/port", 8080, type=int))
        self.proxy_port.setMinimumHeight(30)   # L-10: bigger, usable step buttons (the default arrows were tiny)
        self.proxy_port.setButtonSymbols(QSpinBox.ButtonSymbols.PlusMinus)
        self._row(det, "Port", self.proxy_port, "proxy port")
        # QA-U6: Host/Port are only meaningful when an upstream proxy is enabled
        def _sync_proxy_fields(_checked=None):
            on = self.proxy_enabled.isChecked()
            self.proxy_scheme.setEnabled(on)
            self.proxy_host.setEnabled(on)
            self.proxy_port.setEnabled(on)
        self.proxy_enabled.toggled.connect(_sync_proxy_fields)
        _sync_proxy_fields()
        from . import proxycfg
        _eng = getattr(self.win, "engagement", None)
        self._tls_eng_id = _eng.id if _eng else 0
        self.proxy_insecure = WrapCheckBox("Don't verify upstream TLS while proxied (accept certificate errors) — "
                                        + (f"for engagement “{_eng.name}”" if _eng else "for personal browsing"))
        self.proxy_insecure.setChecked(proxycfg.insecure_setting(self.settings, self._tls_eng_id))
        self._row(det, "", self.proxy_insecure, "proxy certificate ca insecure")

    def _mcp_section(self, lay):
        """Settings → AI agents (MCP): let any MCP client (Claude Code/Desktop, Cursor, VS Code…) work with Wyrm."""
        from .mcp import qthost
        from .mcp.server import DEFAULT_PORT
        self.mcp_on = WrapCheckBox("Let AI agents connect to Wyrm (MCP server, this computer only)")
        self.mcp_on.setChecked(self.settings.value("mcp/enabled", False, type=bool))
        self._row(lay, "", self.mcp_on, "mcp ai agent model context protocol claude cursor llm pentest")
        self.mcp_active = WrapCheckBox("Allow active testing tools — in scope only, and each request asks you first")
        self.mcp_active.setChecked(self.settings.value("mcp/active", False, type=bool))
        self._row(lay, "", self.mcp_active, "mcp active send request audit approval")
        self.mcp_port = QSpinBox()
        self.mcp_port.setRange(1024, 65535)
        self.mcp_port.setValue(self.settings.value("mcp/port", DEFAULT_PORT, type=int) or DEFAULT_PORT)
        self._row(lay, "Port", self.mcp_port, "mcp port")
        self.mcp_token = QLineEdit()   # read from the keychain only when you copy a config (not on open)
        self.mcp_token.setPlaceholderText("Hidden — use a Copy button below")
        self.mcp_token.setReadOnly(True)
        self.mcp_token.setEchoMode(QLineEdit.EchoMode.Password)
        self._row(lay, "Access token", self.mcp_token, "mcp token bearer")
        btns = QWidget()
        btns.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        bh = WrapRow(hspacing=6)   # these four buttons wrap onto a second line instead of forcing the page wide
        self._mcp_btn_flow = bh    # keep the Python object alive: Qt calls its overridden layout methods
        for label, kind in (("Copy Claude Code command", "claude_code"), ("Copy JSON config", "json"),
                            ("Copy stdio config", "stdio")):
            b = QPushButton(label)
            b.clicked.connect(lambda _c=False, k=kind: self._mcp_copy(k))
            bh.addWidget(b)
        regen = QPushButton("New token")
        regen.setToolTip("Disconnects every AI client until you give it the new token")
        regen.clicked.connect(lambda: self.mcp_token.setText(qthost.regenerate_token(self.settings)))
        bh.addWidget(regen)
        btns.setLayout(bh)
        self._row(lay, "", btns, "mcp copy config claude code json")
        self.mcp_status = QLabel(f"Status: {qthost.status()}")
        self.mcp_status.setObjectName("Muted")
        self._row(lay, "", self.mcp_status, "mcp status")
        self._note(lay, "AI can read in-scope traffic, site map, findings and pages, run passive checks on in-scope "
                        "hosts, and file findings marked [AI draft]. It never sees personal, Tor or private browsing, "
                        "and never touches out-of-scope hosts. Every call is logged to mcp-audit.jsonl in Wyrm's data "
                        "folder. How to connect each AI client: ⋮ → Security tools guide → AI agents (MCP).")

    def _mcp_copy(self, kind):
        from PySide6.QtGui import QGuiApplication
        from .mcp import qthost
        url = f"http://127.0.0.1:{self.mcp_port.value()}/mcp"
        if not self.mcp_token.text():
            self.mcp_token.setText(qthost.token(self.settings))
        QGuiApplication.clipboard().setText(qthost.client_config(url, self.mcp_token.text())[kind])
        self.mcp_status.setText("Copied. Paste it into your AI client" +
                                ("" if self.mcp_on.isChecked() else " — and tick “Let AI agents connect” above, then Save"))

    def _pick_download_folder(self):
        from PySide6.QtWidgets import QFileDialog
        d = QFileDialog.getExistingDirectory(self, "Choose download folder", self.dl_folder.text())
        if d:
            self.dl_folder.setText(d)

    def _ai_provider_changed(self):
        from .security import aiproviders as _aip
        from . import secretstore
        key = self.ai_provider.currentData()
        self._ai_key_for = key
        _, _, base, needs_key, model_hint = _aip.PROVIDERS[key]
        self.ai_key.setText(self._ai_keys.get(key, ""))   # typed-but-unsaved text for that provider, if any
        if secretstore.is_saved(self.settings, _aip.key_setting(key)):
            self.ai_key.setPlaceholderText("•••••••• saved — type to replace")
        else:
            self.ai_key.setPlaceholderText(self._ai_key_hint + ("" if needs_key else " — optional for this provider"))
        self.ai_base.setPlaceholderText(base or "https://your-server/v1 (OpenAI-compatible)")
        self.ai_model.setPlaceholderText(f"blank = {_aip.ANTHROPIC_DEFAULT_MODEL}" if key == "anthropic" else model_hint)

    def _ai_config(self):
        """An AIConfig from the (unsaved) fields, for Test connection and Save."""
        from . import secretstore
        from .security import aiproviders as _aip
        prov = self.ai_provider.currentData()
        # the saved key/headers are read only here — when you click Test connection — never just to open Settings
        key = (self._ai_keys[prov] if prov in self._ai_keys
               else secretstore.get(self.settings, _aip.key_setting(prov)))
        headers = (self.ai_headers.toPlainText() if self._ai_headers_edited
                   else secretstore.get(self.settings, "ai/headers"))
        return _aip.AIConfig(prov, key.strip(), self.ai_model.text().strip(),
                             self.ai_base.text().strip(),
                             _aip.parse_json_object(headers, "Extra headers"),
                             _aip.parse_json_object(self.ai_params.toPlainText(), "Extra parameters"))

    def _test_ai(self):
        from .security import aiproviders as _aip
        self.ai_test_result.setStyleSheet("")
        try:
            cfg = self._ai_config()
            _aip.validate(cfg)
        except _aip.AIError as e:
            self.ai_test_result.setStyleSheet("color:#da1e28")
            self.ai_test_result.setText(f"Failed — {e.reason}")
            return
        self.ai_test.setEnabled(False)
        self.ai_test_result.setText("Testing…")

        def done(ok, r):
            self.ai_test.setEnabled(True)
            self.ai_test_result.setStyleSheet("color:#24a148" if ok else "color:#da1e28")
            self.ai_test_result.setText(str(r) if ok else f"Failed — {r}")
        self.win.runner.run(lambda: _aip.test_connection(cfg), done)

    def _save(self):
        s = self.settings
        s.setValue("search/engine", self.engine.currentData())
        s.setValue("downloads/ask", self.dl_ask.isChecked())
        s.setValue("downloads/folder", self.dl_folder.text())
        s.setValue("general/restore_tabs", bool(self.restore_tabs.currentData()))
        if self.freeze_updates.isEnabled():
            s.setValue("updates/freeze", self.freeze_updates.isChecked())
        s.setValue("sec/auto", self.autoanalyze.isChecked())
        from .mainwindow.media import BG_PLAY_KEY
        if s.value(BG_PLAY_KEY, True, type=bool) != self.bg_play.isChecked():
            s.setValue(BG_PLAY_KEY, self.bg_play.isChecked())
            if hasattr(self.win, "_apply_background_play"):
                self.win._apply_background_play()   # applies from the next page load
        hw_before = (s.value("perf/hardware_acceleration", True, type=bool), s.value("perf/force_gpu", False, type=bool))
        s.setValue("perf/hardware_acceleration", self.hw_accel.isChecked())
        s.setValue("perf/force_gpu", self.force_gpu.isChecked())
        if hw_before != (self.hw_accel.isChecked(), self.force_gpu.isChecked()):
            # these are Chromium startup flags, so they only take hold next launch
            self.win.toast("Hardware-acceleration change applies after you restart Wyrm.", 8000)
        from . import secretstore
        from .security import aiproviders as _aip
        for prov, key in self._ai_keys.items():   # only keys typed this time; OS keyring (F4), never QSettings
            secretstore.set(s, _aip.key_setting(prov), key)
        s.setValue("ai/provider", self.ai_provider.currentData())
        s.setValue("ai/base_url", self.ai_base.text().strip())
        s.setValue("ai/model", self.ai_model.text().strip())
        for name, box in (("headers", self.ai_headers), ("params", self.ai_params)):
            if name == "headers" and not self._ai_headers_edited:
                continue   # untouched: leave the saved value alone (and don't read the keychain to compare)
            txt = box.toPlainText().strip()
            try:
                _aip.parse_json_object(txt, name)
            except _aip.AIError as e:
                self.win.toast(f"AI model: {e.reason} — that field was not saved", 8000)
                continue
            if name == "headers":   # may carry a gateway key → OS keyring, never plain settings
                secretstore.set(s, "ai/headers", txt)
            else:
                s.setValue(f"ai/{name}", txt)
        mcp_before = (s.value("mcp/enabled", False, type=bool), s.value("mcp/port", 0, type=int))
        s.setValue("mcp/enabled", self.mcp_on.isChecked())
        s.setValue("mcp/active", self.mcp_active.isChecked())
        s.setValue("mcp/port", self.mcp_port.value())
        if mcp_before != (self.mcp_on.isChecked(), self.mcp_port.value()):
            from .mcp import qthost
            self.win.toast(f"AI agents (MCP): {qthost.apply_settings(s)}", 8000)
        s.setValue("privacy/https_only", self.https_only.isChecked())
        s.setValue("privacy/geo_mode", self.geo_mode.currentData())
        s.setValue("privacy/geo_lat", self.geo_lat.text().strip())
        s.setValue("privacy/geo_lon", self.geo_lon.text().strip())
        s.setValue("privacy/doh_mode", self.doh_mode.currentData())
        s.setValue("privacy/doh_provider", self.doh_prov.currentData())
        for key in ("ads", "trackers", "malware", "linkguard", "antifp", "popups", "params", "youtube"):
            s.setValue(f"shields/{key}", getattr(self, f"sh_{key}").isChecked())
        from . import proxycfg
        proxy_before = (s.value("proxy/enabled", False, type=bool), s.value("proxy/scheme", "http", type=str),
                        s.value("proxy/host", ""), s.value("proxy/port", 0, type=int),
                        proxycfg.insecure_setting(s, self._tls_eng_id))
        s.setValue("proxy/enabled", self.proxy_enabled.isChecked())
        s.setValue("proxy/scheme", self.proxy_scheme.currentData())
        s.setValue("proxy/host", self.proxy_host.text().strip() or "127.0.0.1")
        s.setValue("proxy/port", self.proxy_port.value())
        proxycfg.set_insecure(s, self._tls_eng_id, self.proxy_insecure.isChecked())   # B7: per engagement
        proxy_after = (self.proxy_enabled.isChecked(), self.proxy_scheme.currentData(), s.value("proxy/host", ""),
                       self.proxy_port.value(), self.proxy_insecure.isChecked())
        # apply live where possible
        self.win.engine_box.setCurrentIndex(max(0, self.win.engine_box.findData(self.engine.currentData())))
        self.win.apply_theme(self.theme.currentData())
        self.win.apply_dns()
        if hasattr(self.win.security, "shields"):
            self.win.security.shields.sync_from_settings()
        self.win._apply_fp_ua_all()   # apply/clear the anti-fingerprinting User-Agent without a restart
        self.accept()
        self.win.update_tls_indicators()
        if proxy_before != proxy_after:
            self.win.prompt_restart_for_proxy()
