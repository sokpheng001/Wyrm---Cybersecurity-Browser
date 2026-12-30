#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/menu.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""The ⋮ main menu and the dialogs it opens (help, settings, about)."""
from __future__ import annotations

import sys

from PySide6.QtCore import QProcess
from PySide6.QtGui import QActionGroup, QKeySequence
from PySide6.QtWidgets import QMenu, QMessageBox

from .. import version_label, years
from ..dialogs import SettingsDialog


class MenuMixin:
    """The ⋮ main menu and the dialogs it opens (help, settings, about). (Mixed into MainWindow.)"""

    def _build_menu(self) -> QMenu:
        from .. import i18n
        m = QMenu(self)
        # shortcut (Ctrl+K) is bound on the window; show it in the label only, so it isn't an ambiguous 2nd binding
        _ck = QKeySequence("Ctrl+K").toString(QKeySequence.SequenceFormat.NativeText)
        m.addAction(f"Command palette…   {_ck}", self._open_command_palette)
        m.addSeparator()
        m.addAction(self._act_newtab)   # the single Ctrl+T action (bound once on the window — see chrome.py)
        m.addAction(i18n.t("menu.new_window"), self.open_new_window, QKeySequence("Ctrl+N"))
        a = m.addAction("New Tor window", self.open_tor_window, QKeySequence("Ctrl+Alt+N"))
        a.setEnabled(not self.tor)
        # shortcut lives on the window (works with the menu closed); label shows it the OS's way (⇧⌘N / Ctrl+Shift+N)
        keys = QKeySequence("Ctrl+Shift+N").toString(QKeySequence.SequenceFormat.NativeText)
        m.addAction(f"{i18n.t('menu.new_private_window')}   {keys}", self.open_private_window)
        if self.tor:
            m.addAction("New Tor identity (new circuit)", self.tor_new_identity)
            m.addAction("Disconnect Tor && close window", self.disconnect_tor)
        m.addSeparator()
        mm = m.addMenu("Mode")
        mgroup = QActionGroup(self)
        self._mode_actions = {}
        for key, label in (("blue", "Blue team — defensive (standard)"), ("red", "Red team — offensive (elite)")):
            act = mm.addAction(label, lambda k=key: self.apply_mode(k))
            act.setCheckable(True)
            act.setData(key)
            act.setChecked(key == self.mode)
            mgroup.addAction(act)
            self._mode_actions[key] = act
        tm = m.addMenu(i18n.t("menu.theme"))
        group = QActionGroup(self)
        self._theme_actions = {}
        for mode, label in (("venom", "Venom (emerald)"), ("system", "Follow system"), ("dark", "Dark"),
                            ("light", "Light"), ("hacker", "Hacker (pro dark)")):
            act = tm.addAction(label, lambda md=mode: self.apply_theme(md))
            act.setCheckable(True)
            act.setData(mode)
            act.setChecked(mode == self.theme_mode)
            group.addAction(act)
            self._theme_actions[mode] = act
        tm.addSeparator()
        dk = tm.addAction("Dark mode on websites", self._toggle_web_dark)
        dk.setCheckable(True)
        dk.setChecked(bool(self.settings.value("ui/force_dark", False, type=bool)))
        fi = tm.addAction("Festive app icon", self._toggle_festive_icon)
        fi.setCheckable(True)
        fi.setChecked(bool(self.settings.value("appearance/festive_icon", True, type=bool)))
        vm = m.addMenu(i18n.t("menu.layout"))
        a = vm.addAction("Bookmarks bar", self._toggle_bookmarks_bar)
        a.setCheckable(True)
        a.setChecked(self.settings.value("ui/bookmarks_bar", True, type=bool))
        a = vm.addAction("Vertical tabs", self._toggle_vertical_tabs)
        a.setCheckable(True)
        a.setChecked(self.settings.value("ui/vtabs", False, type=bool))
        m.addSeparator()
        m.addAction(i18n.t("menu.settings"), self._open_settings, QKeySequence("Ctrl+,"))
        m.addAction("Shields && privacy panel", lambda: self.security.show_tab("Shields"))
        hk = QKeySequence(self.HISTORY_KEYS[0]).toString(QKeySequence.SequenceFormat.NativeText)
        m.addAction(f"{i18n.t('menu.history')}   {hk}", self.open_history)
        m.addAction(i18n.t("menu.clear_data"), self.clear_browsing_data)
        m.addAction("Clear search history", self._clear_history_confirm)
        a = m.addAction("Intercept requests…   Ctrl+Alt+I", self.open_intercept)
        a.setEnabled(not self.tor)
        em = m.addMenu(i18n.t("menu.extensions"))
        em.aboutToShow.connect(lambda menu=em: self._ext_fill_menu(menu))
        m.addAction(f"{i18n.t('menu.bookmark')}   Ctrl+D", self._bookmark_current)
        m.addAction(f"{i18n.t('menu.downloads')}   Ctrl+J", self.show_downloads)
        # Tools (shortcuts shown in the labels; the keys themselves are bound on the window, so not re-bound here)
        tools = m.addMenu(i18n.t("menu.more_tools"))
        tools.addAction("Find in page   Ctrl+F", self._show_find)
        # zoom row: −  100%  +  (the −/+/% buttons keep the menu open and the % updates live), like other browsers
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QHBoxLayout, QLabel, QToolButton, QWidget, QWidgetAction
        zrow = QWidget()
        zl = QHBoxLayout(zrow)
        zl.setContentsMargins(14, 2, 10, 2)
        zl.setSpacing(6)
        zl.addWidget(QLabel("Zoom"))
        zl.addStretch(1)
        zout = QToolButton(text="−")           # minus
        zpct = QToolButton(text="100%")             # click to reset to 100%
        zin = QToolButton(text="+")
        zpct.setMinimumWidth(50)
        for b, fn in ((zout, lambda: self._zoom(-0.1)), (zpct, lambda: self._zoom(0)), (zin, lambda: self._zoom(0.1))):
            b.setAutoRaise(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(fn)
            zl.addWidget(b)
        self._zoom_pct_lbl = zpct                    # _zoom() updates this live
        za = QWidgetAction(tools)
        za.setDefaultWidget(zrow)
        tools.addAction(za)
        tools.aboutToShow.connect(self._refresh_zoom_pct)
        tools.addAction("Full screen   F11", self._toggle_fullscreen)
        tools.addAction("Security panel full screen   Shift+F11", self._toggle_security_fullscreen)
        tools.addAction("Reader mode   Ctrl+Alt+R", self._toggle_reader)
        tools.addAction("Picture in picture   Ctrl+Alt+P", lambda: self.toggle_pip())
        tools.addAction("Keyboard shortcuts   Ctrl+/", self._show_shortcuts)
        tools.addSeparator()
        tools.addAction("Print…   Ctrl+P", self._print_page)
        tools.addAction("Save page as…", self._save_page)
        tools.addAction("View page source   Ctrl+U",
                        lambda: self.current_view() and self.open_url("view-source:"
                        + self.current_view().url().toString(), new_tab=True))
        tools.addAction("Developer tools   F12", lambda: self.inspect(element=False))
        m.addSeparator()
        m.addAction(f"{i18n.t('menu.help')} (F1)", self.open_help)
        m.addAction(i18n.t("menu.docs"), lambda: self.open_docs())
        # "&" is the menu mnemonic marker in Qt; double it so it renders literally.
        m.addAction(i18n.t("menu.roadmap").replace("&", "&&"), self.open_roadmap)
        m.addAction(i18n.t("menu.editions"), self.open_editions)
        self._build_language_menu(m.addMenu(i18n.t("settings.language")))
        # Update item shows a count when an update is available/downloaded, and refreshes each time the menu opens.
        self._menu_update_action = m.addAction(i18n.t("menu.check_updates"), self._update_menu_clicked)
        m.addAction(i18n.t("menu.about"), self._about)
        m.aboutToShow.connect(self._refresh_menu_update)
        return m

    def _build_language_menu(self, sub):
        """A checkable language picker. Switching applies live — the menu is
        rebuilt and the current page reloads, no manual restart needed. Beta
        languages are marked, and the hint is a clickable link to bykh.org."""
        from PySide6.QtGui import QActionGroup
        from .. import i18n
        grp = QActionGroup(sub)
        grp.setExclusive(True)
        cur = i18n.current()
        for code in i18n.available_languages():
            act = sub.addAction(i18n.display_name(code))   # endonym + " (beta)" where applicable
            act.setCheckable(True)
            act.setChecked(code == cur)
            grp.addAction(act)
            act.triggered.connect(lambda _checked=False, c=code: self._set_language(c))
        sub.addSeparator()
        hint = sub.addAction(i18n.t("settings.language.hint"))   # clickable → opens bykh.org
        hint.triggered.connect(lambda: self.open_url("https://bykh.org", new_tab=True))

    def apply_language(self, code: str):
        """Set + persist the UI language and rebuild the ⋮ menu so the change
        takes effect immediately (shared by the menu picker and the welcome page)."""
        from PySide6.QtCore import QSettings
        from .. import i18n
        applied = i18n.set_language(code)
        QSettings().setValue("appearance/language", applied)
        btn = getattr(self, "b_menu", None)
        if btn is not None:        # rebuild the main menu in the new language, live
            btn.setMenu(self._build_menu())

    def _set_language(self, code: str):
        from .. import i18n
        if code == i18n.current():
            return
        self.apply_language(code)
        v = self.current_view()    # internal pages (menu/editions/welcome) re-render on reload
        if v is not None:
            v.reload()
        if hasattr(self, "toast"):
            self.toast(i18n.t("settings.language.changed"))

    def _refresh_menu_update(self):
        act = getattr(self, "_menu_update_action", None)
        if act is None:
            return
        info = getattr(self, "_update_info", None)
        if getattr(self, "_pending_update", None):
            act.setText("⬆  Restart to finish updating   (1)")
        elif info and info.get("newer"):
            act.setText(f"⬆  Update to Wyrm {info.get('version', '')}   (1)")
        else:
            from .. import i18n
            act.setText(i18n.t("menu.check_updates"))

    def _update_menu_clicked(self):
        if getattr(self, "_pending_update", None):
            self._ask_restart()
        elif getattr(self, "_update_info", None) and self._update_info.get("newer"):
            self._open_update()
        else:
            self._check_updates()

    def open_help(self):
        """Built-in user guide in a new tab."""
        self.open_url("wyrm://help", new_tab=True)

    def open_docs(self, slug: str = ""):
        """How-to documentation for every Security-panel tool (wyrm://docs), optionally at one tool's section."""
        self.open_url("wyrm://docs" + (f"#{slug}" if slug else ""), new_tab=True)

    def open_roadmap(self):
        """The development roadmap (wyrm://roadmap) — shipped, in-review and planned features — in a new tab."""
        self.open_url("wyrm://roadmap", new_tab=True)

    def open_editions(self):
        """Standard vs Enterprise comparison (wyrm://editions) — honest positioning, no feature gating — in a new tab."""
        self.open_url("wyrm://editions", new_tab=True)

    def _clear_history_confirm(self):
        if QMessageBox.question(self, "Clear history", "Clear the saved search & address-bar history?") \
                == QMessageBox.StandardButton.Yes:
            self.clear_history()

    def _about(self):
        tor = f"<br>Tor {self.tor.version()} · SOCKS port {self.tor.socks_port}" if self.tor else ""
        try:   # surface the engine version so an outdated Chromium is visible at a glance (SEC-1)
            from PySide6.QtWebEngineCore import qWebEngineChromiumVersion, qWebEngineVersion
            engine = f"<br>Chromium {qWebEngineChromiumVersion()} · Qt WebEngine {qWebEngineVersion()}"
        except Exception:  # noqa: BLE001
            engine = ""
        from .. import edition as _ed
        box = QMessageBox(self)
        box.setWindowTitle("About Wyrm Browser")
        box.setIconPixmap(self.windowIcon().pixmap(64, 64))
        box.setText(f"<b>Wyrm Browser</b> {version_label()} · {_ed.current()} edition")
        box.setInformativeText(
                    "A <i>wyrm</i> is a wingless dragon — our mark, and the name of this browser.<br><br>"
                    "Built by <b>ByKh R&amp;D Group</b> · <b>bykh.org</b><br><b>HackPi</b> — Ethical Hackers Group<br>"
                    "Funded by <b>ByKh Group</b> &amp; <b>Kim Enterprise</b><br>"
                    f"Copyright © {years()} ByKh R&amp;D Group · HackPi{tor}{engine}<br><br>"
                    "Chromium engine via Qt WebEngine · Ad/tracker blocking via community filter lists · Tor: Tor Project")
        visit = box.addButton("Visit bykh.org", QMessageBox.ButtonRole.ActionRole)
        whatsnew = box.addButton("What's new", QMessageBox.ButtonRole.ActionRole)
        close = box.addButton(QMessageBox.StandardButton.Close)
        box.setDefaultButton(close)   # QA-U4: Enter closes the dialog, not "Visit bykh.org"
        box.setEscapeButton(close)
        box.exec()
        if box.clickedButton() is visit:  # open our website in Wyrm itself
            self.open_url("https://bykh.org", new_tab=True)
        elif box.clickedButton() is whatsnew:
            self._show_whats_new()

    def _refresh_zoom_pct(self):
        v = self.current_view()
        pct = int(round((v.zoomFactor() if v else 1.0) * 100))
        lbl = getattr(self, "_zoom_pct_lbl", None)
        if lbl is not None:
            lbl.setText(f"{pct}%")

    # kind -> (label, palette key or fixed colour) for the What's new dialog
    _WN_KINDS = (("new", "New", "interactive"), ("improved", "Improved", "success"),
                 ("security", "Security", "#b48cff"), ("fixed", "Fixed", "warning"))

    def _show_whats_new(self):
        """The What's new dialog: the version and a coloured-text count per kind, then this build's changes grouped
        (New / Improved / Security / Fixed) — area, bold headline and readable detail per change, no badges."""
        from html import escape
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QPixmap
        from PySide6.QtWidgets import (QDialog, QFrame, QHBoxLayout, QLabel, QPushButton,
                                       QScrollArea, QVBoxLayout, QWidget)
        from .. import __build__, __version__, theme, updater
        p = theme.resolve_palette(getattr(self, "theme_name", "dark"), getattr(self, "mode", "blue"))
        items = updater.rich_changes()

        bgh = p["bg"].lstrip("#")
        light = (0.299 * int(bgh[0:2], 16) + 0.587 * int(bgh[2:4], 16) + 0.114 * int(bgh[4:6], 16)) > 160

        def colour(key):
            if light and key == "warning":
                return "#8e6a00"   # readable amber on light backgrounds (the yellow is too faint as text)
            return key if key.startswith("#") else p.get(key, p["interactive"])

        def rgba(hex_color, a):
            h = hex_color.lstrip("#")
            return f"rgba({int(h[0:2], 16)}, {int(h[2:4], 16)}, {int(h[4:6], 16)}, {a})"

        d = QDialog(self, Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        d.setObjectName("ConfirmDialog")
        d.setFixedWidth(620)   # a fixed width lets the list be measured exactly (wrapped text), see below
        # Carbon (IBM) styling: flat layer surfaces, square corners, a left accent bar per item, structured type.
        d.setStyleSheet(f"""
            QFrame#WnCard {{ background: {p['layer']}; border: none; border-radius: 0; }}
            QLabel#WnTitle {{ font-size: 22px; font-weight: 600; color: {p['text']}; }}
            QLabel#WnSub {{ font-size: 12.5px; color: {p['muted']}; }}
            QLabel#WnItemTitle {{ font-size: 14px; font-weight: 600; color: {p['text']}; }}
            QLabel#WnItemBody {{ font-size: 13px; color: {p['muted']}; }}
            QLabel#WnArea {{ font-size: 12px; font-weight: 600; color: {p['muted']}; padding-top: 2px; }}
            QLabel#WnSection {{ font-size: 15px; font-weight: 600; }}
            QLabel#WnCount {{ font-size: 11px; color: {p['muted']}; }}
        """)
        outer = QVBoxLayout(d)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # ---- header: logo, title, exact version, and the counts per kind as coloured text ----
        head = QWidget(objectName="WnHead")
        head.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        hl = QHBoxLayout(head)
        hl.setContentsMargins(26, 22, 26, 18)
        hl.setSpacing(16)
        icon = self._app_icon_path() if hasattr(self, "_app_icon_path") else ""
        pm = QPixmap(icon) if icon else QPixmap()
        if not pm.isNull():
            lg = QLabel()
            lg.setPixmap(pm.scaled(52, 52, Qt.AspectRatioMode.KeepAspectRatio,
                                   Qt.TransformationMode.SmoothTransformation))
            lg.setFixedSize(52, 52)
            hl.addWidget(lg, 0, Qt.AlignmentFlag.AlignTop)
        tcol = QVBoxLayout()
        tcol.setSpacing(3)
        tcol.addWidget(QLabel("What's new", objectName="WnTitle"))
        ver = f"Wyrm Browser {__version__}" + (f"  ·  build {__build__}" if __build__ else "")
        tcol.addWidget(QLabel(ver, objectName="WnSub"))
        counts = {k: sum(1 for i in items if i["kind"] == k) for k, _, _ in self._WN_KINDS}
        summary = [f"<span style='color:{colour(key)}; font-weight:600'>{counts[k]} {label.lower()}</span>"
                   for k, label, key in self._WN_KINDS if counts[k]]
        if summary:   # plain coloured text, e.g. "13 new · 6 improved · 1 fixed" — no badges
            sl = QLabel(f"<span style='color:{p['muted']}'>&nbsp;·&nbsp;</span>".join(summary))
            sl.setTextFormat(Qt.TextFormat.RichText)
            sl.setStyleSheet("font-size: 13px; padding-top: 6px;")
            tcol.addWidget(sl)
        hl.addLayout(tcol, 1)
        outer.addWidget(head)

        # ---- body: sections of cards; hugs short lists, scrolls long ones ----
        sa = QScrollArea()
        sa.setWidgetResizable(True)
        sa.setFrameShape(QFrame.Shape.NoFrame)
        sa.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        body.setObjectName("WnBody")
        bl = QVBoxLayout(body)
        bl.setContentsMargins(26, 16, 26, 10)
        bl.setSpacing(8)
        if items:
            for k, label, key in self._WN_KINDS:
                group = [i for i in items if i["kind"] == k]
                if not group:
                    continue
                c = colour(key)
                sec = QHBoxLayout()
                sec.setContentsMargins(0, 8 if bl.count() else 0, 0, 2)
                sec.setSpacing(8)
                st = QLabel(label, objectName="WnSection")
                st.setStyleSheet(f"color: {c};")
                sec.addWidget(st)
                sec.addWidget(QLabel(str(len(group)), objectName="WnCount"))
                sec.addStretch(1)
                bl.addLayout(sec)
                for it in group:
                    card = QFrame(objectName="WnCard")
                    card.setStyleSheet(f"QFrame#WnCard {{ border-left: 3px solid {c}; }}")
                    cl = QVBoxLayout(card)
                    cl.setContentsMargins(14, 10, 14, 11)
                    cl.setSpacing(4)
                    title, detail = it["title"], it["body"]
                    if len(title) > 80 and not detail:   # one long sentence: show it as plain readable text
                        title, detail = "", title
                    if title or it["area"]:
                        top = QHBoxLayout()
                        top.setSpacing(8)
                        if it["area"]:
                            area = QLabel(it["area"] + "  ·", objectName="WnArea")   # plain text prefix, no tag box
                            area.setTextFormat(Qt.TextFormat.PlainText)   # render ' and & literally, never as entities
                            top.addWidget(area, 0, Qt.AlignmentFlag.AlignTop)
                        if title:
                            tl = QLabel(title, objectName="WnItemTitle")
                            tl.setTextFormat(Qt.TextFormat.PlainText)      # ditto — fixes "What&#x27;s" showing raw
                            tl.setWordWrap(True)
                            top.addWidget(tl, 1)
                        else:
                            top.addStretch(1)
                        cl.addLayout(top)
                    if len(detail) > 280:   # keep cards scannable; the full text is under "Full release notes"
                        detail = detail[:280].rsplit(" ", 1)[0].rstrip(",;:—– ") + " …"
                    if detail:
                        dl = QLabel(f"<div style='line-height:140%'>{escape(detail)}</div>", objectName="WnItemBody")
                        dl.setTextFormat(Qt.TextFormat.RichText)
                        dl.setWordWrap(True)
                        cl.addWidget(dl)
                    bl.addWidget(card)
        else:
            lab = QLabel("This update brings behind-the-scenes fixes and stability improvements.",
                         objectName="WnItemBody")
            lab.setWordWrap(True)
            bl.addWidget(lab)
        sa.setWidget(body)
        outer.addWidget(sa)

        # ---- footer: primary action only (no external source/repo link) ----
        line = QFrame()
        line.setFixedHeight(1)
        line.setStyleSheet(f"background: {p['border']};")
        outer.addWidget(line)
        foot = QHBoxLayout()
        foot.setContentsMargins(26, 12, 26, 16)
        foot.addStretch(1)
        ok = QPushButton("Got it", objectName="Primary")
        ok.setMinimumWidth(120)
        ok.setDefault(True)
        ok.clicked.connect(d.accept)
        foot.addWidget(ok)
        outer.addLayout(foot)
        # Hug the list: measure it at the width it will really have, so wrapped lines are counted correctly (a
        # plain size hint guesses at a narrower width and leaves a big empty gap under short lists). Long lists
        # stop at 470px and scroll.
        need = body.heightForWidth(620)
        if need <= 0:
            need = body.sizeHint().height()
        sa.setFixedHeight(min(470, need))
        d.adjustSize()
        d.exec()

    def _copy_all_tab_urls(self):
        from PySide6.QtGui import QGuiApplication
        urls = []
        for i in range(self.tabbar.count()):
            v = self.tabbar.tabData(i)
            u = v.url().toString() if v else ""
            if u.startswith("http"):
                urls.append(u)
        if urls:
            QGuiApplication.clipboard().setText("\n".join(urls))
            self.toast(f"Copied {len(urls)} tab URL(s)")
        else:
            self.toast("No web pages open to copy")

    _SHORTCUTS = [
        ("Tabs & windows", [
            ("Ctrl+T", "New tab"), ("Ctrl+N", "New window"), ("Ctrl+Shift+N", "Private window"),
            ("Ctrl+W", "Close tab"), ("Ctrl+Shift+T", "Reopen closed tab"),
            ("Ctrl+Tab", "Next tab"), ("Ctrl+Shift+Tab", "Previous tab"),
            ("Ctrl+1…8", "Go to tab"), ("Ctrl+9", "Last tab"), ("Ctrl+Shift+A", "Search tabs")]),
        ("Navigation", [
            ("Ctrl+L", "Focus address bar"), ("Alt+←/→", "Back / forward"), ("F5", "Reload"),
            ("Ctrl+Shift+R", "Hard reload"), ("Alt+Home", "Home"), ("Esc", "Stop")]),
        ("Page", [
            ("Ctrl+F", "Find in page"), ("Ctrl+G", "Find next"), ("Ctrl + / Ctrl -", "Zoom in / out"),
            ("Ctrl+0", "Reset zoom"), ("Ctrl+Alt+R", "Reader mode"), ("Ctrl+Alt+P", "Picture in picture (video)"), ("Ctrl+S", "Save page"),
            ("Ctrl+P", "Print"), ("Ctrl+U", "View source"), ("F12", "Developer tools")]),
        ("Tools", [
            ("Ctrl+K", "Command palette"), ("Ctrl+Shift+S", "Security panel"),
            ("Ctrl+Shift+F", "Add finding"), ("Ctrl+D", "Bookmark"), ("Ctrl+Shift+B", "Bookmarks bar"),
            ("Ctrl+,", "Settings"), ("Ctrl+/", "This shortcut list"), ("F11", "Full screen"),
            ("Shift+F11", "Security panel full screen"), ("F1", "Help")]),
    ]

    def _show_shortcuts(self):
        from html import escape
        rows = []
        for group, items in self._SHORTCUTS:
            rows.append(f"<tr><td colspan='2' style='padding:14px 0 4px;font-weight:700;color:#8d8d8d'>{group}</td></tr>")
            for keys, desc in items:
                rows.append(f"<tr><td style='padding:3px 18px 3px 0'>{escape(desc)}</td>"
                            f"<td style='white-space:nowrap'><kbd style='font-family:monospace;background:rgba(128,128,128,.18);"
                            f"padding:2px 7px;border-radius:5px'>{escape(keys)}</kbd></td></tr>")
        html = f"<table style='border-collapse:collapse'>{''.join(rows)}</table>"
        box = QMessageBox(self)
        box.setWindowTitle("Keyboard shortcuts")
        box.setText("<b>Keyboard shortcuts</b>")
        box.setInformativeText(html)
        box.setStandardButtons(QMessageBox.StandardButton.Close)
        box.exec()

    def _open_command_palette(self):
        pal = getattr(self, "_cmd_palette", None)
        if pal is None:
            from .palette import CommandPalette
            pal = self._cmd_palette = CommandPalette(self)
        pal.popup()

    def _command_list(self):
        """Commands shown in the Ctrl+K palette: (label, search keywords, callable)."""
        from ..panels import toolnav
        cmds = [
            ("New tab", "open create", self._new_tab_focus),
            ("New window", "open", self.open_new_window),
            ("New private window", "incognito privacy", self.open_private_window),
            ("New Tor window", "anonymous onion privacy", self.open_tor_window),
            ("Reopen closed tab", "restore undo", self.reopen_closed_tab),
            ("Search tabs", "switch find tab", self._open_tab_search),
            ("Copy all tab URLs", "export links targets", self._copy_all_tab_urls),
            ("Reload page", "refresh", self._reload_or_stop),
            ("Hard reload (bypass cache)", "refresh force", self._hard_reload),
            ("Find in page", "search text", self._show_find),
            ("Zoom in", "bigger larger", lambda: self._zoom(0.1)),
            ("Zoom out", "smaller", lambda: self._zoom(-0.1)),
            ("Reset zoom to 100%", "zoom default", lambda: self._zoom(0)),
            ("Toggle full screen", "fullscreen f11", self._toggle_fullscreen),
            ("Full-screen the Security panel", "security panel fullscreen shift+f11 tools", self._toggle_security_fullscreen),
            ("Toggle bookmarks bar", "bookmarks", self._toggle_bookmarks_bar),
            ("Toggle dark mode on websites", "theme night", self._toggle_web_dark),
            ("Reader mode", "article read distraction-free clean", self._toggle_reader),
            ("Picture in picture", "pip video youtube float mini player popout", lambda: self.toggle_pip()),
            ("Print page", "pdf", self._print_page),
            ("Save page as…", "download html", self._save_page),
            ("View page source", "html source", lambda: self.current_view() and self.open_url(
                "view-source:" + self.current_view().url().toString(), new_tab=True)),
            ("Scan this page (security)", "analyze grade overview", lambda: (
                self.security.show_tab("Overview"),
                __import__("PySide6.QtCore", fromlist=["QTimer"]).QTimer.singleShot(
                    50, self.security.overview.analyze_current))),
            ("Add finding for this page", "report issue", lambda: self.add_finding_dialog()),
            ("Add this site to engagement scope", "scope target authorize", self.add_current_to_scope),
            ("Crawl + scan this site", "audit spider vulnerability active", lambda: (
                self.security.show_tab("Audit"), self.security.audit._run_crawl())),
            ("Scan in-scope traffic", "audit vulnerability active", lambda: (
                self.security.show_tab("Audit"), self.security.audit._run_site())),
            ("Clear browsing data", "history cookies cache privacy", self.clear_browsing_data),
            ("History", "visited", self.open_history),
            ("Settings", "preferences options config", self._open_settings),
            ("What's new", "changelog release", self._show_whats_new),
            ("Keyboard shortcuts", "keys cheatsheet hotkeys", self._show_shortcuts),
            ("User guide (How to use)", "help docs", lambda: self.open_url("wyrm://help", new_tab=True)),
            ("Security tools guide", "docs how to use security tools documentation", lambda: self.open_url("wyrm://docs", new_tab=True)),
        ]
        names = {n for _t, items in toolnav.GROUPS for n in items}
        for name in names:   # open any security tool by name
            info = toolnav.TOOL_INFO.get(name, ("", ""))
            cmds.append((f"Open {name}", "tool security " + info[1], lambda n=name: self.security.show_tab(n)))
        for i in range(self.tabbar.count()):   # switch to any open tab
            v = self.tabbar.tabData(i)
            if v is None:
                continue
            title = (self.tabbar.tabText(i) or v.title() or "Tab").strip() or "Tab"
            url = v.url().toString()
            cmds.append((f"Switch to tab: {title}", "tab " + url,
                         lambda view=v: self.tabbar.setCurrentIndex(self._index_of(view))))
        hist = getattr(self, "history_db", None)   # jump to a recently-visited page
        if hist is not None and not self.tor and not self.private:
            try:
                for e in hist.entries(limit=40):
                    u = e.get("url", "")
                    if not u.startswith("http"):
                        continue
                    label = (e.get("title") or u)[:70]
                    cmds.append((f"History: {label}", "history visited " + u,
                                 lambda url=u: self.open_url(url, new_tab=True)))
            except Exception:  # noqa: BLE001 — history is best-effort
                pass
        return cmds

    def _open_settings(self):
        SettingsDialog(self).exec()

    def prompt_restart_for_proxy(self):
        if QMessageBox.question(self, "Restart required",
                                "Proxy settings apply after a restart. Restart now?") == QMessageBox.StandardButton.Yes:
            args = sys.argv[1:] if getattr(sys, "frozen", False) else sys.argv
            QProcess.startDetached(sys.executable, args)
            self._force_close = True
            self.close()
