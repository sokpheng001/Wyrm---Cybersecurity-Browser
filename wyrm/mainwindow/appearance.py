#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/appearance.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Light/dark theme and Red/Blue team mode."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication

from .. import pages, theme, winframe
from ..ui.common import make_icon


class AppearanceMixin:
    """Light/dark theme and Red/Blue team mode. (Mixed into MainWindow.)"""

    # ---- force dark mode on websites (Chromium auto-dark) ----
    def _apply_web_dark(self):
        from PySide6.QtWebEngineCore import QWebEngineSettings
        wa = QWebEngineSettings.WebAttribute
        prof = getattr(self, "profile", None)
        if not hasattr(wa, "ForceDarkMode") or prof is None:
            return
        on = bool(self.settings.value("ui/force_dark", False, type=bool))
        prof.settings().setAttribute(wa.ForceDarkMode, on)   # applies to pages in this window's profile

    def _toggle_web_dark(self):
        on = not bool(self.settings.value("ui/force_dark", False, type=bool))
        self.settings.setValue("ui/force_dark", on)
        self._apply_web_dark()
        v = self.current_view()
        if v is not None and v.url().scheme() in ("http", "https"):
            v.reload()   # re-render the open page with the new setting
        self.toast("Dark mode for websites: ON — reload pages to apply" if on
                   else "Dark mode for websites: OFF")

    # ---- festive app icon (Christmas, Khmer New Year, Water Festival…) ----
    def _apply_app_icon(self):
        """Set the application/taskbar icon: the festive variant during a festival (unless turned off), else base."""
        from pathlib import Path

        from PySide6.QtGui import QIcon
        base = str(Path(__file__).resolve().parent.parent / "assets" / "icon.png")
        icon = QIcon(base)
        try:
            if bool(self.settings.value("appearance/festive_icon", True, type=bool)):
                from .. import festival
                fest = festival.current_festival()
                if fest is not None:
                    icon = festival.festival_icon(base, fest)
        except Exception:  # noqa: BLE001 — a decorative icon must never break the app
            pass
        app = QApplication.instance()
        if app is not None:
            app.setWindowIcon(icon)

    def _toggle_festive_icon(self):
        on = not bool(self.settings.value("appearance/festive_icon", True, type=bool))
        self.settings.setValue("appearance/festive_icon", on)
        self._apply_app_icon()
        from .. import festival
        fest = festival.current_festival()
        if on and fest is not None:
            self.toast(f"Festive app icon: ON — {fest.name}")
        elif on:
            self.toast("Festive app icon: ON — the icon dresses up during festivals")
        else:
            self.toast("Festive app icon: OFF")

    # ================================================================ theme / settings
    def _effective_theme(self) -> str:
        if self.theme_mode in ("dark", "light", "hacker", "venom"):
            return self.theme_mode
        scheme = QGuiApplication.styleHints().colorScheme()
        return "light" if scheme == Qt.ColorScheme.Light else "dark"

    def apply_theme(self, mode: str):
        """mode: 'venom' | 'dark' | 'light' | 'hacker' | 'system' (follows the OS setting live)."""
        self.theme_mode = mode
        self.settings.setValue("theme", mode)
        name = self._effective_theme()
        self.theme_name = name
        for act in getattr(self, "_theme_actions", {}).values():
            act.setChecked(act.data() == mode)
        app = QApplication.instance()
        # The stylesheet/palette are application-global, so they only need to be (re)applied when they actually
        # change. Skipping an unchanged re-apply avoids re-polishing EVERY widget in the app — the 2–3s cost that
        # made opening a second window / tearing off a tab lag, since those windows share the already-set style.
        qss = theme.stylesheet(name, self.data_dir / "ui", self.mode)
        if app.styleSheet() != qss:
            # Freeze repaints while style/palette swap so Qt repaints once instead of flashing intermediate states.
            self.setUpdatesEnabled(False)
            try:
                app.setStyle(theme.AppStyle())
                app.setPalette(theme.palette(name, self.mode))
                app.setStyleSheet(qss)
            finally:
                self.setUpdatesEnabled(True)
        p = theme.resolve_palette(name, self.mode)
        # internal pages: the Hacker and Venom themes follow the dark page style, everything else uses its own name
        pages.THEME = "dark" if name in ("hacker", "venom") else name
        pages.MODE = self.mode
        self.loading_bar.COLOR = QColor(p["interactive"])
        ic = p["icon"]
        for btn, icon in self._icon_buttons:
            btn.setIcon(make_icon(icon, p["shell_text"] if btn in self._shell_buttons else ic))
        for act, icon in self._dock_actions:
            act.setIcon(make_icon(icon, ic))
        winframe.set_border_color(self, p["shell"]) if getattr(self, "_frame_installed", False) else None
        self._update_mode_chip()
        if hasattr(self, "_refresh_bookmarks_bar"):
            self._refresh_bookmarks_bar()   # recolour generic/fallback bookmark icons for the new theme
        self._sync_chrome()
        cur = self.current_view()
        for i in range(self.tabbar.count()):  # internal pages follow the theme/mode
            view = self.tabbar.tabData(i)
            if hasattr(view, "_sync_page_bg"):
                view._sync_page_bg(view.url())   # W2: repaint background in the new theme, no flash
            if view.url().scheme() == "wyrm":
                # bypass cache: wyrm:// pages are dynamic (theme/mode), a soft reload serves a stale copy.
                # Only reload the visible tab now — reloading every background wyrm:// tab (the start page
                # re-fetches news/weather/favicons) is what made a red↔blue switch lag. Background tabs are
                # marked and refreshed lazily the next time they're shown.
                if view is cur:
                    view.page().triggerAction(QWebEnginePage.WebAction.ReloadAndBypassCache)
                else:
                    self._theme_dirty_views.add(view)

    def apply_mode(self, mode: str):
        """Red (offensive/elite) ↔ Blue (defensive/standard): swaps the accent and start-page emphasis."""
        self.mode = mode if mode in ("blue", "red") else "red"
        self.settings.setValue("mode", self.mode)
        for act in getattr(self, "_mode_actions", {}).values():
            act.setChecked(act.data() == self.mode)
        # reshape the security panel to the team's workspace (Blue = Defense tools, Red = full offensive toolset)
        self.security.set_mode(self.mode)
        self.apply_theme(self.theme_mode)  # re-applies palette/stylesheet with the mode accent + reloads pages
        if self.mode == "red":
            self.toast("Red team mode is ON — offensive workflow: recon and testing tools first. "
                       "Click the RED TEAM chip to switch back.", 4500)
        else:
            self.toast("Blue team mode is ON — defensive workflow: protection and analysis first. "
                       "Click the BLUE TEAM chip to switch.", 4500)

    def _update_mode_chip(self):
        if not hasattr(self, "mode_chip"):
            return
        red = self.mode == "red"
        self.mode_chip.set_mode("RED TEAM" if red else "BLUE TEAM", "#da1e28" if red else "#0f62fe")
        self.mode_chip.setToolTip("Red team (offensive/elite) — click to switch" if red
                                  else "Blue team (defensive/standard) — click to switch")

    def _toggle_mode(self):
        self.apply_mode("blue" if self.mode == "red" else "red")
