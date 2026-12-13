#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/docks.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Side panels (docks): title bars, floating/detaching, developer tools."""
from __future__ import annotations

import sys

from PySide6.QtCore import QEvent, QObject, QTimer, Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QHBoxLayout, QLabel, QToolButton, QWidget

from .. import theme
from ..ui.common import make_icon


class _DevToolsShortcutFilter(QObject):
    """Let the embedded Chromium DevTools own its search/zoom keys while it has focus.

    Wyrm registers Ctrl+F, Ctrl+G, F3, Ctrl+P and the Ctrl+ +/-/0 zoom keys as
    window-context QActions (chrome.py). Those fire whenever the window — or any
    child, including the DevTools dock's web view — has keyboard focus, so pressing
    Ctrl+F inside DevTools opened Wyrm's page-find instead of the Elements-panel
    search; it never reached DevTools at all. Key events for a QWebEngineView are
    delivered to an internal child widget, so an app-level filter is the reliable
    way to see them. When the focus target is inside the DevTools view we accept
    the ShortcutOverride probe Qt sends before firing a shortcut, which tells Qt to
    skip the QAction and deliver the keystroke straight to DevTools."""

    def __init__(self, view):
        super().__init__(view)
        self._view = view

    def eventFilter(self, obj, event):
        if event.type() != QEvent.Type.ShortcutOverride:
            return False
        view = self._view
        if view is None:
            return False
        # Is the event target the DevTools view or one of its internal descendants?
        w = obj
        inside = False
        while w is not None:
            if w is view:
                inside = True
                break
            w = w.parent()
        if not inside:
            return False
        ctrl = Qt.KeyboardModifier.ControlModifier
        mods = event.modifiers() & (
            Qt.KeyboardModifier.ControlModifier
            | Qt.KeyboardModifier.ShiftModifier
            | Qt.KeyboardModifier.AltModifier
            | Qt.KeyboardModifier.MetaModifier
        )
        key = event.key()
        own = (
            (mods == ctrl and key in (
                Qt.Key.Key_F, Qt.Key.Key_G, Qt.Key.Key_P,
                Qt.Key.Key_Plus, Qt.Key.Key_Equal, Qt.Key.Key_Minus, Qt.Key.Key_0,
            ))
            or (mods == Qt.KeyboardModifier.NoModifier and key == Qt.Key.Key_F3)
        )
        if own:
            event.accept()
            return True
        return False


class DocksMixin:
    """Side panels (docks): title bars, floating/detaching, developer tools. (Mixed into MainWindow.)"""

    def _dock_titlebar(self, dock, title: str, closable: bool = True):
        """Custom, clearly-visible title bar for a dock (float + close), replacing Qt's tiny native buttons.
        closable=False omits the close X (Developer Tools has Chromium's own close, so two looked redundant)."""
        bar = QWidget(objectName="DockTitle")
        h = QHBoxLayout(bar)
        # 6px top/bottom around the 30px buttons = 42px *natural* height. The dock lays its content out from the
        # title widget's sizeHint, so a fixed height alone made the content slide 12px under the title bar
        # (it clipped the top of Developer Tools).
        h.setContentsMargins(14, 6, 6, 6)
        h.setSpacing(2)
        lbl = QLabel(title, objectName="DockTitleLabel")
        h.addWidget(lbl, 1)
        buttons = []
        if dock is getattr(self, "security", None):   # the tools panel can pop out into a standalone window
            b_detach = QToolButton()
            b_detach.setToolTip("Open the tools in their own window (stays open if you close the browser)")
            b_detach.clicked.connect(self.detach_tools)
            buttons.append((b_detach, "win_max"))
        b_float = QToolButton()
        b_float.setToolTip("Detach into its own window / dock back")
        b_float.clicked.connect(lambda: self._toggle_float(dock))
        buttons.append((b_float, "win_restore"))
        b_fs = QToolButton()
        b_fs.setToolTip("Full screen (Esc to exit)")
        b_fs.clicked.connect(lambda _c=False, d=dock: self._toggle_dock_fullscreen(d))
        buttons.append((b_fs, "fullscreen"))
        dock._fs_btn = b_fs   # kept so _toggle_dock_fullscreen can update its tooltip to reflect state
        b_close = None
        if closable:
            b_close = QToolButton(objectName="DockClose")
            b_close.setToolTip("Close panel")
            b_close.clicked.connect(dock.close)
            buttons.append((b_close, "win_close"))
        for b, icon in buttons:
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setFixedSize(30, 30)
            b.setIconSize(b.iconSize().scaled(18, 18, Qt.AspectRatioMode.KeepAspectRatio))
            self._icon_buttons.append((b, icon))  # recolored by apply_theme
            h.addWidget(b)
        if b_close is not None:
            # close X turns white on the red hover (otherwise a dark X on red is hard to read)
            b_close.enterEvent = lambda e, b=b_close: b.setIcon(make_icon("win_close", "#ffffff"))
            b_close.leaveEvent = lambda e, b=b_close: b.setIcon(
                make_icon("win_close", theme.PALETTES[self.theme_name]["icon"]))
        bar.setFixedHeight(42)
        dock.setTitleBarWidget(bar)
        if closable:
            # Ctrl+W closes the panel when focus is inside it — notably when it's floating in its own window,
            # where the main window's Ctrl+W (close tab) never reached it (UX-1).
            sc = QShortcut(QKeySequence("Ctrl+W"), dock)
            sc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            sc.activated.connect(dock.close)
        # Esc leaves full screen (only acts while the dock is actually full-screen, so it won't swallow Esc elsewhere)
        esc = QShortcut(QKeySequence("Escape"), dock)
        esc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        esc.activated.connect(lambda d=dock: self._toggle_dock_fullscreen(d) if d.isFullScreen() else None)
        # frame the panel whenever it becomes a separate window (button OR dragged out), so the split is obvious
        dock.topLevelChanged.connect(lambda top, d=dock: self._mark_detached(d, top))

    # ------------------------------------------------------------------ detach the tools into their own window
    def detach_tools(self):
        """Pop the Security panel's content out into a standalone ToolsWindow that outlives the browser window."""
        if getattr(self, "_tools_window", None) is not None:
            self._tools_window.raise_()
            self._tools_window.activateWindow()
            return
        content = self.security.widget()
        if content is None:
            return
        from .toolswindow import ToolsWindow
        # setCentralWidget reparents `content` out of the dock (a widget has one parent), so the dock is left empty;
        # hide it. The SecurityPanel dock object itself stays owned by the browser window.
        self._tools_window = ToolsWindow(self, content)
        self.security.hide()
        self._tools_window.show()
        self._tools_window.raise_()
        self._tools_window.activateWindow()

    def redock_tools(self, show_browser: bool = False):
        """Move the tools back into the browser dock and drop the standalone window."""
        tw = getattr(self, "_tools_window", None)
        if tw is None:
            return
        self._tools_window = None
        content = tw.centralWidget()
        if content is not None:
            content.setParent(None)
            self.security.setWidget(content)
        self.security.show()
        tw.deleteLater()
        if show_browser and self.isHidden():
            self.showNormal()
            self.raise_()
            self.activateWindow()

    def tools_detached(self) -> bool:
        return getattr(self, "_tools_window", None) is not None

    def _mark_detached(self, dock, floating):
        dock.setProperty("detached", bool(floating))
        dock.style().unpolish(dock)
        dock.style().polish(dock)
        if floating:  # give the detached window a soft drop shadow so it reads as a separate window
            QTimer.singleShot(0, lambda: self._native_window_shadow(dock))

    @staticmethod
    def _native_window_shadow(w):
        """Best-effort native drop shadow for a floating window (Windows DWM). No-op elsewhere."""
        if sys.platform != "win32":
            return
        try:
            import ctypes

            class _MARGINS(ctypes.Structure):
                _fields_ = [("l", ctypes.c_int), ("r", ctypes.c_int), ("t", ctypes.c_int), ("b", ctypes.c_int)]
            hwnd = int(w.winId())
            # a 1px extended frame makes DWM composite a drop shadow around the window
            ctypes.windll.dwmapi.DwmExtendFrameIntoClientArea(hwnd, ctypes.byref(_MARGINS(1, 1, 1, 1)))
        except Exception:  # noqa: BLE001 - purely cosmetic
            pass

    def _toggle_float(self, dock):
        floating = not dock.isFloating()
        dock.setFloating(floating)
        if floating:  # give the detached window a comfortable size and center it on the main window
            dock.resize(760, max(640, int(self.height() * 0.8)))
            c = self.geometry().center()
            dock.move(c.x() - dock.width() // 2, c.y() - dock.height() // 2)
            dock.raise_()
            dock.activateWindow()
        self._mark_detached(dock, floating)

    def _toggle_dock_fullscreen(self, dock):
        """Make a panel fill the whole screen and back. It floats (becomes its own top-level window) and goes
        full-screen; toggling again — or Esc — restores its previous docked/floating place and size."""
        if dock.isFullScreen():
            was_floating = bool(dock.property("_fs_was_floating"))
            geo = dock.property("_fs_prev_geo")
            dock.showNormal()
            if was_floating:
                dock.setFloating(True)
                if geo is not None:
                    dock.setGeometry(geo)
            else:
                area = dock.property("_fs_dock_area") or Qt.DockWidgetArea.RightDockWidgetArea
                dock.setFloating(False)
                self.addDockWidget(area, dock)
                dock.show()
            self._mark_detached(dock, dock.isFloating())
        else:
            dock.setProperty("_fs_was_floating", dock.isFloating())
            if dock.isFloating():
                dock.setProperty("_fs_prev_geo", dock.geometry())
            else:
                dock.setProperty("_fs_dock_area", self.dockWidgetArea(dock))
                dock.setFloating(True)   # a floating dock is a top-level window, so it can go full-screen
            dock.showFullScreen()
        btn = getattr(dock, "_fs_btn", None)
        if btn is not None:
            btn.setToolTip("Exit full screen (Esc)" if dock.isFullScreen() else "Full screen (Esc to exit)")
        dock.raise_()
        dock.activateWindow()

    def _toggle_security_fullscreen(self):
        """Shift+F11 / menu: full-screen the Security panel from anywhere — open it first if it's closed, and if the
        tools are popped out into their own window, full-screen that window instead."""
        tw = getattr(self, "_tools_window", None)
        if tw is not None:
            tw.showNormal() if tw.isFullScreen() else tw.showFullScreen()
            tw.raise_()
            tw.activateWindow()
            return
        dock = getattr(self, "security", None)
        if dock is None:
            return
        if not dock.isFullScreen() and not dock.isVisible():
            dock.show()
        self._toggle_dock_fullscreen(dock)

    def _setup_dock_titlebars(self):
        self._dock_titlebar(self.security, "Security")
        self._dock_titlebar(self.panel, "Papers")

    def _ensure_devtools(self):
        if getattr(self, "devtools_dock", None):
            return
        from PySide6.QtWidgets import QDockWidget
        self.devtools_view = QWebEngineView()
        self.devtools_view.setPage(QWebEnginePage(self.profile, self.devtools_view))
        self.devtools_dock = QDockWidget("Developer Tools", self)
        self.devtools_dock.setObjectName("DevToolsDock")
        self.devtools_dock.setWidget(self.devtools_view)
        # no Wyrm close X: Chromium's DevTools has its own close. Wire that close to our dock so one button works.
        self._dock_titlebar(self.devtools_dock, "Developer Tools", closable=False)
        self.devtools_view.page().windowCloseRequested.connect(self.devtools_dock.close)
        # Let DevTools own its own search/zoom keys while it has focus (see _DevToolsShortcutFilter).
        from PySide6.QtWidgets import QApplication
        self._devtools_key_filter = _DevToolsShortcutFilter(self.devtools_view)
        QApplication.instance().installEventFilter(self._devtools_key_filter)
        self.apply_theme(self.theme_mode)  # recolor the new title-bar icons
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.devtools_dock)
        self.resizeDocks([self.devtools_dock], [340], Qt.Orientation.Vertical)

    def _devtools(self):
        v = self.current_view()
        if v:
            self.inspect(v, element=False)

    def inspect(self, view=None, element=True):
        view = view or self.current_view()
        if not view:
            return
        self._ensure_devtools()
        self.devtools_dock.show()
        view.page().setDevToolsPage(self.devtools_view.page())
        if element:
            view.page().triggerAction(QWebEnginePage.WebAction.InspectElement)
