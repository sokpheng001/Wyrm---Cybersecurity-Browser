#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/tabbar.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Tab strip with Chrome-style drag tear-off.

Dragging a tab stays a normal reorder inside the strip (Qt handles it). Dragging it well clear of the strip
(far below/above it) and releasing there pops that tab out into its own window, like other browsers."""
from __future__ import annotations

from html import escape

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QApplication, QTabBar, QToolTip

from .. import sysres

_TEAR_MARGIN = 60   # px past the strip edge before a drag counts as "tear this tab off into a new window"


class TearOffTabBar(QTabBar):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._press_index = -1

    # ------------------------------------------------------------------ hover tooltip
    def event(self, e):
        # Brave-style: hovering a tab shows its title and how much memory that tab is using. Read on demand
        # (only when a tooltip is about to show) so there's no background polling cost.
        if e.type() == QEvent.Type.ToolTip:
            i = self.tabAt(e.pos())
            if i >= 0:
                QToolTip.showText(e.globalPos(), self._resource_tooltip(i), self, self.tabRect(i))
                return True
        return super().event(e)

    def _resource_tooltip(self, i: int) -> str:
        view = self.tabData(i)
        title = (self.tabText(i).replace("🔇", "").strip()
                 or (view.page().title() if view is not None and view.page() else "") or "New tab")
        lines = [f"<b>{escape(title)}</b>"]
        pid = 0
        try:
            if view is not None and view.page() is not None:
                pid = int(view.page().renderProcessPid() or 0)
        except Exception:  # noqa: BLE001 - not available on every Qt build
            pid = 0
        rss = sysres.rss_bytes(pid) if pid else None
        if rss:
            # QtWebEngine may run several tabs in one renderer process; split the process memory across the tabs
            # that share it so each tab's figure is an honest estimate rather than the whole process repeated.
            shared = max(1, self._tabs_sharing_pid(pid))
            per_tab = rss // shared
            note = f" (shared by {shared} tabs)" if shared > 1 else ""
            lines.append(f"<span style='color:gray'>Memory: ~{sysres.human_bytes(per_tab)}{note}</span>")
        return "<br>".join(lines)

    def _tabs_sharing_pid(self, pid: int) -> int:
        n = 0
        for j in range(self.count()):
            v = self.tabData(j)
            try:
                if v is not None and v.page() is not None and int(v.page().renderProcessPid() or 0) == pid:
                    n += 1
            except Exception:  # noqa: BLE001
                pass
        return n

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._press_index = self.tabAt(e.position().toPoint())
        super().mousePressEvent(e)

    def paintEvent(self, e):
        super().paintEvent(e)
        # draw a 3px colour strip at the top of any tab the user has assigned a colour (lightweight tab grouping)
        colored = [(i, getattr(self.tabData(i), "tab_color", None)) for i in range(self.count())]
        colored = [(i, c) for i, c in colored if c and not self.tabRect(i).isNull()]
        if not colored:
            return
        with QPainter(self) as p:
            for i, color in colored:
                r = self.tabRect(i)
                p.fillRect(r.left() + 3, r.top() + 2, r.width() - 6, 3, QColor(color))

    def _torn_off(self, pos) -> bool:
        # true when the pointer is dragged clear of the strip (so it's a tear-off, not an in-strip reorder)
        return pos.y() < -_TEAR_MARGIN or pos.y() > self.height() + _TEAR_MARGIN

    def _window_under(self, global_pos, exclude):
        """Another Wyrm browser window under the cursor (for drag-to-merge), or None."""
        w = QApplication.widgetAt(global_pos)
        top = w.window() if w is not None else None
        if top is not None and top is not exclude and hasattr(top, "_adopt_tab"):
            return top
        return None

    def mouseReleaseEvent(self, e):
        idx, self._press_index = self._press_index, -1
        gp = e.globalPosition().toPoint()
        local = e.position().toPoint()
        super().mouseReleaseEvent(e)   # let Qt finish any in-strip reorder first
        if e.button() != Qt.MouseButton.LeftButton or idx < 0:
            return
        win = self.window()
        if not hasattr(win, "move_tab_to_new_window"):
            return
        # the reorder above may have shifted indices; act on the tab that was actually grabbed
        data = self.tabData(idx)
        real = next((i for i in range(self.count()) if self.tabData(i) is data), idx)
        target = self._window_under(gp, win)
        if target is not None:          # dropped onto another window → merge the tab into it
            win.move_tab_to_window(real, target)
        elif self.count() > 1 and self._torn_off(local):   # dropped clear of the strip → new window
            win.move_tab_to_new_window(real)
