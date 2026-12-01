#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/palette.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Command palette (Ctrl+K): a quick search over actions and security tools — type a few letters, Enter runs it.

The window supplies the command list via `_command_list()` → [(label, keywords, callable)]; this widget only
filters and runs. Kept dependency-light so it's easy to extend."""
from __future__ import annotations

from PySide6.QtCore import QEvent, Qt
from PySide6.QtWidgets import QApplication, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout, QWidget


class CommandPalette(QWidget):
    def __init__(self, win):
        super().__init__(win, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.win = win
        self.setObjectName("CmdPalette")
        self.setFixedWidth(520)
        v = QVBoxLayout(self)
        v.setContentsMargins(10, 10, 10, 10)
        v.setSpacing(8)
        self.search = QLineEdit(objectName="CmdInput")
        self.search.setPlaceholderText("Type a command or tool…  (Esc to close)")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        self.search.installEventFilter(self)
        v.addWidget(self.search)
        self.list = QListWidget(objectName="CmdList")
        self.list.setUniformItemSizes(True)
        self.list.itemActivated.connect(self._run)
        self.list.itemClicked.connect(self._run)
        v.addWidget(self.list)
        self._cmds: list = []

    def _recent(self) -> list:
        import json
        try:
            v = json.loads(self.win.settings.value("palette/recent", "[]") or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except (ValueError, TypeError, AttributeError):
            return []

    def _remember(self, label: str):
        import json
        try:
            rec = [label] + [x for x in self._recent() if x != label]
            self.win.settings.setValue("palette/recent", json.dumps(rec[:15]))
        except Exception:  # noqa: BLE001
            pass

    def popup(self):
        self._cmds = self.win._command_list()
        self._recent_labels = self._recent()
        self.search.clear()
        self._filter("")
        g = self.win.geometry()
        self.move(g.x() + (g.width() - self.width()) // 2, g.y() + 80)
        self.show()
        self.search.setFocus()

    def _filter(self, text):
        q = (text or "").lower().strip()
        words = q.split()
        recent = getattr(self, "_recent_labels", [])
        self.list.clear()
        ranked = []
        for i, (label, keys, _fn) in enumerate(self._cmds):
            hay = (label + " " + keys).lower()
            if words and not all(w in hay for w in words):
                continue
            # recency index: smaller = used more recently; commands never run sort after those that have
            rank = recent.index(label) if label in recent else len(recent) + i
            if not words:
                score = 0           # empty query → pure most-recently-used order (then original order)
            elif label.lower().startswith(words[0]):
                score = 0
            elif any(p.startswith(words[0]) for p in label.lower().split()):
                score = 1
            else:
                score = 2
            ranked.append((score, rank, i, label))
        ranked.sort(key=lambda t: (t[0], t[1], t[2]))
        for _s, _r, i, label in ranked[:40]:
            it = QListWidgetItem(label)
            it.setData(Qt.ItemDataRole.UserRole, i)
            self.list.addItem(it)
        if self.list.count():
            self.list.setCurrentRow(0)

    def _run(self, it):
        idx = it.data(Qt.ItemDataRole.UserRole) if it else None
        self.close()
        if idx is None:
            return
        self._remember(self._cmds[idx][0])   # float this command up next time
        try:
            self._cmds[idx][2]()
        except Exception:  # noqa: BLE001 — a command must never crash the browser
            pass

    def eventFilter(self, obj, ev):
        if obj is self.search and ev.type() == QEvent.Type.KeyPress:
            k = ev.key()
            if k in (Qt.Key.Key_Down, Qt.Key.Key_Up):
                row = self.list.currentRow()
                self.list.setCurrentRow(max(0, min(self.list.count() - 1,
                                                   row + (1 if k == Qt.Key.Key_Down else -1))))
                return True
            if k in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.list.currentItem():
                self._run(self.list.currentItem())
                return True
        return super().eventFilter(obj, ev)
