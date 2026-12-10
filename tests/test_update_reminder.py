"""The 'new version is ready' reminder appears only after an update has waited 2+ days, and not while snoozed."""
import time

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from wyrm.mainwindow.updates import UpdatesMixin


QApplication.instance() or QApplication([])   # activeModalWidget() needs an app


class _W(UpdatesMixin):
    ephemeral = False

    def __init__(self, tmp_path, since, remind_after=0.0):
        self.settings = QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat)
        self.settings.setValue("updates/available_since", since)
        self.settings.setValue("updates/remind_after", remind_after)
        self._update_info = {"version": "0.5.0", "build": 340}
        self.shown = 0

    def _show_update_reminder(self):
        self.shown += 1


def test_reminds_after_two_days(tmp_path):
    w = _W(tmp_path, time.time() - 2 * 86400 - 60)
    w._maybe_remind_update()
    assert w.shown == 1


def test_not_before_two_days(tmp_path):
    w = _W(tmp_path, time.time() - 86400)
    w._maybe_remind_update()
    assert w.shown == 0


def test_not_while_snoozed(tmp_path):
    w = _W(tmp_path, time.time() - 5 * 86400, remind_after=time.time() + 3600)
    w._maybe_remind_update()
    assert w.shown == 0
