"""Reopening last session's tabs: ON by default, one-time migration for old installs, user choice respected."""
from PySide6.QtCore import QSettings

from wyrm.mainwindow.session import migrate_restore_default, restore_tabs_on


def _settings(tmp_path):
    return QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat)


def test_default_is_on(tmp_path):
    assert restore_tabs_on(_settings(tmp_path)) is True


def test_old_stored_off_is_migrated_once_then_respected(tmp_path):
    s = _settings(tmp_path)
    s.setValue("general/restore_tabs", False)      # the old default, saved by the Settings dialog
    migrate_restore_default(s)
    assert restore_tabs_on(s) is True
    s.setValue("general/restore_tabs", False)      # the user now chooses "Start fresh"
    migrate_restore_default(s)                      # runs every launch: must not override the choice
    assert restore_tabs_on(s) is False
