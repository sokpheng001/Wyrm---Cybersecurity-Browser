#------------------------------------------------------------------------------
# Wyrm — tests/test_update_check_schedule.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Background update checks run often enough that the Update button appears soon after a release, and switching
back to Wyrm re-checks — but throttled, so flipping between apps doesn't spam the update server."""
from wyrm.mainwindow.updates import UpdatesMixin


class _W(UpdatesMixin):
    def __init__(self):
        self.calls = []

    def _check_updates(self, manual=True):
        self.calls.append(manual)


def test_interval_is_30_minutes():
    assert UpdatesMixin.UPDATE_CHECK_EVERY_MS == 30 * 60 * 1000


def test_activation_check_is_throttled(monkeypatch):
    import time
    t = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: t[0])
    w = _W()
    assert w._quiet_update_check() is True          # first activation checks
    assert w._quiet_update_check() is False         # immediately again: throttled
    t[0] += UpdatesMixin.UPDATE_RECHECK_MIN_S + 1
    assert w._quiet_update_check() is True          # 10+ minutes later: checks again
    assert w._quiet_update_check(force=True) is True  # the timer always checks
    assert w.calls == [False, False, False]         # always a quiet (non-manual) check
