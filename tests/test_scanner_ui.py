#------------------------------------------------------------------------------
# Wyrm — tests/test_scanner_ui.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Scanner panel UI: one unified tool runner, one scan at a time, and a Run/Stop pair that never splits."""
import os
import types

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6.QtWidgets")
from PySide6.QtWidgets import QApplication  # noqa: E402

from wyrm.panels.scanner import ScannerTab  # noqa: E402


def _tab():
    app = QApplication.instance() or QApplication([])
    win = types.SimpleNamespace(engagement=None)
    return app, ScannerTab(win)


def test_one_unified_tool_list_with_grouped_entries():
    _app, tab = _tab()
    # the two old separate runners (pd_box / wt_box, each with its own Run/Stop) are gone
    assert not hasattr(tab, "pd_box") and not hasattr(tab, "wt_box")
    assert not hasattr(tab, "pd_run") and not hasattr(tab, "wt_run")
    # one combo, one Run, one Stop
    assert tab.tool_run is not None and tab.tool_stop is not None
    kinds = {d[0] for d in (tab.tool_box.itemData(i) for i in range(tab.tool_box.count())) if isinstance(d, tuple)}
    assert "wyrm" in kinds                 # Wyrm's built-in tools are always offered
    # at least one group header exists and is non-selectable
    headers = [i for i in range(tab.tool_box.count()) if tab.tool_box.itemData(i) is None]
    assert headers and not tab.tool_box.model().item(headers[0]).isEnabled()


def test_scanning_lock_disables_every_trigger_and_enables_one_stop():
    _app, tab = _tab()
    stopped = []
    tab._set_scanning(True, lambda: stopped.append(1))
    assert all(not b.isEnabled() for b in tab._scan_buttons)   # quick checks locked
    assert not tab.tool_run.isEnabled()                        # the tool Run is locked
    assert tab.tool_stop.isEnabled()                           # exactly one Stop is live
    tab._stop_active()
    assert stopped == [1]                                      # Stop drives the active scan's stopper
    tab._set_scanning(False)
    assert all(b.isEnabled() for b in tab._scan_buttons)
    assert tab.tool_run.isEnabled() and not tab.tool_stop.isEnabled()


def test_quick_check_that_cannot_start_a_second_scan_while_one_runs():
    _app, tab = _tab()
    tab._set_scanning(True, None)     # a quick, non-cancellable check is running
    assert not tab.tool_stop.isEnabled()   # nothing to cancel → the single Stop stays off
    assert not tab.tool_run.isEnabled() and all(not b.isEnabled() for b in tab._scan_buttons)
