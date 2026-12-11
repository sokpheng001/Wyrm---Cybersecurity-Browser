#------------------------------------------------------------------------------
# Wyrm — tests/test_tab_resource_tooltip.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""The tab strip shows each tab's memory on hover (Brave-style), read on demand with no background polling."""
import os

import pytest

from wyrm import sysres


def test_rss_bytes_reads_own_process():
    rss = sysres.rss_bytes(os.getpid())
    assert isinstance(rss, int)
    assert rss > 0


def test_rss_bytes_is_safe_for_bad_pids():
    assert sysres.rss_bytes(0) is None
    assert sysres.rss_bytes(-1) is None
    assert sysres.rss_bytes(999_999_999) is None   # almost certainly not a live pid


def test_human_bytes_units():
    assert sysres.human_bytes(500 * 1024) == "500 KB"
    assert sysres.human_bytes(128 * 1024 * 1024) == "128 MB"
    assert sysres.human_bytes(2 * 1024 * 1024 * 1024) == "2.0 GB"


def test_tooltip_shows_title_and_per_tab_memory():
    pytest.importorskip("PySide6.QtWidgets")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from wyrm.mainwindow.tabbar import TearOffTabBar

    QApplication.instance() or QApplication([])

    class _Page:
        def title(self):
            return "Example Domain"

        def renderProcessPid(self):
            return os.getpid()

    class _View:
        def page(self):
            return _Page()

    tb = TearOffTabBar()
    view = _View()
    tb.addTab("Example Domain")
    tb.setTabData(0, view)
    tip = tb._resource_tooltip(0)
    assert "Example Domain" in tip
    assert "Memory: ~" in tip

    # two tabs backed by the same renderer pid -> the figure is split and marked as shared
    tb.addTab("Second")
    tb.setTabData(1, view)
    shared = tb._resource_tooltip(0)
    assert "shared by 2 tabs" in shared


def test_tooltip_survives_a_tab_with_no_renderer():
    pytest.importorskip("PySide6.QtWidgets")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from wyrm.mainwindow.tabbar import TearOffTabBar

    QApplication.instance() or QApplication([])

    class _Page:
        def title(self):
            return "Loading"

        def renderProcessPid(self):
            return 0   # not spawned yet

    class _View:
        def page(self):
            return _Page()

    tb = TearOffTabBar()
    tb.addTab("Loading")
    tb.setTabData(0, _View())
    tip = tb._resource_tooltip(0)
    assert "Loading" in tip
    assert "Memory" not in tip   # no renderer -> title only, no misleading number
