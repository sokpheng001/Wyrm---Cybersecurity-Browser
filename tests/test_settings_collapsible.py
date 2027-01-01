#------------------------------------------------------------------------------
# Wyrm — tests/test_settings_collapsible.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""The Brave-style Settings use CollapsibleSection groups that expand on hover, pin open/closed on click, and are
force-opened while the search box has a query (so a match is never hidden inside a collapsed group)."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

from wyrm.dialogs import CollapsibleSection  # noqa: E402

_app = QApplication.instance() or QApplication([])


def test_starts_collapsed():
    cs = CollapsibleSection("Advanced")
    assert cs.body.isHidden()


def test_hover_opens_and_closes():
    cs = CollapsibleSection("Advanced")
    cs._set_hover(True)
    assert not cs.body.isHidden()
    cs._set_hover(False)
    assert cs.body.isHidden()


def test_click_pins_open_and_hover_out_keeps_it():
    cs = CollapsibleSection("Advanced")
    cs._toggle_pin()                 # click → pin open
    assert not cs.body.isHidden()
    cs._set_hover(False)             # hovering away must NOT close a pinned group
    assert not cs.body.isHidden()
    cs._toggle_pin()                 # click again → unpin/close
    assert cs.body.isHidden()


def test_search_force_open_overrides_hover():
    cs = CollapsibleSection("Advanced")
    cs.force_open(True)              # search active → revealed
    assert not cs.body.isHidden()
    cs._set_hover(False)             # hover-out can't hide it while forced
    assert not cs.body.isHidden()
    cs.force_open(False)             # search cleared → back to collapsed
    assert cs.body.isHidden()


def test_content_layout_holds_rows():
    from PySide6.QtWidgets import QLabel
    cs = CollapsibleSection("Shields")
    cs.content_layout().addWidget(QLabel("Block ads"))
    assert cs.content_layout().count() == 1
