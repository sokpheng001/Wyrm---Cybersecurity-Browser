#------------------------------------------------------------------------------
# Wyrm — tests/test_intruder_payloads.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""Choosing a built-in payload set should REPLACE the current list by default (one 'payload type' at a time),
and only append when the user ticks 'Add to current list'. This caught a bug where every pick piled on more."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.panels.intruder import IntruderTab

compose = IntruderTab._compose_payload_text   # pure staticmethod — no widget needed


def test_pick_replaces_by_default():
    assert compose("old1\nold2", ["a", "b"], False) == "a\nb"


def test_pick_into_empty_is_just_the_set():
    assert compose("", ["a", "b"], False) == "a\nb"
    assert compose("   \n ", ["a", "b"], False) == "a\nb"


def test_append_keeps_current_when_toggled():
    assert compose("old1\nold2", ["a", "b"], True) == "old1\nold2\na\nb"


def test_append_handles_trailing_newline():
    assert compose("old1\n", ["a"], True) == "old1\na"


def test_append_into_empty_is_just_the_set():
    assert compose("", ["a", "b"], True) == "a\nb"
