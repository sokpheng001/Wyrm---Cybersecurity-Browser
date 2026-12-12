#------------------------------------------------------------------------------
# Wyrm — tests/test_pdtools_availability.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""ProjectDiscovery tools that aren't on this machine are surfaced (not hidden) with a clear how-to-enable
message, so the user learns they exist and what to do."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security import pdtools  # noqa: E402


def test_installed_and_missing_partition_the_catalog():
    inst = {t.key for t in pdtools.installed()}
    miss = {t.key for t in pdtools.missing()}
    allk = {t.key for t in pdtools.TOOLS}
    assert inst | miss == allk                 # every tool is either installed or missing
    assert inst & miss == set()                # and never both


def test_available_matches_missing(monkeypatch):
    # force every tool to look absent
    monkeypatch.setattr(pdtools, "find", lambda key: None)
    assert pdtools.installed() == []
    assert {t.key for t in pdtools.missing()} == {t.key for t in pdtools.TOOLS}
    assert pdtools.available("nuclei") is False


def test_how_to_enable_names_the_tool_and_a_way_forward():
    msg = pdtools.how_to_enable("nuclei")
    assert "nuclei" in msg.lower()
    assert "path" in msg.lower() or "reinstall" in msg.lower() or "update" in msg.lower()
    # unknown key still yields a sane message, not a crash
    assert pdtools.how_to_enable("totally-unknown-tool")
