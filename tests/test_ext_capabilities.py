#------------------------------------------------------------------------------
# Wyrm — tests/test_ext_capabilities.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""The Qt WebEngine extension runtime implements only a subset of Chrome's APIs. We warn the user up front when
an extension needs one we can't honor (a VPN/proxy extension is the headline case) and point them at the native
feature that does work."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm import extensions as ext  # noqa: E402


def test_vpn_proxy_extension_is_flagged_as_unsupported():
    notes = ext.unsupported_capabilities({"permissions": ["proxy", "storage"]})
    assert len(notes) == 1
    joined = notes[0].lower()
    assert "proxy" in joined or "vpn" in joined
    assert "settings" in joined and "proxy" in joined           # points at the native proxy that does work
    # a VPN/proxy extension is also high-risk in assess()
    level, _ = ext.assess({"permissions": ["proxy"]})
    assert level == "danger"


def test_old_style_webrequest_blocking_is_flagged():
    notes = ext.unsupported_capabilities({"permissions": ["webRequestBlocking"]})
    assert notes and ("shields" in notes[0].lower() or "declarativenetrequest" in notes[0].lower())


def test_ordinary_extension_has_no_unsupported_warning():
    assert ext.unsupported_capabilities({"permissions": ["storage", "activeTab", "scripting"]}) == []
    assert ext.unsupported_capabilities({}) == []


def test_each_unsupported_note_tells_the_user_what_to_use_instead():
    # every warning must end with a way forward, never just "it won't work"
    for perm in ("proxy", "webRequest", "webRequestBlocking", "vpnProvider"):
        notes = ext.unsupported_capabilities({"permissions": [perm]})
        assert notes, perm
        assert notes[0].rstrip().endswith("."), perm
        assert " use " in notes[0].lower() or "settings" in notes[0].lower(), perm
