#------------------------------------------------------------------------------
# Wyrm — tests/test_safexml.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""The safe XML parser rejects DTD-bearing (billion-laughs / XXE) documents but parses legitimate feeds."""
import time

import pytest

from wyrm.security import safexml


def test_parses_ordinary_feed_and_namespaces():
    root = safexml.fromstring(b'<rss version="2.0"><channel><item><title>hi</title></item></channel></rss>')
    assert root.tag == "rss"
    assert root.find(".//title").text == "hi"
    # namespaced sitemap: the {uri}local tag form is preserved, so .endswith("loc") still works
    sm = ('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
          '<url><loc>https://x.test/a</loc></url></urlset>')
    locs = [e.text for e in safexml.fromstring(sm).iter() if e.tag.endswith("loc")]
    assert locs == ["https://x.test/a"]


def test_rejects_billion_laughs_dtd():
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "aaaaaaaaaa">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">]><lolz>&lol2;</lolz>')
    with pytest.raises(safexml.XMLSecurityError):
        safexml.fromstring(bomb)


def test_rejects_external_entity_xxe():
    xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           '<r>&x;</r>')
    with pytest.raises(safexml.XMLSecurityError):
        safexml.fromstring(xxe)
    # also as bytes, and case-insensitively
    with pytest.raises(safexml.XMLSecurityError):
        safexml.fromstring(b'<!doctype r><r/>')


def test_rejecting_bomb_is_immediate_not_expanded():
    # a quadratic/exponential payload must be refused without being expanded (no DoS)
    bomb = '<!DOCTYPE a [' + "".join(f'<!ENTITY e{i} "{"&e%d;" % (i-1) * 10}">' for i in range(1, 12)) + ']><a>&e11;</a>'
    start = time.monotonic()
    with pytest.raises(safexml.XMLSecurityError):
        safexml.fromstring(bomb)
    assert time.monotonic() - start < 1.0    # rejected up-front, never expanded


def test_malformed_xml_still_raises_parse_error():
    import xml.etree.ElementTree as ET
    with pytest.raises(ET.ParseError):
        safexml.fromstring("<a><b></a>")
