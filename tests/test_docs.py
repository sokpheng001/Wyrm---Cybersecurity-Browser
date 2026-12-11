#------------------------------------------------------------------------------
# Wyrm — tests/test_docs.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""wyrm://docs: every Security-panel tool (and nested sub-tool) has a how-to section, linked from the panel."""
import re

from wyrm import docs, pages
from wyrm.panels import toolnav


def test_every_tool_and_subtool_is_documented():
    names = set(toolnav.TOOL_INFO) | set(toolnav.SUBTOOLS["Tools"])
    assert set(docs.DOCS) == names
    slugs = [d["slug"] for d in docs.DOCS.values()]
    assert len(slugs) == len(set(slugs))
    assert all(re.fullmatch(r"[a-z0-9-]+", s) for s in slugs)
    for name, d in docs.DOCS.items():
        assert d["summary"], name
        assert 3 <= len(d["steps"]) <= 8, name
        assert ("parent" in d) == (name in toolnav.SUBTOOLS["Tools"]), name


def test_docs_page_renders_every_section_and_ai_guide():
    html = pages.render_docs(mac=False)
    for d in docs.DOCS.values():
        assert f"id='{d['slug']}'" in html
        assert f"href='#{d['slug']}'" in html
    assert "id='ai-agents'" in html
    assert "wyrm_send_request" in html
    assert "--mcp-stdio" in html
    assert "<kbd>Ctrl</kbd>" in html


def test_docs_page_uses_mac_keys_on_mac():
    html = pages.render_docs(mac=True)
    assert "<kbd>Ctrl</kbd>" not in html
    assert "<kbd>⌘</kbd>" in html


def test_open_tool_links_target_real_tabs():
    html = pages.render_docs()
    for t in set(re.findall(r"wyrm://do\?a=tool&amp;t=([^&']+)", html)):
        from urllib.parse import unquote
        assert unquote(t) in toolnav.TOOL_INFO


def test_user_guide_and_security_tools_guide_are_separate_pages_linked_both_ways():
    helpp, docsp = pages.render_help(), pages.render_docs()
    # How to use Wyrm: everyday browsing + every shortcut, and a link to the security tools guide
    assert "<h1>How to use Wyrm</h1>" in helpp
    assert "id='keys'" in helpp
    assert "href='wyrm://docs'" in helpp
    assert "How to use the security tools" in helpp
    assert "id='panel'" not in helpp
    assert "id='engage'" not in helpp     # security material moved out
    # the security tools guide: panel overview, engagements, every tool, and a link back
    assert "<h1>How to use the security tools</h1>" in docsp
    assert "id='panel'" in docsp
    assert "id='engage'" in docsp
    assert "href='wyrm://help'" in docsp
    assert docsp.index("id='panel'") < docsp.index("id='ai-agents'")
