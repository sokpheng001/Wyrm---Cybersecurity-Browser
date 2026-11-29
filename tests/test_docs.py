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
    assert len(slugs) == len(set(slugs)) and all(re.fullmatch(r"[a-z0-9-]+", s) for s in slugs)
    for name, d in docs.DOCS.items():
        assert d["summary"] and 3 <= len(d["steps"]) <= 8, name
        assert ("parent" in d) == (name in toolnav.SUBTOOLS["Tools"]), name


def test_docs_page_renders_every_section_and_ai_guide():
    html = pages.render_docs(mac=False)
    for d in docs.DOCS.values():
        assert f"id='{d['slug']}'" in html and f"href='#{d['slug']}'" in html
    assert "id='ai-agents'" in html and "wyrm_send_request" in html and "--mcp-stdio" in html
    assert "<kbd>Ctrl</kbd>" in html


def test_docs_page_uses_mac_keys_on_mac():
    html = pages.render_docs(mac=True)
    assert "<kbd>Ctrl</kbd>" not in html and "<kbd>⌘</kbd>" in html


def test_open_tool_links_target_real_tabs():
    html = pages.render_docs()
    for t in set(re.findall(r"wyrm://do\?a=tool&amp;t=([^&']+)", html)):
        from urllib.parse import unquote
        assert unquote(t) in toolnav.TOOL_INFO
