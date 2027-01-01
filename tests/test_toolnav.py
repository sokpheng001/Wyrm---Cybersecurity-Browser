#------------------------------------------------------------------------------
# Wyrm — tests/test_toolnav.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Security panel navigation model: groups stay short, search finds nested tools, pins move to the top."""
from wyrm.panels import toolnav

ALL = [n for _t, items in toolnav.GROUPS for n in items]
BLUE = [n for _t, items in toolnav.GROUPS_BLUE for n in items]


def test_every_tool_is_grouped_once_and_described():
    assert len(ALL) == len(set(ALL))                              # red workspace: each tab once
    assert len(BLUE) == len(set(BLUE))                            # blue workspace: each tab once
    assert all(len(items) <= 4 for _t, items in toolnav.GROUPS + toolnav.GROUPS_BLUE)
    assert set(ALL) | set(BLUE) == set(toolnav.TOOL_INFO)        # every tab across both workspaces is described
    assert set(BLUE) <= set(toolnav.TOOL_INFO)


def test_blue_workspace_is_defensive():
    assert "Defense" in BLUE
    assert "Exploit" not in BLUE and "Intruder" not in BLUE     # offensive tools stay in Red
    assert {"Overview", "Findings", "Shields"} <= set(BLUE)     # shared assess/report tools


def test_search_finds_nested_subtools():
    hits = toolnav.search(toolnav.base_entries(ALL), "repeater")
    assert hits[0]["label"] == "Repeater"
    assert hits[0]["tab"] == "Tools"
    assert hits[0]["sub"] == "Repeater"


def test_search_ranks_label_prefix_before_keyword_matches():
    hits = [e["label"] for e in toolnav.search(toolnav.base_entries(ALL), "web")]
    assert hits[0] == "WebSocket"


def test_search_matches_keywords_and_needs_every_word():
    labels = [e["label"] for e in toolnav.search(toolnav.base_entries(ALL), "sqli")]
    # Audit detects SQLi; Exploit proves it; NoSQL matches via "nosqli" (the OWASP term)
    assert set(labels) == {"Audit", "Exploit", "NoSQL"}
    assert toolnav.search(toolnav.base_entries(ALL), "jwt zzzz") == []
    assert toolnav.search(toolnav.base_entries(ALL), "   ") == []


def test_sections_pins_on_top_and_collapsed_flag():
    secs = toolnav.sections(toolnav.GROUPS, ["Audit", "Gone"], {"RECON"})
    assert secs[0] == (toolnav.PINNED, ["Audit"], False)
    scanning = next(s for s in secs if s[0] == "SCANNING")
    assert "Audit" not in scanning[1]
    assert next(s for s in secs if s[0] == "RECON")[2] is True


def test_sections_drop_group_emptied_by_pins():
    secs = toolnav.sections(toolnav.GROUPS, ["Shields"])
    assert "PROTECTION" not in [t for t, _n, _f in secs]
    assert toolnav.sections(toolnav.GROUPS, [])[0][0] == "PROTECTION"


# ---- Tools tab vertical sidebar grouping ----
TOOLS_SUBTOOLS = list(toolnav.SUBTOOLS["Tools"])
GROUPED_TOOLS = [n for _c, names in toolnav.SUBTOOL_GROUPS["Tools"] for n in names]


def test_every_tools_subtool_is_grouped_exactly_once():
    assert len(GROUPED_TOOLS) == len(set(GROUPED_TOOLS))         # no tool listed in two groups
    assert set(GROUPED_TOOLS) == set(TOOLS_SUBTOOLS)             # the sidebar covers every Tools sub-tool


def test_subtool_groups_keeps_group_order_and_only_available():
    groups = toolnav.subtool_groups("Tools", ["Decoder", "Repeater", "CORS"])
    assert groups == [("UTILITIES", ["Decoder"]), ("HTTP", ["Repeater"]), ("ACCESS", ["CORS"])]
    # a grouped tool that isn't available is dropped, and an empty group disappears entirely
    assert all(names for _c, names in groups)


def test_subtool_groups_never_hides_an_ungrouped_tool():
    groups = toolnav.subtool_groups("Tools", ["Decoder", "BrandNewTool"])
    assert ("MORE", ["BrandNewTool"]) == groups[-1]              # a tool missing from a group still shows, in MORE
    assert "BrandNewTool" in [n for _c, names in groups for n in names]


def test_subtool_groups_unknown_tab_is_empty():
    assert toolnav.subtool_groups("Nope", ["X"]) == [("MORE", ["X"])]
