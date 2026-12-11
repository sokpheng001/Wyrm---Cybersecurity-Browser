#------------------------------------------------------------------------------
# Wyrm — tests/test_payloads.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""The Intruder payload library: every set is grouped, described, and non-empty; numbers() ranges are correct."""
from wyrm.security import payloads as p


def test_every_list_is_categorised_once_and_described():
    grouped = [n for _c, names in p.CATEGORIES for n in names]
    assert len(grouped) == len(set(grouped))            # no list in two categories
    assert set(grouped) == set(p.LISTS) == set(p.META)  # categories, payloads and descriptions line up


def test_lists_are_non_empty_and_stringy():
    assert len(p.LISTS) >= 15
    for name, items in p.LISTS.items():
        assert items, f"{name} is empty"
        assert all(isinstance(x, str) and x != "" for x in items), name
        assert p.META[name].strip()


def test_scanner_injection_families_have_intruder_payloads():
    """Keep the Intruder payload sets in parity with the active scanner's injection checks — every family the
    scanner tests for should also have payloads a tester can fuzz with by hand."""
    families = ("XSS", "SQL injection", "NoSQL injection", "LDAP injection", "XPath injection",
                "Command injection", "SSTI", "CRLF injection", "XXE")
    names = set(p.LISTS)
    for fam in families:
        assert any(n == fam or n.startswith(fam + " ") for n in names), f"no Intruder payload set for {fam}"


def test_ai_llm_category_present_with_injection_sets():
    cats = dict(p.CATEGORIES)
    assert "AI / LLM (OWASP LLM Top 10)" in cats
    names = cats["AI / LLM (OWASP LLM Top 10)"]
    assert "Prompt injection" in names
    assert "System-prompt leak" in names
    # the prompt-injection set carries a detectable confirmation marker
    assert any("WYRM_PINJ_OK" in x for x in p.LISTS["Prompt injection"])
    # the agentic/MCP tool-call-injection set is present (LLM08 excessive agency)
    assert "Agent tool-call injection" in names
    assert any("tool" in x.lower() for x in p.LISTS["Agent tool-call injection"])
    # every AI/LLM set is non-empty and described
    for n in names:
        assert p.LISTS[n]
        assert p.META[n].strip()


def test_graphql_payload_set_is_present_and_valid_json():
    import json
    assert "GraphQL" in p.LISTS
    items = p.LISTS["GraphQL"]
    assert items
    assert p.META["GraphQL"].strip()
    assert any("__schema" in x for x in items)          # introspection probe
    assert any(x.strip().startswith("[") for x in items)  # a batched-query probe
    for x in items:                                      # every payload is well-formed JSON
        json.loads(x)


def test_ssrf_cloud_metadata_and_bypass_sets():
    assert "SSRF cloud metadata (AWS/GCP/Azure/…)" in p.LISTS
    cloud = p.LISTS["SSRF cloud metadata (AWS/GCP/Azure/…)"]
    assert any("metadata.google.internal" in x for x in cloud)   # GCP
    assert any("100.100.100.100" in x for x in cloud)            # Alibaba
    bypass = p.LISTS["SSRF filter bypass"]
    assert any("2852039166" in x for x in bypass)                # decimal-IP form of 169.254.169.254
    assert p.META["SSRF filter bypass"].strip()


def test_api_cloud_discovery_list_present():
    assert "API & cloud paths" in p.LISTS
    items = p.LISTS["API & cloud paths"]
    assert "graphql" in items
    assert "openapi.json" in items
    assert "mcp" in items
    assert any(".well-known" in x for x in items)
    assert p.META["API & cloud paths"].strip()


def test_prototype_pollution_set_present():
    import json
    assert "Prototype pollution" in p.LISTS
    items = p.LISTS["Prototype pollution"]
    assert p.META["Prototype pollution"].strip()
    assert any("__proto__[wyrmpp]=polluted" in x for x in items)     # query-string form
    assert any(x.strip().startswith("{") for x in items)             # JSON-body form
    # every JSON-body payload parses
    for x in items:
        if x.strip().startswith("{"):
            json.loads(x)


def test_waf_evasion_category_present():
    cats = dict(p.CATEGORIES)
    assert "Evasion / WAF bypass" in cats
    names = cats["Evasion / WAF bypass"]
    assert "WAF bypass — XSS" in names
    assert "WAF bypass — SQLi" in names
    # the XSS set carries at least one case-obfuscated <script>
    assert any("ScRiPt" in x for x in p.LISTS["WAF bypass — XSS"])
    # the SQLi set uses inline-comment evasion
    assert any("/**/" in x or "/*!" in x for x in p.LISTS["WAF bypass — SQLi"])
    for n in names:
        assert p.LISTS[n]
        assert p.META[n].strip()


def test_numbers_ranges():
    assert p.numbers(1, 5) == ["1", "2", "3", "4", "5"]
    assert p.numbers(0, 10, 5) == ["0", "5", "10"]
    assert p.numbers(5, 1, -2) == ["5", "3", "1"]
    assert p.numbers(1, 3, 0) == ["1", "2", "3"]        # step 0 is treated as 1, not a crash
