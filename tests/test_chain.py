#------------------------------------------------------------------------------
# Wyrm — tests/test_chain.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Attack-chain narration: stitch confirmed primitives into one report proof + overall severity."""
import sys

from wyrm.security import chain


def test_chain_severity_escalates_to_critical_on_takeover():
    steps = [
        {"title": "Info leak", "impact": "user ids disclosed", "severity": "low"},
        {"title": "IDOR", "impact": "read other users' records", "severity": "high"},
        {"title": "Privilege escalation", "impact": "account takeover of an admin", "severity": "high"},
    ]
    assert chain.chain_severity(steps) == "critical"     # 2+ steps ending in ATO -> critical


def test_chain_severity_single_step_is_not_escalated():
    assert chain.chain_severity([{"title": "XSS", "impact": "account takeover", "severity": "high"}]) == "high"
    assert chain.chain_severity([]) == "info"


def test_chain_severity_uses_highest_when_no_escalator():
    steps = [{"title": "A", "severity": "low"}, {"title": "B", "severity": "medium"}]
    assert chain.chain_severity(steps) == "medium"


def test_narrate_chain_renders_markdown_with_steps_and_evidence():
    steps = [
        {"title": "Info leak", "impact": "user ids", "severity": "low", "evidence": "GET /api/users -> 200"},
        {"title": "IDOR", "impact": "read other records", "severity": "high"},
        {"title": "ATO", "impact": "account takeover", "severity": "high"},
    ]
    md = chain.narrate_chain(steps, title="Demo chain")
    assert "# Demo chain" in md
    assert "Overall severity: CRITICAL" in md
    assert "attacker reaches: **account takeover**" in md
    assert "1. **Info leak** — user ids" in md
    assert "Evidence: GET /api/users -> 200" in md
    assert chain.narrate_chain([]) == ""


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn(); print(f"PASS {fn.__name__}")
        except Exception:
            failed += 1; print(f"FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
