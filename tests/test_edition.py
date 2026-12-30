"""Tests for wyrm/edition.py — the Standard vs Enterprise edition model."""
from wyrm import edition


def test_current_is_standard_and_consistent():
    assert edition.current() == edition.EDITION
    assert edition.EDITION in (edition.STANDARD, edition.ENTERPRISE)
    # This build ships as Standard.
    assert edition.current() == edition.STANDARD
    assert edition.is_enterprise() is False


def test_badge_fits_and_matches_edition():
    b = edition.badge()
    assert b["label"] == edition.current()
    # Badge label must be short enough to fit a pill (never overflow its border).
    assert len(b["label"]) <= 12
    assert b["title"]  # has a hover tagline


def test_tagline_present_for_both_editions():
    assert edition.tagline(edition.STANDARD)
    assert edition.tagline(edition.ENTERPRISE)
    assert edition.tagline() == edition.tagline(edition.EDITION)


def test_comparison_structure():
    groups = edition.comparison()
    assert groups, "comparison must not be empty"
    for g in groups:
        assert g["name"]
        assert g["rows"]
        for r in g["rows"]:
            assert r["cap"], "every row needs a capability label"
            assert "std" in r and "ent" in r


def test_comparison_returns_fresh_copies():
    a = edition.comparison()
    a[0]["rows"][0]["cap"] = "MUTATED"
    b = edition.comparison()
    assert b[0]["rows"][0]["cap"] != "MUTATED"


def test_standard_includes_all_tools():
    # Honest positioning: Standard really does include the full toolkit.
    groups = {g["name"]: g for g in edition.comparison()}
    toolkit = groups["Testing toolkit"]["rows"]
    assert all(r["std"] is True for r in toolkit)


def test_enterprise_only_rows_marked_not_falsely_present():
    # Any capability Standard lacks must be shown as a string (e.g. "Planned")
    # for Enterprise, never as a bare True that would imply it already ships.
    for g in edition.comparison():
        for r in g["rows"]:
            if r["std"] is False and r["ent"] is True:
                raise AssertionError(f"{r['cap']}: enterprise-only feature marked as shipped")


def test_cell_text_and_kind():
    assert edition.cell_text(True) == "Yes"
    assert edition.cell_text(False) == "\u2014"
    assert edition.cell_text("Planned") == "Planned"
    assert edition.cell_kind(True) == "yes"
    assert edition.cell_kind(False) == "no"
    assert edition.cell_kind("Planned") == "soon"


if __name__ == "__main__":
    import subprocess
    import sys
    raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q", __file__]))
