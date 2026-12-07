"""Structured What's new parsing (kind / area / title / detail) and theme stylesheets."""
from wyrm import theme, updater


def test_conventional_commit_becomes_kind_area_title(tmp_path, monkeypatch):
    (tmp_path / "wyrm").mkdir()
    (tmp_path / "wyrm" / "_buildchanges.txt").write_text(
        "feat(scanner): active check for JWTs signed with a weak secret (offline key check) [skip release]\n"
        "fix(ui): size the dialog to its content\n"
        "chore: bump deps\n"
        "perf(proxy): faster HTTP/2 interception\n", encoding="utf-8")
    monkeypatch.setattr(updater.sys, "_MEIPASS", str(tmp_path), raising=False)
    got = updater.rich_changes()
    assert [c["kind"] for c in got] == ["new", "fixed", "improved"]
    assert got[0]["area"] == "Scanner" and got[1]["area"] == "Interface"
    assert got[0]["title"] == "Active check for JWTs signed with a weak secret"
    assert got[0]["body"] == "Offline key check"
    assert all("skip release" not in (c["title"] + c["body"]).lower() for c in got)


def test_split_title_bold_and_parentheses():
    assert updater._split_title("**AI agents (MCP).** Connect your assistant.") == \
        ("AI agents (MCP)", "Connect your assistant.")
    title, _ = updater._split_title("Data panels (Overview, Recon, Scanner) now show a skeleton while loading")
    assert "(" not in title or ")" in title   # never cut inside a parenthesis


def test_guess_kind_uses_the_headline():
    assert updater._guess_kind("**Any AI model.** AI Triage is no longer Claude-only") == "new"
    assert updater._guess_kind("Repeater fixes: sending keeps the body") == "fixed"


def test_all_themes_build_both_modes(tmp_path):
    # Every shipped theme must produce a fully-substituted stylesheet and a palette in both team modes.
    for name in ("dark", "light", "hacker"):
        for mode in ("blue", "red"):
            qss = theme.stylesheet(name, tmp_path, mode)
            assert "$" not in qss, f"unsubstituted token in {name}/{mode}"
            theme.palette(name, mode)  # must not raise
    # The Hacker theme warms its accent to red in Red mode.
    assert theme.resolve_palette("hacker", "red")["interactive"] != \
        theme.resolve_palette("hacker", "blue")["interactive"]


def test_built_app_never_repeats_the_static_changelog(tmp_path, monkeypatch):
    """A build whose own commits are all behind-the-scenes (ci/docs/chore) shows no list — not the CHANGELOG."""
    (tmp_path / "wyrm").mkdir()
    (tmp_path / "wyrm" / "_buildchanges.txt").write_text("ci: tweak\ndocs: typo\n", encoding="utf-8")
    monkeypatch.setattr(updater.sys, "_MEIPASS", str(tmp_path), raising=False)
    assert updater.rich_changes() == []
    assert updater.current_changes() == []
