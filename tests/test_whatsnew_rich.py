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


def test_whatsnew_marker_is_flushed_immediately(tmp_path, monkeypatch):
    """The 'shown once per build' marker must reach disk right away, so an unclean/crash/update-install exit can't
    lose it and make the What's-new dialog pop on every launch (regression)."""
    from PySide6.QtCore import QSettings
    from wyrm.mainwindow import updates as up
    monkeypatch.setattr(up, "__version__", "0.5.0")
    monkeypatch.setattr(up, "__build__", "123")
    ini = str(tmp_path / "s.ini")

    class Fake:
        settings = QSettings(ini, QSettings.Format.IniFormat)

    # First install (no prior marker): returns early WITHOUT popping, but must still persist the marker.
    up.UpdatesMixin._maybe_show_whats_new(Fake())
    # A fresh handle only sees it if it was synced to disk, not merely held in memory.
    assert QSettings(ini, QSettings.Format.IniFormat).value("whatsnew/last_build", "", type=str) == "0.5.0+123"


def test_dialog_hugs_a_short_list_without_empty_space(monkeypatch):
    # Build 340 showed 3 changes with a big blank gap under them: the list was sized from a guess made before
    # the text wrapped. It must now be measured at its real width — no gap for short lists, scrolling for long.
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QDialog, QScrollArea, QWidget
    from wyrm.mainwindow.menu import MenuMixin
    QApplication.instance() or QApplication([])
    seen = {}

    def fake_exec(d):
        sa = d.findChild(QScrollArea)
        body = sa.widget()
        seen.update(sa=sa.height(), need=body.heightForWidth(sa.viewport().width()), vmax=sa.verticalScrollBar().maximum())
        return 0

    monkeypatch.setattr(QDialog, "exec", fake_exec)

    class Win(QWidget, MenuMixin):
        theme_name, mode = "light", "red"

    short = [dict(kind="new", area="Interface", title="Slightly rounded corners across the browser and tabs",
                  body="Keeping the IBM Carbon style"),
             dict(kind="new", area="Weather", title="Redesigned start-page weather card with icon",
                  body="Feels like and today's low-high bar"),
             dict(kind="fixed", area="Media", title="",
                  body="Picture in picture shows only the video - the page behind it can no longer be scrolled")]
    monkeypatch.setattr(updater, "rich_changes", lambda: short)
    Win()._show_whats_new()
    assert abs(seen["sa"] - seen["need"]) <= 2, seen          # exactly its content: no blank gap
    assert seen["vmax"] == 0                        # and nothing hidden

    many = short * 12
    monkeypatch.setattr(updater, "rich_changes", lambda: many)
    Win()._show_whats_new()
    assert seen["sa"] == 470 and seen["need"] > 470           # long lists stop at 470px and scroll
