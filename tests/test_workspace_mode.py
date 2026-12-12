#------------------------------------------------------------------------------
# Wyrm — tests/test_workspace_mode.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Red/Blue workspace switch: each team gets its own tools. The workspace follows the global team mode (the pill
in the tab strip, toggled via MainWindow.apply_mode) — there is no separate switch inside the panel. Building a
full QtWebEngine MainWindow has to run in its own process (it doesn't share cleanly with the rest of the suite),
so the check runs in a subprocess."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_red_blue_workspace_switch():
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--run"],
                       capture_output=True, text=True, timeout=180, env=env)
    assert r.returncode == 0, "workspace-mode checks failed:\n" + (r.stdout or "") + "\n" + (r.stderr or "")[-2000:]


def _run_checks():
    from PySide6.QtCore import QCoreApplication
    from PySide6.QtWidgets import QApplication
    QCoreApplication.setOrganizationName("HackPi")
    QCoreApplication.setApplicationName("WyrmWorkspaceTest")
    from PySide6.QtCore import QSettings
    QSettings().remove("mode")   # clean slate so the default-workspace assertion is deterministic (global default)
    QSettings().sync()
    from wyrm.scheme import register_scheme
    register_scheme()
    app = QApplication.instance() or QApplication([])
    from wyrm.mainwindow.window import MainWindow

    w = MainWindow()
    w.show()
    app.processEvents()
    sp = w.security

    assert "Defense" in sp._nav_buttons, "Defense tab not built"
    # The panel follows the global team mode; no separate in-panel toggle.
    assert not hasattr(sp, "_mode_btns"), "panel should not carry its own mode toggle"
    assert sp._mode == w.mode == "blue", "should default to the global (defensive) workspace"

    # Toggling the global team mode (what the tab-strip pill does) reshapes the panel.
    w.apply_mode("red")   # Red workspace: offensive groups back, Defense gone.
    app.processEvents()
    red = [g[0] for g in sp._groups]
    assert {"SCANNING", "MANUAL", "RECON"} <= set(red) and "DEFENSE" not in red, red

    w.apply_mode("blue")  # Blue workspace: Defense present, offensive groups gone, Defense page shows.
    app.processEvents()
    blue = [g[0] for g in sp._groups]
    assert "DEFENSE" in blue and "SCANNING" not in blue and "MANUAL" not in blue, blue
    sp.show_tab("Defense")
    app.processEvents()
    assert type(sp.current_page()).__name__ == "DefenseTab"

    # Search stays global across workspaces (an escape hatch), even while in Blue.
    assert any(e["label"] == "Scanner" for e in sp._search_entries())

    # The choice is remembered globally (settings "mode").
    assert w.settings.value("mode", "blue") == "blue"
    QSettings().remove("mode")   # don't leave the persisted store non-default for the next run
    QSettings().sync()
    print("OK")


if __name__ == "__main__" and "--run" in sys.argv:
    _run_checks()
