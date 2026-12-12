#------------------------------------------------------------------------------
# Wyrm — tests/test_workspace_mode.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly
#------------------------------------------------------------------------------
"""Red/Blue workspace switch: each team gets its own tools. Building a full QtWebEngine MainWindow has to run in
its own process (it doesn't share cleanly with the rest of the suite), so the check runs in a subprocess."""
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
    QSettings().setValue("panel/mode", "red")   # clean slate so the default-workspace assertion is deterministic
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
    assert set(sp._mode_btns) == {"red", "blue"}, "mode toggle missing"
    assert sp._mode == "red", "should default to the offensive workspace"

    # Blue workspace: Defense present, offensive groups gone, Defense page shows.
    sp.set_mode("blue")
    app.processEvents()
    blue = [g[0] for g in sp._groups]
    assert "DEFENSE" in blue and "SCANNING" not in blue and "MANUAL" not in blue, blue
    sp.show_tab("Defense")
    app.processEvents()
    assert type(sp.current_page()).__name__ == "DefenseTab"

    # Red workspace: offensive groups back.
    sp.set_mode("red")
    app.processEvents()
    red = [g[0] for g in sp._groups]
    assert {"SCANNING", "MANUAL", "RECON"} <= set(red) and "DEFENSE" not in red, red

    # Search stays global across workspaces (an escape hatch), even while in Blue.
    sp.set_mode("blue")
    app.processEvents()
    assert any(e["label"] == "Scanner" for e in sp._search_entries())

    # The choice is remembered.
    assert w.settings.value("panel/mode", "red") == "blue"
    from PySide6.QtCore import QSettings
    QSettings().setValue("panel/mode", "red")   # don't leave the persisted store in Blue for the next run
    QSettings().sync()
    print("OK")


if __name__ == "__main__" and "--run" in sys.argv:
    _run_checks()
