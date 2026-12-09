"""The Windows one-click update must hand off cleanly: a detached helper waits for THIS process to fully exit
before it runs the silent installer (so Qt/QtWebEngine shut down without a crash and no files are locked), then
relaunches. Regression guard for the 'clicking Update crashes the app' bug."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wyrm import updater  # noqa: E402


def _capture(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: calls.append((a, k)))
    return calls


def test_windows_update_waits_for_exit_then_installs(monkeypatch):
    calls = _capture(monkeypatch)
    updater.run_installer_windows(Path("C:/tmp/wyrm-setup.exe"), relaunch=True)
    assert calls, "no helper process was launched"
    argv = calls[0][0][0]
    assert argv[0] == "powershell"                 # a helper, not the installer itself
    cmd = argv[-1]
    assert "Wait-Process -Id" in cmd               # it waits for our PID to exit FIRST (the fix)
    assert "wyrm-setup.exe" in cmd                 # then runs the downloaded installer
    assert "/VERYSILENT" in cmd and "/RELAUNCH" in cmd
    # It must NOT spawn the installer .exe directly (that launched it while the app was still alive -> crash).
    assert not str(argv[0]).lower().endswith(".exe") or argv[0] == "powershell"


def test_windows_update_later_does_not_relaunch(monkeypatch):
    calls = _capture(monkeypatch)
    updater.run_installer_windows(Path("C:/tmp/wyrm-setup.exe"), relaunch=False)
    cmd = calls[0][0][0][-1]
    assert "/RELAUNCH" not in cmd
    assert "Wait-Process -Id" in cmd and "wyrm-setup.exe" in cmd


def test_ps_quote_escapes_single_quotes():
    assert updater._ps_quote("C:/a'b/setup.exe") == "C:/a''b/setup.exe"
