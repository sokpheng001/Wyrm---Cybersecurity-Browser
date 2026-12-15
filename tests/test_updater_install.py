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


def test_windows_update_waits_for_exit_then_installs_and_relaunches(monkeypatch):
    calls = _capture(monkeypatch)
    updater.run_installer_windows(Path("C:/tmp/wyrm-setup.exe"), relaunch=True)
    assert calls, "no helper process was launched"
    argv = calls[0][0][0]
    assert argv[0] == "powershell"                 # a helper, not the installer itself
    cmd = argv[-1]
    assert "Wait-Process -Id" in cmd               # it waits for our PID to exit FIRST (the fix)
    assert "wyrm-setup.exe" in cmd                 # then runs the downloaded installer
    assert "/VERYSILENT" in cmd
    # Relaunch is done by THIS helper alone: one Start-Process at the user's integrity after the installer exits.
    # We do NOT pass the installer's /RELAUNCH — a second, installer-driven launch races this one and, across
    # integrity levels (per-machine install), both open the Chromium profile at once and crash QtWebEngine (no
    # window). No Get-Process probe either — that 'already running?' guard was the 'updated but never reopened' bug.
    assert "/RELAUNCH" not in cmd                      # no racing installer-driven relaunch
    assert "Get-Process" not in cmd                   # no fragile 'already running?' probe — the relaunch always fires
    assert cmd.count("Start-Process") >= 2            # installer + the helper's relaunch
    assert "-PassThru" in cmd                          # relaunch retries on a brief lock, detecting success w/o a probe
    assert updater._ps_quote(sys.executable) in cmd   # the app's own exe is restarted after the installer exits
    # It must NOT spawn the installer .exe directly (that launched it while the app was still alive -> crash).
    assert not str(argv[0]).lower().endswith(".exe") or argv[0] == "powershell"


def test_windows_update_later_does_not_relaunch(monkeypatch):
    calls = _capture(monkeypatch)
    updater.run_installer_windows(Path("C:/tmp/wyrm-setup.exe"), relaunch=False)
    cmd = calls[0][0][0][-1]
    assert "Wait-Process -Id" in cmd
    assert "wyrm-setup.exe" in cmd
    assert cmd.count("Start-Process") == 1         # only the installer; the app is NOT restarted


def test_ps_quote_escapes_single_quotes():
    assert updater._ps_quote("C:/a'b/setup.exe") == "C:/a''b/setup.exe"
