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
    # integrity levels (per-machine install), both open the Chromium profile at once and crash QtWebEngine (no window).
    assert "/RELAUNCH" not in cmd                      # no racing installer-driven relaunch
    # Root-cause fix for 'updated but never reopened': after the app's hard exit, orphaned QtWebEngine children can
    # keep holding the Chromium profile SingletonLock forever, so the helper must FORCE-KILL any lingering
    # Wyrm/QtWebEngineProcess (FreeLock) to release the lock before relaunching — not merely wait for them.
    assert "FreeLock" in cmd and cmd.count("FreeLock") >= 3   # defined, then called before install AND before relaunch
    assert "Stop-Process" in cmd and "-Force" in cmd          # force-release the lock (orphans never exit on their own)
    assert "/FORCECLOSEAPPLICATIONS" in cmd and "/NORESTARTAPPLICATIONS" in cmd  # clean install, no installer relaunch
    assert cmd.count("Start-Process") >= 2            # installer + the helper's relaunch
    assert "-PassThru" in cmd and "HasExited" in cmd  # relaunch confirms the process is still alive, else retries
    # Stronger relaunch check: success means the new window actually came up, not just "process exists at 1.5s". The
    # relaunched app writes a marker (WYRM_RELAUNCH_MARKER) once its window is up; the helper waits for THAT, so a
    # crash during QtWebEngine init (which used to log a false "started and alive") is detected and retried.
    assert "WYRM_RELAUNCH_MARKER" in cmd              # the app is told where to signal readiness
    assert "window confirmed" in cmd                  # real success = the window came up, not a bare liveness poll
    assert updater._ps_quote(sys.executable) in cmd   # the app's own exe is restarted after the installer exits
    # It must NOT spawn the installer .exe directly (that launched it while the app was still alive -> crash).
    assert not str(argv[0]).lower().endswith(".exe") or argv[0] == "powershell"
    # CRITICAL regression guard (the bug that silently broke EVERY Windows self-update): the helper must be launched
    # with CREATE_NO_WINDOW alone and NEVER DETACHED_PROCESS. DETACHED_PROCESS (0x8) leaves powershell.exe with no
    # console/stdio, so it exits at startup before running a single line -> no installer, no relaunch, no update.log.
    flags = calls[0][1].get("creationflags", 0)
    assert flags & 0x08000000, "helper must use CREATE_NO_WINDOW so powershell has a (hidden) console to run in"
    assert not (flags & 0x00000008), "helper must NOT use DETACHED_PROCESS — it kills powershell before it runs"


def test_windows_update_later_does_not_relaunch(monkeypatch):
    calls = _capture(monkeypatch)
    updater.run_installer_windows(Path("C:/tmp/wyrm-setup.exe"), relaunch=False)
    cmd = calls[0][0][0][-1]
    assert "Wait-Process -Id" in cmd
    assert "wyrm-setup.exe" in cmd
    assert cmd.count("Start-Process") == 1         # only the installer; the app is NOT restarted
    assert len(calls) == 1                         # no "Updating…" splash on an install-on-quit (it won't reopen)


def test_windows_relaunch_shows_decoupled_updating_splash(monkeypatch):
    """A relaunch shows a Brave-style 'Updating…' splash during the ~2-minute silent install, and the install
    helper (calls[0], the one tests assert on) is still launched first and drops a sentinel the splash watches
    for. The splash is a separate, best-effort process so it can never break the install."""
    calls = _capture(monkeypatch)
    updater.run_installer_windows(Path("C:/tmp/wyrm-setup.exe"), relaunch=True)
    assert len(calls) == 2, "relaunch should launch the install helper AND a splash"
    helper_argv, helper_kw = calls[0]
    splash_argv, _ = calls[1]
    helper_cmd = helper_argv[0][-1]
    splash_cmd = splash_argv[0][-1]
    # the install helper is unchanged/first and ends by dropping the sentinel the splash closes on
    assert "Wait-Process -Id" in helper_cmd and "/VERYSILENT" in helper_cmd
    assert ".done" in helper_cmd and "New-Item" in helper_cmd
    # the splash is a separate STA WinForms window that watches the SAME sentinel, with a safety timeout
    assert "-Sta" in splash_argv[0]
    assert "System.Windows.Forms" in splash_cmd and "Updating Wyrm Browser" in splash_cmd
    assert ".done" in splash_cmd and "420000" in splash_cmd     # same sentinel + hard timeout so it never lingers
    # both the helper and the splash reference the one, identical sentinel path
    import re as _re
    hp = _re.search(r"wyrm-update-\d+\.done", helper_cmd).group(0)
    assert hp in splash_cmd


def test_ps_quote_escapes_single_quotes():
    assert updater._ps_quote("C:/a'b/setup.exe") == "C:/a''b/setup.exe"
