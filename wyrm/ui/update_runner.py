#------------------------------------------------------------------------------
# Wyrm — wyrm/ui/update_runner.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""One-click updater: downloads the release for this OS and installs it in place."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtWidgets import QApplication


class Updater(QObject):
    """One-click update (no dialog, no links): download the installer for this OS, then install in place
    (Windows: silent installer; macOS: replace the app and relaunch) and quit. Progress drives the toolbar pill."""
    progress = Signal(int)
    finished = Signal(bool, str)

    def __init__(self, win, info: dict):
        super().__init__(win)
        self.win, self.info = win, info
        self.finished.connect(self._on_finished)

    def start(self) -> bool:
        from .. import updater
        url = self.info.get("asset_url")
        if not url:
            return False
        # Download into a dedicated per-user app folder, NOT the system temp dir: running an installer out of
        # %TEMP% is a pattern Windows Defender/SmartScreen flags, and a stable folder lets a verified download be
        # reused on retry instead of re-fetched. Prune older builds' installers so the cache can't grow unbounded.
        cache = updater.update_cache_dir()
        name = updater.safe_asset_name(self.info.get("asset_name"))   # never trust the release name into a path
        updater.prune_update_cache(cache, keep=name)
        dest = cache / name
        px, verify = self.win.proxies(), self.win.verify_tls()

        from .. import __build__, __version__

        def work():
            # mandatory checksum — no silent fallback. Re-reads the release right before downloading, so a newer
            # build published since the check can't cause a false "checksum mismatch".
            updater.download_verified(self.info, dest, px, verify,
                                      progress=lambda pct, *_: self.progress.emit(pct),
                                      refresh=lambda: updater.check(__version__, px, verify, __build__))
            updater.verify_authenticode(dest)                           # reject a tampered/forged signature (SEC-9)
            # Integrity-gated unblock: only now that the checksum AND signature checks have passed do we strip the
            # Windows mark-of-the-web, so SmartScreen won't hard-block our own verified installer mid silent-update.
            updater.clear_mark_of_the_web(dest)
            return str(dest)
        self.win.runner.run(work, lambda ok, res: self.finished.emit(bool(ok), str(res)))
        return True

    def _on_finished(self, ok, res):
        if not ok:
            self.win._update_failed(f"Download failed: {res}")
            return
        self.win._update_ready(Path(res))  # downloaded: the window asks "Restart now" or "Later"


def install_and_quit(win, path: Path, relaunch: bool) -> bool:
    """Start the installer for a downloaded update, then quit so it can replace the app.
    relaunch=True: "Restart now"; False: installing on close ("Later")."""
    from .. import updater
    try:
        updater.run_installer(path, relaunch=relaunch)
    except Exception as e:  # noqa: BLE001
        win._update_failed(f"Could not start the installer: {e}")
        return False
    if relaunch:
        for w in QApplication.topLevelWidgets():  # the installer needs us gone: no "Close Wyrm?" prompt
            w._force_close = True
        # Flush state, then hard-exit instead of QApplication.quit(). quit() exits the event loop and then tears
        # Qt/QtWebEngine down in C++ destructors — an unordered teardown that could crash right after clicking
        # Update. The installer helper is already running and waits for THIS process to exit before it installs,
        # so a clean os._exit() hands off instantly (same fast path the normal window-close uses) and the new
        # version comes straight back up. The short delay lets the "Restarting…" pill paint first.
        try:
            win.settings.sync()
        except Exception:  # noqa: BLE001
            pass
        import os
        QTimer.singleShot(250, lambda: os._exit(0))
    return True
