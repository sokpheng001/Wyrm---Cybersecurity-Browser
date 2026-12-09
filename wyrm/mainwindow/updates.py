#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/updates.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Update checks and the one-click Update button."""
from __future__ import annotations

from html import escape

from PySide6.QtWidgets import QMessageBox

from .. import __build__, __version__, version_label
from ..ui.update_runner import Updater
from ..updater import _ver_tuple


class UpdatesMixin:
    """Update checks and the one-click Update button. (Mixed into MainWindow.)"""

    def _maybe_show_whats_new(self):
        """Pop the 'What's new' dialog once, the first launch after the build changed (i.e. just after an update).
        Not on a fresh install (the welcome tab covers that) and never from a source/dev run."""
        try:
            cur = f"{__version__}+{__build__}"
            last = self.settings.value("whatsnew/last_build", "", type=str)
            self.settings.setValue("whatsnew/last_build", cur)   # remember, so it shows only once per build
            self.settings.sync()   # flush NOW — otherwise an unclean/crash/update-install exit loses the marker and
            #                        the dialog pops again on every launch until a clean window close happens
            if not last or last == cur or not __build__:
                return   # first install, unchanged, or a dev run (build 0) → don't pop
            from .. import updater
            if updater.current_changes():   # only pop when there are actual release notes to show
                from PySide6.QtCore import QTimer
                QTimer.singleShot(1400, self._show_whats_new)   # after the window has settled
        except Exception:  # noqa: BLE001 — a what's-new popup must never block startup
            pass

    def _check_updates(self, manual=True):
        from .. import updater
        if manual:
            self.toast("Checking for updates…", 3000)
        px, verify = self.proxies(), self.verify_tls()
        self.runner.run(lambda: updater.check(__version__, px, verify, __build__),
                        lambda ok, r: self._updates_checked(ok, r, manual))

    # ---- Wyrm update policy (so users aren't nagged to click "Update" on every push) ----
    # A routine update (same MAJOR.MINOR — a patch or a new build, which is most pushes) that isn't unusually
    # large installs SILENTLY: it downloads in the background and is applied the next time Wyrm is restarted.
    # A feature update (MINOR or MAJOR version bump) or an unusually large download is USER-CHOSEN: the Update
    # button appears and the user decides when. A manual "Check for updates…" always offers to update now.
    LARGE_UPDATE_BYTES = 400 * 1024 * 1024

    def _update_kind(self, info) -> str:
        cur = _ver_tuple(__version__)
        new = _ver_tuple(info.get("version", ""))
        if new[:2] != cur[:2]:
            return "feature"
        if int(info.get("asset_size", 0) or 0) > self.LARGE_UPDATE_BYTES:
            return "feature"
        return "auto"

    def _updates_checked(self, ok, info, manual):
        if not ok:
            if manual:
                QMessageBox.warning(self, "Updates", f"Could not check for updates:\n{info}")
            return
        if not info.get("newer"):
            self._update_info = None
            self.b_update.hide()
            if manual:
                QMessageBox.information(self, "Updates", f"You're on the latest version ({version_label()}).")
            return
        if getattr(self, "_updater", None) or getattr(self, "_pending_update", None):
            return  # already downloading or downloaded
        self._update_info = info
        kind = self._update_kind(info)
        # Always show the Update button so the user knows an update is available — even routine build bumps.
        from .. import updater
        changes = updater.whats_new(info.get("notes", ""))
        tip = (f"<b>Wyrm Browser {escape(info.get('version', ''))}</b> is available (you have {version_label()}).<br>"
               "Click to update now — or it installs automatically when you restart Wyrm.")
        if changes:
            tip += "<br><br><b>What's new</b><ul style='margin:4px 0 0 -18px'>" + \
                   "".join(f"<li>{escape(c)}</li>" for c in changes) + "</ul>"
        self.b_update.setText("  Update")
        self.b_update.setEnabled(True)
        self.b_update.setToolTip(tip)
        self.b_update.show()
        from .. import updater as _upd
        if kind == "auto" and not manual and not _upd.updates_frozen(self.settings):
            # routine update: download in the background now; it still installs on restart. Show progress on the
            # pill so it's clearly working (otherwise clicking it mid-download looked like it did nothing).
            self._auto_update = True
            self._updater = Updater(self, info)
            if self._updater.start():
                self.b_update.setText("  Updating 0%")
                self._updater.progress.connect(self._on_update_progress)
            else:
                self._updater = None
                self._auto_update = False
        else:
            self._auto_update = False
            if manual:
                self.toast(f"Wyrm Browser {info.get('version')} is available — click Update at the top right.", 6000)

    def _on_update_progress(self, pct):
        self.b_update.setText(f"  Updating {pct}%")

    def _open_update(self):
        """Update pill clicked: download (progress on the pill), then ask to restart now or later."""
        if getattr(self, "_pending_update", None):  # already downloaded ("Later" was chosen): ask again
            self._ask_restart()
            return
        if getattr(self, "_updater", None):
            # a download is already running (e.g. a routine update downloading quietly). Don't ignore the click —
            # remember the user wants to update now, and reassure them, so we prompt a restart as soon as it's done.
            self._update_requested = True
            self.toast("Downloading the update… it'll be ready in a moment.", 4000)
            return
        if not self._update_info:
            self._check_updates(manual=True)   # nothing cached yet → check now (so the button always does something)
            return
        self._update_requested = True
        self._updater = Updater(self, self._update_info)
        if not self._updater.start():
            self._updater = None
            self.toast("This update has no installer for your system yet.", 5000)
            return
        self.b_update.setEnabled(False)
        self.b_update.setText("  Updating 0%")
        self._updater.progress.connect(self._on_update_progress)

    def _update_failed(self, msg: str):
        self._updater = None
        self._update_requested = False
        if getattr(self, "_auto_update", False):  # routine update download failed: keep the button so they can retry
            self._auto_update = False
            self.b_update.setEnabled(True)
            self.b_update.setText("  Update")
            return
        self.b_update.setEnabled(True)
        self.b_update.setText("  Update failed — retry")
        self.toast(msg, 6000)

    def _update_restarting(self):
        self.b_update.setText("  Restarting…")

    def _update_ready(self, path):
        """Update downloaded. Silent (auto) updates just wait for the next restart; feature updates — and any
        update the user clicked on while it was downloading — ask to restart now."""
        self._updater = None
        self._pending_update = path
        requested = getattr(self, "_update_requested", False)
        self._update_requested = False
        if getattr(self, "_auto_update", False) and not requested:
            # routine update downloaded and the user didn't ask to update now: show "Restart to update" but don't
            # force a dialog; it still installs automatically when Wyrm is next closed/restarted.
            self.b_update.setEnabled(True)
            self.b_update.setText("  Restart to update")
            self.b_update.setToolTip("Update downloaded — click to restart and finish now, or it installs when you "
                                     "close Wyrm.")
            self.b_update.show()
            self.toast("Update downloaded — it installs when you restart Wyrm (or click “Restart to update”).", 7000)
            return
        self.b_update.setEnabled(True)
        self.b_update.setText("  Restart to update")
        self.b_update.setToolTip("The update is downloaded. Click to restart Wyrm Browser and finish updating — "
                                 "or just keep browsing: it installs when you close the browser.")
        self._ask_restart()

    def _app_icon_path(self) -> str:
        """Path to the bundled app logo (for the update dialog figure), in both source and frozen builds."""
        import sys
        from pathlib import Path
        mp = getattr(sys, "_MEIPASS", None)
        p = (Path(mp) / "wyrm" / "assets" / "icon.png") if mp else \
            (Path(__file__).resolve().parent.parent / "assets" / "icon.png")
        return str(p) if p.exists() else ""

    def _ask_restart(self):
        from ..ui.dialogs import ask
        from ..ui.update_runner import install_and_quit
        from .. import updater
        info = self._update_info or {}
        ver = info.get("version", "")
        body = ("Restart now to finish updating. Your open tabs will reopen. Choose Later to keep browsing — "
                "the update installs when you close Wyrm Browser.")
        changes = updater.whats_new(info.get("notes", ""))
        if changes:
            body += "\n\nWhat's new:\n" + "\n".join("•  " + c for c in changes[:7])
        now, _ = ask(self, f"Wyrm Browser {ver} is ready to install", body,
                     "Restart now", cancel="Later", window_title="Update Wyrm Browser",
                     icon=self._app_icon_path())
        if now:
            path, self._pending_update = self._pending_update, None
            self._save_session(force=True)  # tabs come back after the restart, even if restore is off
            self._update_restarting()
            if not install_and_quit(self, path, relaunch=True):
                self._pending_update = path
        else:
            self.toast("OK — the update will install when you close Wyrm Browser. "
                       "Click “Restart to update” any time.", 6000)

    def _install_pending_on_close(self):
        """Called while closing: a downloaded update chosen "Later" is installed now (no relaunch)."""
        path = getattr(self, "_pending_update", None)
        if path:
            from ..ui.update_runner import install_and_quit
            self._pending_update = None
            install_and_quit(self, path, relaunch=False)
