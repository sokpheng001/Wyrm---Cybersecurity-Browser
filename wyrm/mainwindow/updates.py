#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/updates.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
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

    def _apply_update_age(self):
        """Tint the Update pill by how long the update has been waiting — green → amber → red, like Brave's
        menu button. Reads updates/available_since (set the first time we saw this update)."""
        import time as _time
        since = self.settings.value("updates/available_since", 0, type=float)
        age_days = (_time.time() - since) / 86400.0 if since else 0.0
        tier = "stale" if age_days >= 7 else "aging" if age_days >= 2 else "fresh"
        if self.b_update.property("age") != tier:
            self.b_update.setProperty("age", tier)
            self.b_update.style().unpolish(self.b_update)
            self.b_update.style().polish(self.b_update)

    UPDATE_CHECK_EVERY_MS = 30 * 60 * 1000   # background check interval
    UPDATE_RECHECK_MIN_S = 10 * 60           # switching back to Wyrm re-checks at most this often

    def _quiet_update_check(self, force=False):
        """Background update check; without force it is throttled (used when the app becomes active)."""
        import time as _time
        now = _time.monotonic()
        last = getattr(self, "_last_update_check", None)
        if not force and last is not None and now - last < self.UPDATE_RECHECK_MIN_S:
            return False
        self._last_update_check = now
        self._check_updates(manual=False)
        return True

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
                from .. import updater
                QMessageBox.warning(self, "Updates", "Couldn't check for updates.\n\n" + updater.friendly_error(info))
            return
        if not info.get("newer"):
            self._update_info = None
            self.settings.remove("updates/available_since")   # up to date: reset the 2-day reminder clock
            self.settings.remove("updates/remind_after")
            self.b_update.hide()
            if manual:
                QMessageBox.information(self, "Updates", f"You're on the latest version ({version_label()}).")
            return
        import time as _time
        if not self.settings.value("updates/available_since", 0, type=float):
            self.settings.setValue("updates/available_since", _time.time())   # first time we saw an update
        if getattr(self, "_updater", None) or getattr(self, "_pending_update", None):
            self._update_info = self._update_info or info
            self._maybe_remind_update()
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
        self._apply_update_age()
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
        self._maybe_remind_update()

    # ---- "a new version is ready" reminder: an update left uninstalled for 2 days gets one clear prompt ----
    REMIND_AFTER_SECONDS = 2 * 24 * 60 * 60

    def _maybe_remind_update(self):
        """If an update has been waiting for 2+ days (and wasn't snoozed), ask once — like other browsers do."""
        import time as _time
        if getattr(self, "ephemeral", False) or getattr(self, "_update_reminding", False) or not self._update_info:
            return
        from PySide6.QtWidgets import QApplication
        if QApplication.activeModalWidget() is not None:
            return   # never stack on top of another dialog; the next check (every 30 min) tries again
        now = _time.time()
        since = self.settings.value("updates/available_since", 0, type=float)
        remind_after = self.settings.value("updates/remind_after", 0, type=float)
        if not since or now - since < self.REMIND_AFTER_SECONDS or now < remind_after:
            return
        self._update_reminding = True
        try:
            self._show_update_reminder()
        finally:
            self._update_reminding = False

    def _show_update_reminder(self):
        import time as _time
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QPixmap
        from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout
        from .. import updater
        info = self._update_info or {}
        ver = info.get("version", "")
        build = info.get("build")
        label = f"Wyrm Browser {ver}" + (f" (build {build})" if build else "")
        ready = bool(getattr(self, "_pending_update", None))
        d = QDialog(self, Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        d.setObjectName("ConfirmDialog")
        d.setWindowTitle("Update Wyrm Browser")
        d.setMinimumWidth(640)
        outer = QHBoxLayout(d)
        outer.setContentsMargins(28, 26, 28, 22)
        outer.setSpacing(22)
        pm = QPixmap(self._app_icon_path() or "")
        if not pm.isNull():
            logo = QLabel()
            logo.setPixmap(pm.scaled(64, 64, Qt.AspectRatioMode.KeepAspectRatio,
                                     Qt.TransformationMode.SmoothTransformation))
            logo.setFixedSize(64, 64)
            outer.addWidget(logo, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(10)
        title = QLabel("A new version of Wyrm Browser is ready to install!" if ready
                       else "A new version of Wyrm Browser is available!")
        title.setObjectName("DialogTitle")
        title.setWordWrap(True)
        col.addWidget(title)
        body = QLabel(f"{label} has been downloaded and is ready to use! Would you like to install it and "
                      "relaunch Wyrm Browser now? Your open tabs will reopen." if ready else
                      f"{label} is available. Would you like to download it and relaunch Wyrm Browser now? "
                      "Your open tabs will reopen.")
        body.setObjectName("DialogBody")
        body.setWordWrap(True)
        col.addWidget(body)
        auto = QCheckBox("Automatically download and install updates in the future")
        auto.setChecked(not updater.updates_frozen(self.settings))
        auto.setEnabled(not updater.updates_frozen(None))   # WYRM_NO_UPDATE env var: not switchable here
        col.addWidget(auto)
        col.addSpacing(6)
        row = QHBoxLayout()
        row.setSpacing(8)
        dont, on_quit, now = QPushButton("Don't Install"), QPushButton("Install on Quit"), \
            QPushButton("Install and Relaunch")
        now.setObjectName("Primary")
        now.setDefault(True)
        for b in (dont, on_quit, now):
            b.setMinimumWidth(max(130, b.fontMetrics().horizontalAdvance(b.text()) + 48))   # never clip the label
        row.addWidget(dont)
        row.addStretch(1)
        row.addWidget(on_quit)
        row.addWidget(now)
        col.addLayout(row)
        outer.addLayout(col, 1)
        choice = {"v": "dont"}
        dont.clicked.connect(lambda: (choice.update(v="dont"), d.reject()))
        on_quit.clicked.connect(lambda: (choice.update(v="quit"), d.accept()))
        now.clicked.connect(lambda: (choice.update(v="now"), d.accept()))
        d.exec()
        if auto.isEnabled():
            self.settings.setValue("updates/freeze", not auto.isChecked())
        # whatever was chosen, don't ask again for another 2 days (unless it gets installed first)
        self.settings.setValue("updates/remind_after", _time.time() + self.REMIND_AFTER_SECONDS)
        if choice["v"] == "now":
            self._install_and_relaunch_now()
        elif choice["v"] == "quit":
            self._install_on_quit()

    def _install_and_relaunch_now(self):
        """Install the update and relaunch: right away if it's downloaded, else as soon as the download finishes."""
        path = getattr(self, "_pending_update", None)
        if path:
            from ..ui.update_runner import install_and_quit
            self._pending_update = None
            self._save_session(force=True)   # tabs come back after the restart
            self._update_restarting()
            if not install_and_quit(self, path, relaunch=True):
                self._pending_update = path
            return
        self._relaunch_when_ready = True
        if not getattr(self, "_updater", None):
            self._open_update()              # starts the download (progress on the Update pill)
        else:
            self._update_requested = True
            self.toast("Downloading the update… Wyrm will relaunch when it's ready.", 5000)

    def _install_on_quit(self):
        """Make sure the update is downloaded; it then installs when Wyrm Browser is closed."""
        if not getattr(self, "_pending_update", None) and not getattr(self, "_updater", None) and self._update_info:
            self._auto_update = True         # quiet download: no restart prompt when it finishes
            self._updater = Updater(self, self._update_info)
            if self._updater.start():
                self.b_update.setText("  Updating 0%")
                self._updater.progress.connect(self._on_update_progress)
            else:
                self._updater = None
                self._auto_update = False
        self.toast("OK — the update will install when you quit Wyrm Browser.", 5000)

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
        self._relaunch_when_ready = False
        self._update_requested = False
        if getattr(self, "_auto_update", False):  # routine update download failed: keep the button so they can retry
            self._auto_update = False
            self.b_update.setEnabled(True)
            self.b_update.setText("  Update")
            return
        self.b_update.setEnabled(True)
        self.b_update.setText("  Update failed — retry")
        # If the in-app update can't complete, tell the user the reliable fallback: reinstall the latest version.
        reinstall = "If updating keeps failing, download and reinstall the latest version from the Wyrm website."
        self.b_update.setToolTip("Update failed. Click to retry — or " + reinstall[0].lower() + reinstall[1:])
        self.toast(msg + "  " + reinstall, 9000)

    def _update_restarting(self):
        self.b_update.setText("  Restarting…")

    def _update_ready(self, path):
        """Update downloaded. Silent (auto) updates just wait for the next restart; feature updates — and any
        update the user clicked on while it was downloading — ask to restart now."""
        self._updater = None
        self._pending_update = path
        if getattr(self, "_relaunch_when_ready", False):   # "Install and Relaunch" was chosen before it finished
            self._relaunch_when_ready = False
            self._update_requested = False
            self._install_and_relaunch_now()
            return
        requested = getattr(self, "_update_requested", False)
        self._update_requested = False
        if getattr(self, "_auto_update", False) and not requested:
            # routine update downloaded and the user didn't ask to update now: show "Restart to update" but don't
            # force a dialog; it still installs automatically when Wyrm is next closed/restarted.
            self.b_update.setEnabled(True)
            self.b_update.setText("  Restart to update")
            self.b_update.setToolTip("Update downloaded — click to restart and finish now, or it installs when you "
                                     "close Wyrm.")
            self._apply_update_age()
            self.b_update.show()
            self.toast("Update downloaded — it installs when you restart Wyrm (or click “Restart to update”).", 7000)
            return
        self.b_update.setEnabled(True)
        self.b_update.setText("  Restart to update")
        self.b_update.setToolTip("The update is downloaded. Click to restart Wyrm Browser and finish updating — "
                                 "or just keep browsing: it installs when you close the browser.")
        self._apply_update_age()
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
