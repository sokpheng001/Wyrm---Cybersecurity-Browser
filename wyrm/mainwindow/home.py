#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/home.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Start page: news, CISA KEV feed, backgrounds (Customize) and wyrm:// actions."""
from __future__ import annotations

import sys

from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QImageReader
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QFileDialog, QMessageBox

from .. import engines, pages
from ..security import news as news_mod


class HomeMixin:
    """Start page: news, CISA KEV feed, backgrounds (Customize) and wyrm:// actions. (Mixed into MainWindow.)"""

    def _kev_ready(self, ok, result):
        if ok and result:
            self._kev_recent = result
            self._refresh_home_pages()
        elif self._kev_recent is None:
            self._kev_recent = []   # fetch finished (empty/failed): stop the loading skeleton
            self._refresh_home_pages()

    # W2: patch only the [data-live] regions of an open start page (weather, shortcuts, news/KEV feeds) instead
    # of reloading it — no white flash, no replayed entry animation, scroll position and typed text kept. Runs
    # only on Wyrm's own start page (checked in the page itself, which a site can't spoof), never elsewhere.
    _LIVE_PATCH_JS = (
        "(function(h){if(location.protocol!=='wyrm:'||(location.host!=='home'&&location.host!==''))return -2;"
        "var cur=document.querySelectorAll('[data-live]');if(!cur.length)return -1;"
        "var d=new DOMParser().parseFromString(h,'text/html'),n=0;"
        "for(var i=0;i<cur.length;i++){var o=cur[i],k=o.getAttribute('data-live'),"
        "x=d.querySelector('[data-live=\"'+k+'\"]');"
        "if(x&&x.innerHTML!==o.innerHTML){o.innerHTML=x.innerHTML;n++;}}return n;})(%s)")

    def _refresh_home_pages(self, full: bool = False):
        """Refresh open start pages. Bursts (news + KEV + weather + favicons arriving together at startup) are
        coalesced into one update; `full=True` (background/theme changes) reloads instead of patching."""
        self._home_full = getattr(self, "_home_full", False) or full
        t = getattr(self, "_home_timer", None)
        if t is None:
            t = self._home_timer = QTimer(self)
            t.setSingleShot(True)
            t.setInterval(300)
            t.timeout.connect(self._do_refresh_home_pages)
        t.start()

    def _home_views(self):
        for i in range(self.tabbar.count()):
            v = self.tabbar.tabData(i)
            if v is None:
                continue
            u = v.url()
            if u.scheme() == "wyrm" and u.host() in ("home", ""):
                yield v

    def _do_refresh_home_pages(self):
        full, self._home_full = getattr(self, "_home_full", False), False
        views = list(self._home_views())
        if not views:
            return
        if full:
            for v in views:
                v.page().triggerAction(QWebEnginePage.WebAction.ReloadAndBypassCache)
            return
        import json
        try:
            html = pages.render_home(self.scheme_handler._home_ctx())
        except Exception:  # noqa: BLE001 — never leave the page stale because a patch couldn't be built
            html = None
        for v in views:
            if html is None:
                v.page().triggerAction(QWebEnginePage.WebAction.ReloadAndBypassCache)
                continue

            def done(res, v=v):
                if res == -1:   # an older page without live regions: fall back to a reload
                    v.page().triggerAction(QWebEnginePage.WebAction.ReloadAndBypassCache)
            v.page().runJavaScript(self._LIVE_PATCH_JS % json.dumps(html), 0, done)

    # ---------------------------------------------------------------- start page: news + background
    def _fetch_news(self):
        # Try even when reachability reports offline — that backend misreports on some systems (e.g. macOS),
        # which was leaving the start page with no news. A real offline machine just fails quietly and cheaply.
        if self.tor:
            return
        self.runner.run(lambda: news_mod.latest(8, self.proxies(), self.verify_tls()), self._news_ready)

    def _news_ready(self, ok, result):
        if ok and result:
            if not self._is_online:   # we clearly reached the internet: correct a false "offline" state
                self._is_online = True
                banner = getattr(self, "offline_banner", None)
                if banner is not None:
                    banner.set_offline(False)
            if result != self._news:
                self._news = result
                self._refresh_home_pages()
        elif self._news is None:
            self._news = []   # fetch finished (empty/failed): stop the loading skeleton
            self._refresh_home_pages()

    BG_DIR = "backgrounds"

    BG_EXTS = {".jpg": b"image/jpeg", ".jpeg": b"image/jpeg", ".png": b"image/png", ".webp": b"image/webp",
               ".gif": b"image/gif"}

    BG_MAX_BYTES = 25 * 1024 * 1024

    def _custom_bg_path(self) -> Path | None:
        d = self.data_dir / self.BG_DIR
        return next((f for f in sorted(d.glob("custom.*")) if f.suffix.lower() in self.BG_EXTS), None) \
            if d.is_dir() else None

    def _custom_bg(self):
        f = self._custom_bg_path()
        try:
            return (f.read_bytes(), self.BG_EXTS[f.suffix.lower()]) if f else None
        except OSError:
            return None

    VIDEO_EXTS = {".mp4": b"video/mp4", ".webm": b"video/webm", ".m4v": b"video/mp4", ".mov": b"video/quicktime"}
    VIDEO_MAX_BYTES = 60 * 1024 * 1024

    def _custom_video_path(self) -> "Path | None":
        d = self.data_dir / self.BG_DIR
        return next((f for f in sorted(d.glob("customvid.*")) if f.suffix.lower() in self.VIDEO_EXTS), None) \
            if d.is_dir() else None

    def _custom_video(self):
        f = self._custom_video_path()
        return (f.read_bytes(), self.VIDEO_EXTS[f.suffix.lower()]) if f else None

    def _bg_settings(self) -> dict:
        s = self.settings
        mode = s.value("home/bg_mode", "", type=str)
        if mode not in ("random", "color", "image", "animated", "video_local", "weather", "none"):
            mode = "random" if s.value("home/background", True, type=bool) else "none"
        f = self._custom_bg_path()
        ver = str(int(f.stat().st_mtime)) if f else ""
        vf = self._custom_video_path()
        vver = str(int(vf.stat().st_mtime)) if vf else ""
        if mode == "image" and not ver:
            mode = "random"
        if mode == "video" and vver:        # legacy "video" (bundled) → the user's uploaded video or animated
            mode = "video_local"
        elif mode == "video":
            mode = "animated"
        if mode == "video_local" and not vver:
            mode = "animated"
        return {"mode": mode, "color": s.value("home/bg_color", "midnight", type=str), "image_ver": ver,
                "video_ver": vver, "anim": s.value("home/anim", "aurora", type=str),
                "interval": self._bg_interval()}

    def _bg_interval(self) -> int:
        """Minutes between wallpaper changes (Customize → Change wallpaper every); also applied to pages."""
        mins = self.settings.value("home/bg_interval_min", 30, type=int)
        if mins not in pages.BG_INTERVAL_LABEL:
            mins = 30
        pages.BG_ROTATE_MS = mins * 60 * 1000  # read by the start page timer and the wyrm://bg cache
        return mins

    def _set_background(self, params: dict, refresh: bool = True):
        mode = params.get("mode", "")
        if mode not in ("random", "color", "image", "animated", "video_local", "weather", "none"):
            return
        if mode == "color":
            color = params.get("color", "")
            if color not in pages.BG_COLOR_CSS:
                return
            self.settings.setValue("home/bg_color", color)
        if mode == "animated":
            anim = params.get("anim", "")
            if anim in pages.ANIM_SCENES:
                self.settings.setValue("home/anim", anim)
        self.settings.setValue("home/bg_mode", mode)
        self.settings.setValue("home/background", mode != "none")
        self.settings.sync()
        # `refresh=False` when the caller already re-navigates the page (the wyrm://do?a=bg handler redirects to
        # #customize), so the wallpaper doesn't reload twice.
        if refresh:
            QTimer.singleShot(0, lambda: self._refresh_home_pages(full=True))

    def _pick_background_image(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a background image", str(Path.home() / "Pictures"),
                                              "Images (*.jpg *.jpeg *.png *.webp *.gif)")
        if not path:
            return
        src = Path(path)
        ext = src.suffix.lower()
        try:
            size = src.stat().st_size
        except OSError:
            return
        reader = QImageReader(str(src))
        if ext not in self.BG_EXTS or size > self.BG_MAX_BYTES or not reader.canRead():
            QMessageBox.warning(self, "Background", "Please choose a JPG, PNG, WebP or GIF image up to 25 MB.")
            return
        d = self.data_dir / self.BG_DIR
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("custom.*"):
            old.unlink(missing_ok=True)
        (d / f"custom{ext}").write_bytes(src.read_bytes())
        self._set_background({"mode": "image"})

    def _pick_background_video(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a background video", str(Path.home() / "Videos"),
                                              "Videos (*.mp4 *.webm *.m4v *.mov)")
        if not path:
            return
        src = Path(path)
        ext = src.suffix.lower()
        try:
            size = src.stat().st_size
        except OSError:
            return
        if ext not in self.VIDEO_EXTS or size > self.VIDEO_MAX_BYTES:
            QMessageBox.warning(self, "Background", "Please choose an MP4 or WebM video up to 60 MB.")
            return
        d = self.data_dir / self.BG_DIR
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("customvid.*"):
            old.unlink(missing_ok=True)
        (d / f"customvid{ext}").write_bytes(src.read_bytes())
        self._set_background({"mode": "video_local"})

    def _remove_background_image(self):
        d = self.data_dir / self.BG_DIR
        if d.is_dir():
            for f in d.glob("custom.*"):
                f.unlink(missing_ok=True)
        if self.settings.value("home/bg_mode", "", type=str) == "image":  # was active → back to Wyrm wallpapers
            self._set_background({"mode": "random"})
        else:
            QTimer.singleShot(0, lambda: self._refresh_home_pages(full=True))
        self.toast("Removed your uploaded image")

    def _remove_background_video(self):
        d = self.data_dir / self.BG_DIR
        if d.is_dir():
            for f in d.glob("customvid.*"):
                f.unlink(missing_ok=True)
        if self.settings.value("home/bg_mode", "", type=str) == "video_local":
            self._set_background({"mode": "random"})
        else:
            QTimer.singleShot(0, lambda: self._refresh_home_pages(full=True))
        self.toast("Removed your uploaded video")

    # ---------------------------------------------------------------- start-page shortcuts (speed dial)
    DEFAULT_SHORTCUTS = [
        {"title": "HackerOne", "url": "https://hackerone.com"},
        {"title": "Exploit-DB", "url": "https://www.exploit-db.com"},
        {"title": "MITRE ATT&CK", "url": "https://attack.mitre.org"},
        {"title": "CVE", "url": "https://www.cve.org"},
        {"title": "OWASP", "url": "https://owasp.org"},
    ]

    def _shortcuts(self) -> list:
        import json
        raw = self.settings.value("home/shortcuts", None)
        if raw is None:                       # first run: seed a useful starter set the user can edit
            return [dict(s) for s in self.DEFAULT_SHORTCUTS]
        try:
            v = json.loads(raw) if isinstance(raw, str) else raw
        except (ValueError, TypeError):
            return []
        if not isinstance(v, list):
            return []
        # an entry is a link {url,title} or a folder {title, items:[...]}
        return [s for s in v if isinstance(s, dict) and (s.get("url") or isinstance(s.get("items"), list))]

    def _save_shortcuts(self, lst: list, refresh_page: bool = True):
        import json
        self.settings.setValue("home/shortcuts", json.dumps(lst))
        self.settings.sync()
        if refresh_page:   # deletes skip this so the start page doesn't visibly reload
            QTimer.singleShot(0, self._refresh_home_pages)
        QTimer.singleShot(0, self._fetch_shortcut_icons)  # grab favicons for any new shortcuts
        if hasattr(self, "_refresh_bookmarks_bar"):
            QTimer.singleShot(0, self._refresh_bookmarks_bar)
        if hasattr(self, "_refresh_bm_star"):   # keep the URL-bar star in sync when bookmarks change (L-9)
            QTimer.singleShot(0, self._refresh_bm_star)

    def _shortcuts_with_icons(self) -> list:
        from .. import pages
        out = []
        for s in self._shortcuts():
            if isinstance(s.get("items"), list):   # folder
                items = [{**it, "icon": self._shortcut_icon(pages._sc_domain(it.get("url", "")))}
                         for it in s["items"] if it.get("url")]
                out.append({"title": s.get("title", ""), "items": items, "is_folder": True})
            else:
                out.append({**s, "icon": self._shortcut_icon(pages._sc_domain(s.get("url", "")))})
        return out

    # ---------------------------------------------------------------- "Most visited" (auto, from history)
    def _topsites_hidden(self) -> set:
        import json
        raw = self.settings.value("home/topsites_hidden", "", type=str)
        try:
            return set(json.loads(raw)) if raw else set()
        except (ValueError, TypeError):
            return set()

    def _hide_topsite(self, url: str):
        import json
        from .. import pages
        from ..linkguard import registered_domain
        dom = registered_domain(pages._sc_domain(url or ""))
        if not dom:
            return
        hidden = self._topsites_hidden()
        hidden.add(dom)   # hide the whole site (we de-dupe by domain), so the tile doesn't come back as another page
        self.settings.setValue("home/topsites_hidden", json.dumps(sorted(hidden)))
        self.settings.sync()   # tile already removed client-side — no page reload

    # A site only counts as "most visited" once you've opened it on several DIFFERENT DAYS recently — not just
    # several of its pages in one sitting (that's what made a site visited twice show up). Like other browsers.
    TOPSITE_MIN_DAYS = 3
    TOPSITE_WINDOW_DAYS = 90

    def _top_sites(self, limit: int = 10) -> list:
        """Most-visited sites from history, per site (not per page). A site qualifies after visits on
        TOPSITE_MIN_DAYS different days within the last TOPSITE_WINDOW_DAYS; ranked by days visited, then total
        visits, then most recent. The tile opens the site's page you use most. Excludes hidden/bookmarked sites.
        [] when off or in private/Tor."""
        if self.history_db is None or not self.settings.value("home/topsites", True, type=bool):
            return []
        import time as _time
        from .. import pages
        from ..linkguard import registered_domain
        hidden = self._topsites_hidden()
        manual = set()
        for s in self._shortcuts():
            if isinstance(s.get("items"), list):
                for it in s["items"]:
                    manual.add(registered_domain(pages._sc_domain(it.get("url", ""))))
            else:
                manual.add(registered_domain(pages._sc_domain(s.get("url", ""))))
        since = _time.time() - self.TOPSITE_WINDOW_DAYS * 86400
        agg: dict = {}   # domain -> {days, visits, last, pages: {url: [count, title]}}
        for r in self.history_db.visits_since(since):
            dom = registered_domain(pages._sc_domain(r["url"]))
            if not dom or dom in manual or dom in hidden:
                continue
            a = agg.setdefault(dom, {"days": set(), "visits": 0, "last": 0.0, "pages": {}})
            a["days"].add(_time.strftime("%Y-%m-%d", _time.localtime(r["ts"])))
            a["visits"] += 1
            a["last"] = max(a["last"], r["ts"])
            p = a["pages"].setdefault(r["url"], [0, r.get("title") or ""])
            p[0] += 1
        top = sorted((a for a in agg.values() if len(a["days"]) >= self.TOPSITE_MIN_DAYS),
                     key=lambda a: (len(a["days"]), a["visits"], a["last"]), reverse=True)
        out = []
        for a in top[:limit]:
            url, (_n, title) = max(a["pages"].items(), key=lambda kv: kv[1][0])   # the page you open most
            out.append({"url": url, "title": title or pages._sc_domain(url),
                        "icon": self._shortcut_icon(pages._sc_domain(url))})
        return out

    def _shortcut_icon_dir(self):
        return self.data_dir / "shortcut_icons"

    def _shortcut_icon(self, dom: str) -> str:
        """A data: URI for a cached shortcut favicon, or '' if we don't have one yet."""
        import base64
        p = self._shortcut_icon_dir() / (dom + ".img")
        try:
            b = p.read_bytes()
        except OSError:
            return ""
        sig = b[:4]
        mime = ("image/png" if sig.startswith(b"\x89PNG") else "image/gif" if sig[:3] == b"GIF"
                else "image/jpeg" if sig[:2] == b"\xff\xd8" else "image/svg+xml" if b[:5] == b"<?xml" or b[:4] == b"<svg"
                else "image/x-icon")
        return f"data:{mime};base64," + base64.b64encode(b).decode()

    def _fetch_shortcut_icons(self):
        """Download favicons for shortcuts we don't have yet, in the background, then refresh the start page."""
        if self.ephemeral:
            return
        from .. import homeinfo, pages
        want, seen = [], set()

        def consider(url):
            dom = pages._sc_domain(url or "")
            if dom and dom not in seen and not (self._shortcut_icon_dir() / (dom + ".img")).exists():
                seen.add(dom)
                want.append((dom, url))
        for s in self._shortcuts():
            if isinstance(s.get("items"), list):
                for it in s["items"]:
                    consider(it.get("url", ""))
            else:
                consider(s.get("url", ""))
        for t in self._top_sites():   # most-visited tiles want favicons too
            consider(t.get("url", ""))
        if not want:
            return
        px, verify = self.proxies(), self.verify_tls()

        def work():
            d = self._shortcut_icon_dir()
            d.mkdir(parents=True, exist_ok=True)
            got = 0
            for dom, url in want:
                data = homeinfo.fetch_favicon(dom, url, px, verify)
                if data:
                    (d / (dom + ".img")).write_bytes(data)
                    got += 1
            return got
        def done(ok, n):
            if ok and n:
                self._refresh_home_pages()
                if hasattr(self, "_refresh_bookmarks_bar"):
                    self._refresh_bookmarks_bar()   # show the new favicons on the bar too
        self.runner.run(work, done)

    def _add_shortcut(self):
        from PySide6.QtWidgets import QInputDialog
        from .. import pages
        url, ok = QInputDialog.getText(self, "Add shortcut", "Website address (e.g. example.com):")
        if not ok or not url.strip():
            return
        url = url.strip()
        if "://" not in url:
            url = "https://" + url
        title, ok = QInputDialog.getText(self, "Add shortcut", "Name:", text=pages._sc_domain(url))
        if not ok:
            return
        lst = self._shortcuts()
        lst.append({"title": title.strip() or pages._sc_domain(url), "url": url})
        self._save_shortcuts(lst)

    def _del_shortcut(self, i: int):
        lst = self._shortcuts()
        if 0 <= i < len(lst):
            lst.pop(i)
            # live-patch the start page's shortcut grid (data-live='sc') so the tile updates smoothly, without
            # the full reload the bookmark-bar delete used to leave the start page stale instead of refreshing
            self._save_shortcuts(lst, refresh_page=True)

    def _edit_shortcut_url(self, url: str):
        """Edit a top-level start-page shortcut (name + address) found by its URL, then reflect it on the page."""
        if not url:
            return
        lst = self._shortcuts()
        for s in lst:
            if not isinstance(s.get("items"), list) and s.get("url") == url:
                from PySide6.QtWidgets import QInputDialog
                title, ok = QInputDialog.getText(self, "Edit shortcut", "Name:", text=s.get("title", ""))
                if not ok:
                    return
                new_url, ok = QInputDialog.getText(self, "Edit shortcut", "Address:", text=s.get("url", ""))
                if not ok or not new_url.strip():
                    return
                u = new_url.strip()
                s["title"] = title.strip() or s.get("title", "")
                s["url"] = u if "://" in u else "https://" + u
                self._save_shortcuts(lst)   # reload so the tile shows the new name/address (edits are infrequent)
                return

    def _del_shortcut_url(self, url: str):
        """Delete a top-level bookmark by URL (used by the start-page grid × so it stays correct without a
        reload — the tile is removed client-side)."""
        if not url:
            return
        lst = self._shortcuts()
        for j, s in enumerate(lst):
            if not isinstance(s.get("items"), list) and s.get("url") == url:
                lst.pop(j)
                self._save_shortcuts(lst, refresh_page=False)
                return

    def _rename_shortcut(self, i: int):
        from PySide6.QtWidgets import QInputDialog
        lst = self._shortcuts()
        if not (0 <= i < len(lst)):
            return
        s = lst[i]
        title, ok = QInputDialog.getText(self, "Rename", "Name:", text=s.get("title", ""))
        if not ok:
            return
        s["title"] = title.strip() or s.get("title", "")
        if "items" not in s:   # a bookmark (not a folder) — also let the address be edited
            url, ok = QInputDialog.getText(self, "Edit bookmark", "Address:", text=s.get("url", ""))
            if ok and url.strip():
                u = url.strip()
                s["url"] = u if "://" in u else "https://" + u
        self._save_shortcuts(lst, refresh_page=True)   # live-patch the start page so the rename shows at once

    def _current_http_url(self) -> str:
        v = self.current_view()
        u = v.url().toString() if v else ""
        return u if u.startswith("http") else ""

    def _bookmark_index(self, url: str) -> int:
        """Index of a top-level bookmark with this URL, or -1 (folders are skipped) — L-9."""
        if not url:
            return -1
        for i, s in enumerate(self._shortcuts()):
            if not isinstance(s.get("items"), list) and s.get("url") == url:
                return i
        return -1

    def _is_bookmarked(self, url: str) -> bool:
        return self._bookmark_index(url) >= 0

    def _refresh_bm_star(self):
        """Update the URL-bar star: filled when the current page is bookmarked, hidden for non-web pages (L-9)."""
        star = getattr(self, "bm_star", None)
        if star is None:
            return
        from ..ui.common import make_icon
        from .. import theme
        u = self._current_http_url()
        if not u:
            star.hide()
            return
        star.show()
        p = theme.resolve_palette(self.theme_name, self.mode)
        on = self._is_bookmarked(u)
        color = p.get("interactive", "#f5a623") if on else p.get("muted", "#8d8d8d")
        star.setPixmap(make_icon("star", color, fill=(color if on else "none")).pixmap(18, 18))
        star.setToolTip("Bookmarked — click to remove" if on else "Bookmark this page (Ctrl+D)")

    def _bookmark_current(self):
        """Ctrl+D — bookmark the current page (and show a small popover); no-op if it's already saved."""
        u = self._current_http_url()
        if not u:
            self.toast("Only web pages can be bookmarked", 3000)
            return
        idx = self._bookmark_index(u)
        if idx < 0:
            v = self.current_view()
            lst = self._shortcuts()
            lst.append({"title": (v.title() if v else "") or u, "url": u})
            self._save_shortcuts(lst)
            idx = len(lst) - 1
        self._refresh_bm_star()
        self._show_bookmark_popover(idx)

    def _toggle_bookmark_current(self):
        """URL-bar star click — add if new, remove if already bookmarked."""
        u = self._current_http_url()
        if not u:
            return
        idx = self._bookmark_index(u)
        if idx >= 0:
            lst = self._shortcuts()
            del lst[idx]
            self._save_shortcuts(lst)
            self._refresh_bm_star()
            self.toast("Removed from bookmarks", 2500)
        else:
            self._bookmark_current()

    def _show_bookmark_popover(self, idx: int):
        """A small 'Bookmark added' popover under the star: rename or remove, like other browsers (L-9)."""
        from PySide6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton
        lst = self._shortcuts()
        if not (0 <= idx < len(lst)):
            return
        entry = lst[idx]
        from .. import theme
        p = theme.resolve_palette(self.theme_name, self.mode)
        pop = QFrame(self, objectName="BmPopover")
        pop.setWindowFlags(Qt.WindowType.Popup)
        pop.setFrameShape(QFrame.Shape.StyledPanel)
        pop.setMinimumWidth(260)
        pop.setStyleSheet(f"#BmPopover{{background:{p.get('layer', p.get('bg', '#ffffff'))};"
                          f"border:1px solid {p.get('border', '#cccccc')};border-radius:10px;}} "
                          f"#BmPopover QLabel{{color:{p.get('text', '#111111')};background:transparent;}}")
        lay = QVBoxLayout(pop)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)
        lay.addWidget(QLabel("<b>Bookmark added</b>"))
        name = QLineEdit(entry.get("title", ""))
        name.setPlaceholderText("Name")
        lay.addWidget(name)
        lay.addWidget(QLabel("<span style='color:gray'>Saved to the Bookmarks bar</span>"))
        row = QHBoxLayout()
        remove = QPushButton("Remove")
        done = QPushButton("Done")
        done.setDefault(True)
        row.addWidget(remove)
        row.addStretch(1)
        row.addWidget(done)
        lay.addLayout(row)

        def _save_and_close():
            cur = self._shortcuts()
            if 0 <= idx < len(cur) and cur[idx].get("url") == entry.get("url"):
                cur[idx]["title"] = name.text().strip() or entry.get("url", "")
                self._save_shortcuts(cur)
            self._refresh_bm_star()
            pop.close()

        def _remove_and_close():
            cur = self._shortcuts()
            if 0 <= idx < len(cur) and cur[idx].get("url") == entry.get("url"):
                del cur[idx]
                self._save_shortcuts(cur)
            self._refresh_bm_star()
            pop.close()
        done.clicked.connect(_save_and_close)
        remove.clicked.connect(_remove_and_close)
        pop.adjustSize()
        star = getattr(self, "bm_star", None)
        if star is not None:
            gp = star.mapToGlobal(star.rect().bottomRight())
            pop.move(gp.x() - pop.width(), gp.y() + 4)
        pop.show()
        name.setFocus()
        name.selectAll()

    def _add_folder(self):
        from PySide6.QtWidgets import QInputDialog
        name, ok = QInputDialog.getText(self, "New folder", "Folder name:")
        if not ok or not name.strip():
            return
        lst = self._shortcuts()
        lst.append({"title": name.strip(), "items": []})
        self._save_shortcuts(lst, refresh_page=False)

    def _add_to_folder(self, f: int):
        from PySide6.QtWidgets import QInputDialog
        from .. import pages
        lst = self._shortcuts()
        if not (0 <= f < len(lst)) or not isinstance(lst[f].get("items"), list):
            return
        url, ok = QInputDialog.getText(self, "Add to folder", "Website address (e.g. example.com):")
        if not ok or not url.strip():
            return
        url = url.strip()
        if "://" not in url:
            url = "https://" + url
        title, ok = QInputDialog.getText(self, "Add to folder", "Name:", text=pages._sc_domain(url))
        if not ok:
            return
        lst[f]["items"].append({"title": title.strip() or pages._sc_domain(url), "url": url})
        self._save_shortcuts(lst, refresh_page=False)

    def _del_in_folder(self, f: int, i: int):
        lst = self._shortcuts()
        if 0 <= f < len(lst) and isinstance(lst[f].get("items"), list) and 0 <= i < len(lst[f]["items"]):
            lst[f]["items"].pop(i)
            self._save_shortcuts(lst, refresh_page=False)

    def scheme_action(self, action: str, params: dict) -> str | None:
        """Called by wyrm://allow and wyrm://do links. Returns a URL to continue to (or None)."""
        if action.startswith("do:"):
            do = action[3:]
            if do == "setlang":   # language switch from the first-run welcome page
                if hasattr(self, "apply_language"):
                    self.apply_language(params.get("v", ""))
            elif do == "tor":
                self.open_tor_window()
            elif do == "scan":
                self.security.show_tab("Overview")
                QTimer.singleShot(50, self.security.overview.analyze_current)
            elif do == "tool":   # "Open this tool" links on wyrm://docs
                name, sub = params.get("t", ""), params.get("s", "")
                self.security.show_tab(name)
                if sub and name == "Tools":
                    QTimer.singleShot(0, lambda: self.security.tools_tab._select_tool(sub))
            elif do == "recon":
                self.security.show_tab("Recon")
                QTimer.singleShot(50, self.security.recon.use_current)
            elif do == "bg" and not self.tor:
                self._set_background(params, refresh=False)   # the scheme handler redirects to #customize (reloads)
            elif do == "bg-interval" and not self.tor:
                try:
                    mins = int(params.get("min", ""))
                except ValueError:
                    mins = 0
                if mins in pages.BG_INTERVAL_LABEL:
                    self.settings.setValue("home/bg_interval_min", mins)
                    self._bg_interval()
                    QTimer.singleShot(0, lambda: self._refresh_home_pages(full=True))
            elif do == "hist-del" and self.history_db is not None:
                try:
                    self.history_db.delete(int(params.get("id", "0")))
                except ValueError:
                    pass
            elif do == "hist-clear" and self.history_db is not None:
                self.history_db.clear()
                self.toast("Browsing history cleared")
            elif do == "reopen-tab":
                try:
                    self.reopen_tab_at(int(params.get("i", "-1")))
                except ValueError:
                    pass
            elif do == "bg-upload" and not self.tor:
                QTimer.singleShot(0, self._pick_background_image)  # don't block the scheme request on a dialog
            elif do == "bg-upload-video" and not self.tor:
                QTimer.singleShot(0, self._pick_background_video)
            elif do == "bg-remove-image" and not self.tor:
                self._remove_background_image()
            elif do == "bg-remove-video" and not self.tor:
                self._remove_background_video()
            elif do == "weather-place" and not self.ephemeral:
                QTimer.singleShot(0, self._set_weather_place)  # don't block the scheme request on a dialog
            elif do == "weather-auto" and not self.ephemeral:
                self._clear_weather_place()
            elif do in ("weather-toggle", "location-toggle") and not self.tor:
                # persist only — the Customize panel flips the element in place (no page reload, panel stays open)
                key = "home/weather" if do == "weather-toggle" else "home/location"
                on = not self.settings.value(key, True, type=bool)
                self.settings.setValue(key, on)
                self.settings.sync()
                if on and self._wx_enabled() and not getattr(self, "_weather", None):
                    self._start_weather()         # enabling for the first time this session → fetch in background
                elif not self._wx_enabled():
                    self._weather = None
            elif do == "sc-add" and not self.tor:
                QTimer.singleShot(0, self._add_shortcut)  # don't block the scheme request on a dialog
            elif do == "sc-folder" and not self.tor:
                QTimer.singleShot(0, self._add_folder)
            elif do == "sc-add-to" and not self.tor:
                try:
                    f = int(params.get("f", "-1"))
                except ValueError:
                    f = -1
                if f >= 0:
                    QTimer.singleShot(0, lambda f=f: self._add_to_folder(f))
            elif do == "sc-del" and not self.tor:
                try:
                    self._del_shortcut(int(params.get("i", "-1")))
                except ValueError:
                    pass
            elif do == "sc-del-url" and not self.tor:
                self._del_shortcut_url(params.get("u", ""))
            elif do == "sc-edit-url" and not self.tor:
                QTimer.singleShot(0, lambda u=params.get("u", ""): self._edit_shortcut_url(u))
            elif do == "topsite-hide" and not self.tor:
                self._hide_topsite(params.get("u", ""))
            elif do == "topsites-toggle" and not self.tor:
                on = not self.settings.value("home/topsites", True, type=bool)  # persist only; panel flips it in place
                self.settings.setValue("home/topsites", on)
                self.settings.sync()
            elif do == "sc-del-in" and not self.tor:
                try:
                    self._del_in_folder(int(params.get("f", "-1")), int(params.get("i", "-1")))
                except ValueError:
                    pass
            return None
        host, url = params.get("host", ""), params.get("url", "")
        if action == "allow-threat" and host:
            self.shields.malware_allow.add(host)
        elif action == "allow-http" and host:
            self.http_allowed.add(host)
            url = "http://" + url.split("://", 1)[-1]  # NOSONAR - user explicitly chose to continue over HTTP for this site
        return url or None

    def home_context(self) -> dict:
        e = self.engagement
        eng = {"name": e.name, "scope": e.scope, "block": e.block_out_of_scope} if e else None
        name = engines.ENGINES.get(self.default_engine(), engines.ENGINES[engines.DEFAULT_ENGINE]).name
        return {"engagement": eng, "counts": self.store.counts(e.id) if e else {}, "engine_name": name,
                "saved": self.library.saved(), "kev": self._kev_recent, "mode": self.mode,
                # None = still being fetched → the start page shows a skeleton until the feed arrives
                "kev_loading": (not self.tor) and self._kev_recent is None,
                "news_loading": (not self.tor) and self._news is None,
                "background": (not self.tor) and self._bg_settings()["mode"] != "none",
                "bg": self._bg_settings(), "news": self._news,
                "weather_on": self.settings.value("home/weather", True, type=bool),
                "location_on": self.settings.value("home/location", True, type=bool),
                "top_sites": None if self.tor else self._top_sites(),
                "topsites_on": self.settings.value("home/topsites", True, type=bool),
                "shortcuts": None if self.tor else self._shortcuts_with_icons(),
                "weather": getattr(self, "_weather", None),
                # enabled but not fetched yet → the start page shows a loading skeleton until it arrives
                "weather_loading": (not self.tor) and self._wx_enabled() and not getattr(self, "_weather", None),
                "vid_url": self._bg_video_url(),
                "tor": bool(self.tor), "private": self.private}

    def _active_bg_video_path(self):
        """The user's uploaded background video, served by bgserver.py (built-in wallpapers are animated, no files)."""
        if self.settings.value("home/bg_mode", "", type=str) == "video_local":
            return self._custom_video_path()
        return None

    def _bg_video_url(self) -> str:
        srv = getattr(self, "bg_video_server", None)
        p = self._active_bg_video_path()
        if srv is None or p is None:
            return ""
        return f"{srv.url()}?v={int(p.stat().st_mtime)}-{p.name}"

    def _update_pd_tools(self, force: bool = False):
        """While online: update the ProjectDiscovery tools (daily) and nuclei templates (every 6 h) if newer ones
        are released. Called at startup (force=True → always check the latest, even if a check already ran today)
        and hourly (force=False → pdupdate's own timestamps decide what is due)."""
        if self.ephemeral or not self._is_online or getattr(self, "_pd_updating", False):
            return
        from .. import updater
        if updater.updates_frozen(self.settings):   # demo/engagement: tools + templates stay exactly as they are
            return
        from ..security import pdtools, pdupdate
        px, verify = self.proxies(), self.verify_tls()

        def work():
            msgs = []
            n = pdupdate.check_and_update(pdtools.USER_DIR, px, verify, lambda m: msgs.append(m), force_tools=force)
            return n, msgs

        self._pd_updating = True

        def done(ok, res):
            self._pd_updating = False
            if ok and res[0]:
                self.toast(f"Updated {res[0]} security tool(s) to the latest ProjectDiscovery release", 6000)
        self.runner.run(work, done)

    def _wx_enabled(self) -> bool:
        """Whether to fetch weather/location at all — true if either the weather or the location display is on."""
        return bool(self.settings.value("home/weather", True, type=bool)
                    or self.settings.value("home/location", True, type=bool))

    def _weather_place(self) -> dict | None:
        """The city the user set manually (overrides IP geolocation), or None to auto-detect from the IP."""
        import json
        raw = self.settings.value("home/weather_place", "", type=str)
        if not raw:
            return None
        try:
            p = json.loads(raw)
            if p.get("lat") is not None and p.get("lon") is not None:
                return p
        except (ValueError, TypeError):
            pass
        return None

    def _start_weather(self):
        """Begin locating for the start-page weather. Manual city wins; else try the OS location service
        (Wi-Fi/GPS, precise — like a phone's weather app); else fall back to coarse IP geolocation."""
        if self.ephemeral or not self._wx_enabled():
            return
        if self._weather_place():          # user pinned a city — no geolocation needed
            self._fetch_weather()
            return
        if self.settings.value("home/weather_os", True, type=bool) and self._start_oslocation():
            return                          # OS fix in progress; it fetches when ready (timer falls back to IP)
        self._auto_fallback()               # OS location unavailable → Wi-Fi positioning → IP

    def _start_oslocation(self) -> bool:
        """Ask the OS for a precise position, the way Apple Weather does. Returns True if a request started; on
        success it reverse-geocodes + fetches weather, otherwise it falls back (last device fix, else IP).

        macOS: Core Location directly (wyrm/maclocation.py) — Qt Positioning there needs a permission plugin that
        our PySide6 build lacks, so it always refused and we fell back to the IP's city (often the ISP's hub, e.g.
        Seoul). Windows / Linux: Qt Positioning (Windows location service / GeoClue)."""
        if sys.platform == "darwin":
            return self._start_mac_location()
        return self._begin_os_fix()

    def _start_mac_location(self) -> bool:
        from .. import maclocation
        if not maclocation.usable():
            return False                        # location off, or the user said no: manual city / IP
        asking = maclocation.status() == maclocation.NOT_DETERMINED
        old = getattr(self, "_mac_loc", None)
        if old is not None:
            old.stop()
            old.deleteLater()
        # while the "Allow location" prompt is open give the user time to answer; otherwise a fix is quick
        loc = maclocation.MacLocator(self, timeout_ms=120000 if asking else 15000)
        self._mac_loc = loc
        loc.located.connect(lambda lat, lon, _acc: self._on_device_fix(lat, lon))
        loc.failed.connect(lambda _why: self._auto_fallback())   # last fix, else Wi-Fi, else IP
        if not loc.start():
            return False
        if asking:
            self._fetch_weather()               # show something (IP-based) until you answer the prompt
        return True

    def _auto_fallback(self):
        """The OS location service gave nothing: keep the last precise fix, else find you from nearby Wi-Fi
        networks (BeaconDB — how browsers locate you without GPS), else fall back to the IP lookup."""
        if getattr(self, "_geo_place", None) or self._weather_place():
            self._fetch_weather()
            return
        from .. import wifiloc

        def done(ok, fix):
            if ok and fix:
                self._on_device_fix(fix["lat"], fix["lon"], source="wifi")
            else:
                self._fetch_weather()       # IP lookup (marked ≈ on the start page)
        self.runner.run(lambda: wifiloc.detect(self.proxies(), self.verify_tls()), done)

    def _on_device_fix(self, lat, lon, source: str = "device"):
        """A precise position arrived: name the place, then fetch its weather."""
        if not lat and not lon:                 # invalid fix
            self._fetch_weather()
            return
        from .. import homeinfo
        self.runner.run(lambda: homeinfo.reverse_geocode(lat, lon, self.proxies(), self.verify_tls()),
                        lambda ok, g: (setattr(self, "_geo_place",
                                               {**(g or {"city": "", "country": "", "lat": lat, "lon": lon}),
                                                "source": source}),
                                       self._fetch_weather()))

    def _begin_os_fix(self) -> bool:
        """Qt Positioning (Windows / Linux)."""
        try:
            from PySide6.QtPositioning import QGeoPositionInfoSource
        except Exception:  # noqa: BLE001  — Qt Positioning not available in this build
            return False
        old = getattr(self, "_geo_src", None)
        if old is not None:                     # the 15-minute refresh re-locates: don't pile up sources
            old.deleteLater()
            self._geo_src = None
        src = QGeoPositionInfoSource.createDefaultSource(self)
        if src is None:                         # no location backend on this platform
            return False
        self._geo_src = src                     # keep a reference so it isn't garbage-collected mid-request
        state = {"done": False}

        def fallback():
            if not state["done"]:
                state["done"] = True
                self._auto_fallback()

        def on_pos(info):
            if state["done"]:
                return
            state["done"] = True
            c = info.coordinate()
            self._on_device_fix(c.latitude(), c.longitude())

        src.positionUpdated.connect(on_pos)
        try:
            src.errorOccurred.connect(lambda *_: fallback())   # permission denied / no backend
        except (AttributeError, TypeError):
            pass
        QTimer.singleShot(8000, fallback)       # no fix within 8 s → last fix / IP
        src.requestUpdate(7000)
        return True

    WEATHER_MAX_AGE = 15 * 60   # seconds

    def _device_location_ready(self) -> bool:
        """True if the OS device location service could return a precise fix right now — so an IP guess can be
        upgraded to your real location (we use the free device service; no paid signing involved)."""
        if not self.settings.value("home/weather_os", True, type=bool):
            return False
        if sys.platform == "darwin":
            from .. import maclocation
            return maclocation.usable()        # services on and Wyrm not denied (prompts if never asked)
        return True                            # Windows / Linux: Wi-Fi positioning / Qt Positioning, no prompt

    def _device_location_blocked(self) -> bool:
        """macOS Location Services is off, or Wyrm was denied, so no automatic precise fix is possible until the
        user turns it on — the case where we should nudge them to enable it."""
        if not self.settings.value("home/weather_os", True, type=bool):
            return False
        if sys.platform == "darwin":
            from .. import maclocation
            return maclocation.available() and not maclocation.usable()
        return False

    def _refresh_weather_if_stale(self):
        """Re-fetch the weather when the shown reading is older than 15 minutes (wall clock, so time asleep counts).
        Also retries when there's no reading yet (the startup fetch failed). Reuses the known location (manual
        city / OS fix / IP). And if we're only showing an IP guess while the device location service is now
        available — the user may have just turned it on — re-locate right away so it takes effect at once."""
        import time as _time
        if self.ephemeral or getattr(self, "tor", None) or not self._wx_enabled():
            return
        at = getattr(self, "_weather_at", 0.0)
        stale = not at or _time.time() - at >= self.WEATHER_MAX_AGE
        ip_guess = (getattr(self, "_weather", None) or {}).get("loc_source") == "ip" and not self._weather_place()
        upgrade = ip_guess and self._device_location_ready()   # device location just became available: use it now
        if (stale or upgrade) and not getattr(self, "_wx_fetching", False):
            self._start_weather()   # re-locate too (OS fix if allowed), so a laptop that moved city follows you

    def _fetch_weather(self):
        # location + weather for the start page; off in private/Tor and when the user disables it. We try even if
        # reachability reports "offline" (it misreports on some systems) — a real offline machine just fails quietly.
        if self.ephemeral or not self._wx_enabled():
            return
        from .. import homeinfo
        place = self._weather_place() or getattr(self, "_geo_place", None)  # manual city, else OS fix, else IP
        self._wx_fetching = True
        self.runner.run(lambda: homeinfo.fetch(self.proxies(), self.verify_tls(), place), self._weather_ready)

    def _location_method(self) -> str:
        """Which source the weather location currently uses: 'city' (pinned), 'internet' (IP), or 'device'."""
        if self._weather_place():
            return "city"
        if not self.settings.value("home/weather_os", True, type=bool):
            return "internet"
        return "device"

    def _set_weather_place(self):
        """Clicking the city opens the location-source picker: device location (precise, asks permission),
        internet location (approximate, no permission), or a specific city — all free, the user's choice."""
        from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout
        denied = False
        if sys.platform == "darwin":
            from .. import maclocation
            denied = maclocation.available() and not maclocation.usable()
        cur = self._location_method()
        dlg = QDialog(self)
        dlg.setWindowTitle("Location for weather")
        dlg.setMinimumWidth(540)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(22, 20, 22, 18)
        v.setSpacing(8)
        t = QLabel("How should Wyrm find your location?")
        t.setStyleSheet("font-size:15px;font-weight:600")
        v.addWidget(t)

        result = {"do": None}

        def option(key, title, subtitle):
            b = QPushButton()
            b.setCheckable(False)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setStyleSheet("QPushButton{text-align:left;padding:10px 12px}")
            mark = "  ✓ current" if cur == key else ""
            b.setText(title + mark)
            b.setToolTip(subtitle)
            lab = QLabel(subtitle)
            lab.setWordWrap(True)
            lab.setObjectName("Muted")
            lab.setContentsMargins(12, 0, 0, 2)
            b.clicked.connect(lambda _c=False, k=key: (result.__setitem__("do", k), dlg.accept()))
            v.addWidget(b)
            v.addWidget(lab)
            return b

        option("device", "Device location — most accurate",
               "Uses your computer's Location Services, like a phone's weather app. Wyrm asks your permission the "
               "first time. Free; nothing is stored.")
        option("internet", "Internet location — approximate",
               "Estimated from your internet connection. No permission needed, but it can show your provider's "
               "city rather than yours.")
        option("city", "A specific city",
               "Pick a city by name — best when you browse through a VPN or want a fixed place.")
        if denied:
            note = QLabel("Location access is off for Wyrm Browser. To use device location, turn on Wyrm Browser in "
                          "System Settings → Privacy &amp; Security → Location Services.")
            note.setWordWrap(True)
            note.setStyleSheet("color:#da1e28")
            v.addWidget(note)
        v.addSpacing(8)
        row = QHBoxLayout()
        row.addStretch(1)
        settings_btn = None
        if denied:
            settings_btn = QPushButton("Open Location Settings")
            settings_btn.clicked.connect(lambda: (result.__setitem__("do", "settings"), dlg.accept()))
            row.addWidget(settings_btn)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(dlg.reject)
        row.addWidget(cancel)
        v.addLayout(row)
        dlg.exec()
        if result["do"] == "device":
            self._use_device_location()
        elif result["do"] == "internet":
            self._use_internet_location()
        elif result["do"] == "city":
            self._type_weather_place()
        elif result["do"] == "settings":
            from PySide6.QtCore import QUrl
            from PySide6.QtGui import QDesktopServices
            QDesktopServices.openUrl(QUrl(
                "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"))

    def _use_device_location(self):
        """Switch to the device's Location Services (precise). Clears any pinned city and re-detects, which
        triggers the OS 'Allow location' prompt the first time."""
        self.settings.setValue("home/weather_os", True)
        self.settings.sync()
        self._clear_weather_place()

    def _use_internet_location(self):
        """Switch to approximate internet (IP) location — no permission needed."""
        self.settings.setValue("home/weather_os", False)
        self.settings.remove("home/weather_place")
        self.settings.sync()
        self._weather = None
        self._geo_place = None
        self.toast("Using your internet location (approximate)…", 4000)
        self._start_weather()

    def _type_weather_place(self):
        """Override: ask for a city, then let the user pick the exact match (region + country)."""
        from PySide6.QtWidgets import QInputDialog
        cur = self._weather_place() or {}
        text, ok = QInputDialog.getText(self, "Choose a city",
                                        "Search for a city (e.g. Busan, Seoul, New York) — leave empty to detect "
                                        "automatically:", text=cur.get("city", ""))
        if not ok:
            return
        text = text.strip()
        if not text:
            self._clear_weather_place()
            return

        def done(ok2, matches):
            if not ok2 or not matches:
                self.toast(f"Couldn't find “{text}”. Try a nearby bigger city.", 5000)
                return
            self._choose_weather_place(matches)
        from .. import homeinfo
        self.toast("Searching…", 1500)
        self.runner.run(lambda: homeinfo.geocode_all(text, self.proxies(), self.verify_tls()), done)

    def _choose_weather_place(self, matches: list):
        """Show the geocoding matches so the user picks the exact place (region + country)."""
        from PySide6.QtWidgets import QInputDialog
        import json
        if len(matches) == 1:
            chosen = matches[0]
        else:
            labels = [m["label"] for m in matches]
            label, ok = QInputDialog.getItem(self, "Set your location", "Pick the right place:", labels, 0, False)
            if not ok:
                return
            chosen = next((m for m in matches if m["label"] == label), matches[0])
        place = {k: chosen[k] for k in ("city", "region", "country", "lat", "lon") if k in chosen}
        self.settings.setValue("home/weather_place", json.dumps(place))
        self.settings.sync()
        self._geo_place = None
        self.toast(f"Weather set to {chosen.get('label') or chosen.get('city', '')}", 4000)
        self._fetch_weather()

    def _clear_weather_place(self):
        self.settings.remove("home/weather_place")
        self.settings.sync()
        self._weather = None
        self._geo_place = None
        self.toast("Detecting your location…", 4000)
        self._start_weather()  # re-detect: OS location if allowed, else IP

    def _weather_ready(self, ok, result):
        import time as _time
        self._wx_fetching = False
        if ok and result and result.get("temp_c") is not None:
            self._weather_at = _time.time()   # the reading is fresh as of now (drives the 15-min refresh)
        if ok and result:
            if not self._is_online:   # we clearly reached the internet: correct a false "offline" state
                self._is_online = True
                banner = getattr(self, "offline_banner", None)
                if banner is not None:
                    banner.set_offline(False)
            if result != getattr(self, "_weather", None):
                prev = getattr(self, "_weather", None) or {}
                self._weather = result
                # the live-weather wallpaper is drawn from the weather code: only a new scene needs a reload
                scene_changed = (self.settings.value("home/bg_mode", "", type=str) == "weather"
                                 and (prev.get("code"), prev.get("is_day")) != (result.get("code"), result.get("is_day")))
                self._refresh_home_pages(full=scene_changed)
            # The reading is only an IP guess and the device location service is off / denied: nudge the user once
            # to turn it on, since that free service is what makes the weather accurate (like a phone's weather app).
            if (result.get("loc_source") == "ip" and not self._weather_place()
                    and self._device_location_blocked() and not getattr(self, "_loc_nudged", False)):
                self._loc_nudged = True
                self.toast("Weather is approximate. Turn on Location Services for Wyrm Browser — click the city on "
                           "the start page, then Open Location Settings — for accurate local weather.", 9000)
