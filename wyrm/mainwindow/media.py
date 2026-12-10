#------------------------------------------------------------------------------
# Wyrm — wyrm/mainwindow/media.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Video features: picture-in-picture, page (video) full screen, and YouTube background play.

QtWebEngine has no built-in picture-in-picture. Like Brave, Wyrm opens the video in its own small floating,
always-on-top player that continues from the same second, and pauses the tab's copy, so the tab stays a normal
page you can scroll and browse (look for the next video, read comments). "Back to tab" resumes the tab's video from
where the small player got to. YouTube videos reopen in the player; any other video with a normal web address is
played directly. Videos that can't be reopened (streamed blob:/MSE players) fall back to moving the tab's own live
view into the floating window, with the page locked behind the video. The same "host the view in its own window" approach powers video full screen
(fullScreenRequested), which QtWebEngine otherwise rejects."""
from __future__ import annotations

from PySide6.QtCore import QEvent, QSettings, Qt, QTimer
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineScript
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QPushButton, QSizeGrip, QToolButton, QVBoxLayout,
                               QWidget)

BG_PLAY_KEY = "media/background_play"
PIP_GEOMETRY_KEY = "media/pip_geometry"
_WORLD = QWebEngineScript.ScriptWorldId.ApplicationWorld   # our DOM edits run where the page can't tamper with them

# Brave-style background play: YouTube pauses (or stops loading) when it thinks the page is hidden. Tell it the
# page is always visible and swallow the visibility-change events. Scoped to YouTube hosts only.
BACKGROUND_PLAY_JS = r"""(function(){var h=location.hostname;
if(!/(^|\.)(youtube\.com|youtube-nocookie\.com)$/.test(h))return;
try{var D=Document.prototype,f=function(v){return {get:function(){return v;},configurable:true};};
Object.defineProperty(D,'hidden',f(false));Object.defineProperty(D,'visibilityState',f('visible'));
Object.defineProperty(D,'webkitHidden',f(false));Object.defineProperty(D,'webkitVisibilityState',f('visible'));}catch(e){}
['visibilitychange','webkitvisibilitychange'].forEach(function(t){
window.addEventListener(t,function(e){e.stopImmediatePropagation();},true);});})();"""

# Make the main playing video fill the viewport, and lock the page so it can't be scrolled behind it. Picks the playing video first, then the largest visible one.
# Returns "playing" / "paused", or "none" when the page (main frame) has no video. (A plain string: PySide
# hands JS objects back as an empty string.)
PIP_ON_JS = r"""(function(){var vs=[].slice.call(document.querySelectorAll('video')),best=null,bs=-1;
vs.forEach(function(v){var r=v.getBoundingClientRect(),a=Math.max(0,r.width)*Math.max(0,r.height);
var s=a+(v.paused?0:1e9)+(v.readyState>0?1e8:0);if(s>bs){bs=s;best=v;}});
if(!best)return 'none';
if(!document.getElementById('wyrm-pip-style')){var st=document.createElement('style');st.id='wyrm-pip-style';
st.textContent='html[data-wyrm-pip],html[data-wyrm-pip] body{overflow:hidden!important}'+
'[data-wyrm-pip-anc]{transform:none!important;contain:none!important;filter:none!important;'+
'will-change:auto!important;z-index:2147483647!important;opacity:1!important;clip-path:none!important}'+
'video[data-wyrm-pip]{position:fixed!important;left:0!important;top:0!important;right:auto!important;'+
'bottom:auto!important;width:100vw!important;height:100vh!important;max-width:none!important;'+
'max-height:none!important;margin:0!important;z-index:2147483647!important;background:#000!important;'+
'object-fit:contain!important;transform:none!important;visibility:visible!important;opacity:1!important}';
(document.head||document.documentElement).appendChild(st);}
document.documentElement.setAttribute('data-wyrm-pip','');best.setAttribute('data-wyrm-pip','');
for(var p=best.parentElement;p&&p!==document.documentElement;p=p.parentElement)p.setAttribute('data-wyrm-pip-anc','');
if(!window.__wyrmPipLock){var sx=scrollX,sy=scrollY,stop=function(e){e.preventDefault();e.stopPropagation();},
keys={32:1,33:1,34:1,35:1,36:1,38:1,40:1},key=function(e){if(keys[e.keyCode])stop(e);},
pin=function(){if(scrollX!==sx||scrollY!==sy)scrollTo(sx,sy);};
window.__wyrmPipLock={stop:stop,key:key,pin:pin};
window.addEventListener('wheel',stop,{capture:true,passive:false});
window.addEventListener('touchmove',stop,{capture:true,passive:false});
window.addEventListener('keydown',key,true);window.addEventListener('scroll',pin,true);}
return best.paused?'paused':'playing';})()"""

PIP_OFF_JS = r"""(function(pause){var v=document.querySelector('video[data-wyrm-pip]');
if(v&&pause){try{v.pause();}catch(e){}}
document.querySelectorAll('[data-wyrm-pip],[data-wyrm-pip-anc]').forEach(function(e){
e.removeAttribute('data-wyrm-pip');e.removeAttribute('data-wyrm-pip-anc');});
var L=window.__wyrmPipLock;if(L){window.removeEventListener('wheel',L.stop,true);window.removeEventListener('touchmove',L.stop,true);
window.removeEventListener('keydown',L.key,true);window.removeEventListener('scroll',L.pin,true);delete window.__wyrmPipLock;}
var st=document.getElementById('wyrm-pip-style');if(st)st.remove();return true;})(%s)"""

PLAY_PAUSE_JS = r"""(function(){var v=document.querySelector('video[data-wyrm-pip]');if(!v)return null;
if(v.paused){var p=v.play();if(p&&p.catch)p.catch(function(){});}else v.pause();return v.paused;})()"""

PAUSED_JS = r"""(function(){var v=document.querySelector('video[data-wyrm-pip]');return v?v.paused:null;})()"""


# What's playing: the main video's position, address and state, as a JSON string (PySide returns JS objects as '').
INFO_JS = r"""(function(){var vs=[].slice.call(document.querySelectorAll('video')),best=null,bs=-1;
vs.forEach(function(v){var r=v.getBoundingClientRect(),a=Math.max(0,r.width)*Math.max(0,r.height);
var s=a+(v.paused?0:1e9)+(v.readyState>0?1e8:0);if(s>bs){bs=s;best=v;}});
if(!best)return JSON.stringify(null);
return JSON.stringify({t:best.currentTime||0,src:best.currentSrc||best.src||'',paused:!!best.paused});})()"""

PAUSE_ALL_JS = "document.querySelectorAll('video').forEach(function(v){try{v.pause();}catch(e){}});true"

# Back to tab: continue the tab's main video from the floating player's position (src '' = any video, for YouTube).
RESUME_JS = r"""(function(t,src,play){var vs=[].slice.call(document.querySelectorAll('video')),best=null,bs=-1;
vs.forEach(function(v){var r=v.getBoundingClientRect(),a=Math.max(0,r.width)*Math.max(0,r.height);
var s=a+(v.readyState>0?1e8:0);if(s>bs){bs=s;best=v;}});
if(!best||(src&&best.currentSrc!==src&&best.src!==src))return false;
try{best.currentTime=t;}catch(e){}if(play){var p=best.play();if(p&&p.catch)p.catch(function(){});}return true;})"""

# Back to tab on YouTube: its player keeps the real position, so use its own API (page world: it's the page's object).
YT_RESUME_JS = r"""(function(t,play){var p=document.getElementById('movie_player');
if(!p||!p.seekTo)return false;try{p.seekTo(t,true);if(play)p.playVideo();else p.pauseVideo();}catch(e){return false;}
return true;})"""

TIME_JS = r"""(function(){var v=document.querySelector('video[data-wyrm-pip]')||document.querySelector('video');
return v?JSON.stringify({t:v.currentTime||0,paused:!!v.paused}):JSON.stringify(null);})()"""


def youtube_id(url) -> str:
    """The video id of a YouTube watch / shorts / youtu.be / embed address, else ''."""
    from PySide6.QtCore import QUrl, QUrlQuery
    u = url if isinstance(url, QUrl) else QUrl(str(url))
    host, path = u.host().lower(), u.path()
    if host == "youtu.be":
        return path.strip("/").split("/")[0]
    if not (host == "youtube.com" or host.endswith(".youtube.com") or host.endswith("youtube-nocookie.com")):
        return ""
    if path == "/watch":
        return QUrlQuery(u).queryItemValue("v")
    for pre in ("/shorts/", "/embed/", "/live/"):
        if path.startswith(pre):
            return path[len(pre):].split("/")[0]
    return ""


def pip_source(page_url, info) -> tuple:
    """How to reopen the tab's video in its own player: ("youtube", url) / ("video", src) / ("", "") when it can't
    be reopened (no video, or a streamed blob:/MediaSource video on a non-YouTube site)."""
    from PySide6.QtCore import QUrl
    if not info:
        return "", ""
    vid = youtube_id(page_url)
    if vid:
        t = int(max(0.0, float(info.get("t") or 0)))
        return "youtube", QUrl(f"https://www.youtube.com/watch?v={vid}&t={t}s")
    src = info.get("src") or ""
    if src and not src.startswith(("blob:", "mediastream:")):
        return "video", src
    return "", ""


def player_html(src: str, t: float, title: str) -> str:
    """A bare page that plays one video from `t` seconds (for videos with a plain web address)."""
    from html import escape
    return ("<!doctype html><html><head><meta charset='utf-8'><title>" + escape(title or "Video") + "</title>"
            "<style>html,body{margin:0;height:100%;background:#000;overflow:hidden}"
            "video{width:100vw;height:100vh;object-fit:contain;background:#000}</style></head><body>"
            f"<video id=v src='{escape(src, quote=True)}' autoplay playsinline></video><script>"
            f"var v=document.getElementById('v'),T={float(t):.3f};"
            "v.addEventListener('loadedmetadata',function(){try{v.currentTime=T;}catch(e){}},{once:true});"
            "</script></body></html>")


def background_play_on(settings: QSettings) -> bool:
    return settings.value(BG_PLAY_KEY, True, type=bool)


def install_background_play(profile, enabled: bool) -> None:
    """Add or remove the YouTube background-play script on one QtWebEngine profile (takes effect on next load)."""
    scripts = profile.scripts()
    for sc in scripts.find("wyrm-bgplay"):
        scripts.remove(sc)
    if enabled:
        sc = QWebEngineScript()
        sc.setName("wyrm-bgplay")
        sc.setSourceCode(BACKGROUND_PLAY_JS)
        sc.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
        sc.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)   # must patch the page's own Document
        sc.setRunsOnSubFrames(True)   # embedded YouTube players too
        scripts.insert(sc)


class MediaWindow(QWidget):
    """A borderless top-level window that hosts a tab's view: a floating picture-in-picture player
    (mode "pip") or the video full screen (mode "full")."""

    def __init__(self, win, view, mode: str):
        flags = Qt.WindowType.Window | Qt.WindowType.FramelessWindowHint
        if mode == "pip":
            flags |= Qt.WindowType.WindowStaysOnTopHint
        super().__init__(None, flags)
        self.win, self.view, self.mode = win, view, mode
        self.setObjectName("WyrmMediaWindow")
        self.setWindowTitle(view.title() or "Picture in picture")
        self.setStyleSheet(
            "#WyrmMediaWindow{background:#000}"
            "#PipBar{background:#141414}"
            "#PipBar QLabel{color:#d0d0d0;font-size:12px}"
            "#PipBar QToolButton{color:#f2f2f2;background:transparent;border:none;padding:2px 8px;font-size:13px}"
            "#PipBar QToolButton:hover{background:#2c2c2c;border-radius:4px}"
            "#FsHint{color:#fff;background:rgba(20,20,20,0.85);border-radius:8px;padding:10px 18px;font-size:14px}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.play_btn = None
        if mode == "pip":
            bar = QWidget(objectName="PipBar")
            bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
            bar.setFixedHeight(30)
            bar.setCursor(Qt.CursorShape.OpenHandCursor)
            bar.mousePressEvent = self._start_move
            h = QHBoxLayout(bar)
            h.setContentsMargins(6, 0, 4, 0)
            h.setSpacing(2)
            self.play_btn = QToolButton(text="⏸")
            self.play_btn.setToolTip("Play / pause (Space)")
            self.play_btn.clicked.connect(self._play_pause)
            self.title = QLabel(view.title() or "")
            self.title.setMinimumWidth(10)
            back = QToolButton(text="↩ Back to tab")
            back.setToolTip("Put the video back in its tab and keep playing")
            back.clicked.connect(lambda: win.exit_pip(view, back_to_tab=True))
            close = QToolButton(text="✕")
            close.setToolTip("Close picture-in-picture (pauses the video)")
            close.clicked.connect(lambda: win.exit_pip(view, pause=True))
            for b in (self.play_btn, back, close):
                b.setCursor(Qt.CursorShape.PointingHandCursor)
            h.addWidget(self.play_btn)
            h.addWidget(self.title, 1)
            h.addWidget(back)
            h.addWidget(close)
            lay.addWidget(bar)
            view.titleChanged.connect(self._retitle)
            QShortcut(QKeySequence("Space"), self, activated=self._play_pause)
            QShortcut(QKeySequence("Escape"), self, activated=lambda: win.exit_pip(view, back_to_tab=True))
        lay.addWidget(view, 1)
        view.show()
        if mode == "pip":
            grip = QSizeGrip(self)
            grip.setFixedSize(16, 16)
            grip.setStyleSheet("background:transparent")
            self._grip = grip
        else:
            QShortcut(QKeySequence("Escape"), self,
                      activated=lambda: view.page().triggerAction(QWebEnginePage.WebAction.ExitFullScreen))
            host = view.url().host() or "This page"
            # anti-spoofing: always say who went full screen and how to leave (like every major browser)
            self._hint = QLabel(f"{host} is now full screen — press Esc to exit", self, objectName="FsHint")
            self._hint.adjustSize()
            QTimer.singleShot(3500, self._hint.hide)

    def lock_scroll(self, on: bool = True):
        """While the floating player shows just the video, eat wheel scrolls aimed at the page, so the page
        behind the video can't be scrolled. QtWebEngine renders through a child widget of the view, so filter
        the view and its children (and any child it creates later, e.g. after a renderer swap)."""
        if on == getattr(self, "_locked", False):
            return
        self._locked = on
        for w in [self.view, *self.view.findChildren(QWidget)]:
            if on:
                w.installEventFilter(self)
            else:
                w.removeEventFilter(self)

    def eventFilter(self, obj, e):
        t = e.type()
        if t == QEvent.Type.Wheel and getattr(self, "_locked", False):
            return True
        if t == QEvent.Type.ChildAdded and obj is self.view and getattr(self, "_locked", False):
            child = e.child()
            if isinstance(child, QWidget):
                child.installEventFilter(self)
        return False

    def _retitle(self, t):
        self.title.setText(t)
        self.setWindowTitle(t)

    def _start_move(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self.windowHandle() is not None:
            self.windowHandle().startSystemMove()

    def _play_pause(self):
        self.view.page().runJavaScript(PLAY_PAUSE_JS, _WORLD, self.set_paused)

    def set_paused(self, paused):
        if self.play_btn is not None and isinstance(paused, bool):
            self.play_btn.setText("▶" if paused else "⏸")

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if getattr(self, "_grip", None) is not None:
            self._grip.move(self.width() - 16, self.height() - 16)
            self._grip.raise_()
        if getattr(self, "_hint", None) is not None:
            self._hint.move((self.width() - self._hint.width()) // 2, 40)
            self._hint.raise_()

    def closeEvent(self, e):
        # closed from outside (e.g. the OS): hand the view back to its tab rather than lose it
        if getattr(self.view, "_media_host", None) is self:
            e.ignore()
            if self.mode == "pip":
                self.win.exit_pip(self.view, pause=True)
            else:
                self.view.page().triggerAction(QWebEnginePage.WebAction.ExitFullScreen)
                self.win._unhost_view(self.view)
            return
        super().closeEvent(e)


class MediaMixin:
    """Picture-in-picture, video full screen and background play for MainWindow."""

    # ------------------------------------------------------------ background play
    def _apply_background_play(self):
        from PySide6.QtWidgets import QApplication
        on = background_play_on(self.settings)
        profs = set(getattr(QApplication.instance(), "_wyrm_profiles", {}).values())
        profs.update(getattr(self, "profiles", {}).values())
        for prof in profs:
            install_background_play(prof, on)

    # ------------------------------------------------------------ hosting a view in its own window
    def _stack_widget(self, view):
        """What the tab stack shows for `view`: the view itself, or a placeholder while it plays elsewhere."""
        return getattr(view, "_media_ph", None) or view

    def _host_view(self, view, mode: str) -> MediaWindow:
        self.stack.removeWidget(view)
        ph = QWidget()
        ph.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        v = QVBoxLayout(ph)
        v.addStretch(1)
        msg = QLabel("This tab is playing in picture-in-picture." if mode == "pip"
                     else "This tab is full screen.", alignment=Qt.AlignmentFlag.AlignCenter)
        msg.setStyleSheet("font-size:15px")
        v.addWidget(msg)
        if mode == "pip":
            back = QPushButton("Back to tab")
            back.clicked.connect(lambda: self.exit_pip(view, back_to_tab=True))
            v.addWidget(back, 0, Qt.AlignmentFlag.AlignHCenter)
        v.addStretch(1)
        view._media_ph = ph
        self.stack.addWidget(ph)
        if view is self.current_view():
            self.stack.setCurrentWidget(ph)
        host = MediaWindow(self, view, mode)
        view._media_host = host
        return host

    def _unhost_view(self, view):
        host = getattr(view, "_media_host", None)
        if host is None:
            return
        view._media_host = None
        if host.mode == "pip":
            try:
                view.titleChanged.disconnect(host._retitle)
            except (RuntimeError, TypeError):
                pass
            self.settings.setValue(PIP_GEOMETRY_KEY, host.saveGeometry())
        self.stack.addWidget(view)        # reparents the live view back into the tab stack
        ph = getattr(view, "_media_ph", None)
        view._media_ph = None
        if view is self.current_view():
            self.stack.setCurrentWidget(view)
        if ph is not None:
            self.stack.removeWidget(ph)
            ph.deleteLater()
        if getattr(host, "_locked", False):
            host.lock_scroll(False)
        host.hide()
        host.deleteLater()
        self._update_pip_button()

    # ------------------------------------------------------------ picture-in-picture
    def _pip_host(self, view):
        """The floating player for this tab, whichever way it was made (own player, or the tab's moved view)."""
        if view is None:
            return None
        h = getattr(view, "_pip_detached", None)
        if h is not None:
            return h
        h = getattr(view, "_media_host", None)
        return h if h is not None and h.mode == "pip" and getattr(view, "_pip_source", None) is None else None

    def toggle_pip(self, view=None):
        view = view or self.current_view()
        if view is None:
            return
        if self._pip_host(view) is not None:
            self.exit_pip(view, back_to_tab=True)
            return
        self.enter_pip(view)

    def _pip_view(self):
        for i in range(self.tabbar.count()):
            v = self.tabbar.tabData(i)
            if self._pip_host(v) is not None:
                return v
        return None

    def _place_pip(self, host):
        geo = self.settings.value(PIP_GEOMETRY_KEY)
        if not (geo and host.restoreGeometry(geo)):
            scr = (self.screen() or QGuiApplication.primaryScreen()).availableGeometry()
            w, h = 480, 300
            host.setGeometry(scr.right() - w - 24, scr.bottom() - h - 24, w, h)
        host.show()
        host.raise_()

    def enter_pip(self, view):
        other = self._pip_view()
        if other is view:
            return
        if other is not None:              # one floating player at a time
            self.exit_pip(other)
        if getattr(view, "_media_host", None) is not None:   # leaving page full screen first
            view.page().triggerAction(QWebEnginePage.WebAction.ExitFullScreen)
            self._unhost_view(view)
        view._pip_pending = True

        def got(raw):
            import json
            if not getattr(view, "_pip_pending", False):
                return
            view._pip_pending = False
            try:
                info = json.loads(raw) if isinstance(raw, str) and raw else None
            except ValueError:
                info = None
            kind, where = pip_source(view.url(), info)
            if kind:
                self._enter_pip_player(view, kind, where, info)
            else:
                self._enter_pip_moved(view)
        view.page().runJavaScript(INFO_JS, _WORLD, got)

    def _enter_pip_player(self, view, kind, where, info):
        """Brave-style: the video plays in its own small player and the tab stays a normal, scrollable page."""
        from PySide6.QtWebEngineCore import QWebEngineSettings
        from PySide6.QtWebEngineWidgets import QWebEngineView
        pv = QWebEngineView()
        page = QWebEnginePage(view.page().profile(), pv)   # same profile: your sign-in, shields, background play
        page.settings().setAttribute(QWebEngineSettings.WebAttribute.PlaybackRequiresUserGesture, False)
        pv.setPage(page)
        pv._pip_source = view
        host = MediaWindow(self, pv, "pip")
        host.setWindowTitle(view.title() or "Picture in picture")
        host.title.setText(view.title() or "")
        pv._media_host = host
        view._pip_detached = host
        host._pip_kind, host._pip_src = kind, (where if kind == "video" else "")
        host._pip_vid = youtube_id(view.url())
        # If the user starts a DIFFERENT video in the tab while PiP is up, close PiP so only one video plays
        # (otherwise the tab's new video and the floating player both decode + play audio — the "two videos" bug,
        # and a big part of the slowdown). Brave-style hand-off: the tab's new video simply takes over.
        view._pip_nav_conn = lambda u, v=view: self._on_pip_tab_navigated(v, u)
        view.urlChanged.connect(view._pip_nav_conn)
        view.page().runJavaScript(PAUSE_ALL_JS, _WORLD)    # the tab's copy pauses; the page stays browsable
        self._place_pip(host)
        self._update_pip_button()
        if kind == "youtube":
            pv.load(where)
        else:
            pv.setHtml(player_html(where, float(info.get("t") or 0), view.title()), view.url())
        tries = {"n": 0}

        def fit():
            if view._pip_detached is not host:
                return
            tries["n"] += 1

            def placed(res):
                if view._pip_detached is not host:
                    return
                if res in ("playing", "paused"):
                    host.set_paused(res == "paused")
                    host.lock_scroll(True)
                    QTimer.singleShot(1500, lambda: view._pip_detached is host and
                                      pv.page().runJavaScript(PAUSED_JS, _WORLD, host.set_paused))
                elif tries["n"] < 40:
                    QTimer.singleShot(500, fit)
            pv.page().runJavaScript(PIP_ON_JS, _WORLD, placed)
        pv.loadFinished.connect(lambda _ok: QTimer.singleShot(300, fit))

    def _on_pip_tab_navigated(self, view, url):
        """The tab that owns a floating PiP player navigated. If it's a genuinely different video/page, close PiP
        so the tab's new video doesn't play on top of the floating one (the 'two videos at once' bug + a big
        slowdown). YouTube just appending &t=/&list= to the SAME video is ignored."""
        host = getattr(view, "_pip_detached", None)
        if host is None:
            return
        if getattr(host, "_pip_kind", "") == "youtube" and host._pip_vid and youtube_id(url) == host._pip_vid:
            return
        self.exit_pip(view, pause=True)

    def _enter_pip_moved(self, view):
        """Fallback for videos that can't be reopened: move the tab's own live view into the floating window."""
        host = self._host_view(view, "pip")
        self._place_pip(host)
        self._update_pip_button()

        def placed(res):
            if getattr(view, "_media_host", None) is not host:
                return
            if res in ("playing", "paused"):
                host.set_paused(res == "paused")
                host.lock_scroll(True)
            else:   # no <video> in the page itself (e.g. an embedded player): float the whole page instead
                host.play_btn.hide()
                self.toast("No video found on this page — showing the whole page in picture-in-picture.")
        view.page().runJavaScript(PIP_ON_JS, _WORLD, placed)

    def exit_pip(self, view, pause: bool = False, back_to_tab: bool = False):
        src = getattr(view, "_pip_source", None)     # called from the floating player itself
        if src is not None:
            view = src
        view._pip_pending = False
        det = getattr(view, "_pip_detached", None)
        if det is not None:
            self._close_pip_player(view, det, resume=back_to_tab and not pause)
        else:
            host = getattr(view, "_media_host", None)
            if host is None or host.mode != "pip":
                return
            view.page().triggerAction(QWebEnginePage.WebAction.ExitFullScreen)   # in case the page went full screen
            view.page().runJavaScript(PIP_OFF_JS % ("true" if pause else "false"), _WORLD)
            self._unhost_view(view)
        if back_to_tab:
            i = self._index_of(view)
            if i >= 0:
                self.tabbar.setCurrentIndex(i)
            if self.isMinimized():
                self.showNormal()
            self.raise_()
            self.activateWindow()

    def _close_pip_player(self, view, host, resume: bool):
        import json
        view._pip_detached = None
        conn = getattr(view, "_pip_nav_conn", None)   # stop watching the tab for a new video
        if conn is not None:
            try:
                view.urlChanged.disconnect(conn)
            except (RuntimeError, TypeError):
                pass
            view._pip_nav_conn = None
        pv = host.view
        pv._media_host = None
        self.settings.setValue(PIP_GEOMETRY_KEY, host.saveGeometry())
        if getattr(host, "_locked", False):
            host.lock_scroll(False)
        host.hide()
        pv.page().setAudioMuted(True)        # silent at once, even before the page answers
        self._update_pip_button()
        same = host._pip_kind == "video" or (host._pip_vid and youtube_id(view.url()) == host._pip_vid)

        fin = {"done": False}

        def done(raw):
            if fin["done"]:
                return
            fin["done"] = True
            try:
                st = json.loads(raw) if isinstance(raw, str) and raw else None
            except ValueError:
                st = None
            if resume and same and st:
                t, play = float(st.get("t") or 0), "false" if st.get("paused") else "true"
                js = RESUME_JS + "(%f,%s,%s)" % (t, json.dumps(host._pip_src), play)
                if host._pip_kind == "youtube":
                    yt = YT_RESUME_JS + "(%f,%s)" % (t, play)
                    view.page().runJavaScript(yt, QWebEngineScript.ScriptWorldId.MainWorld,
                                              lambda ok: ok or view.page().runJavaScript(js, _WORLD))
                else:
                    view.page().runJavaScript(js, _WORLD)
            pv.page().triggerAction(QWebEnginePage.WebAction.Stop)
            host.deleteLater()
        pv.page().runJavaScript(TIME_JS, _WORLD, done)
        QTimer.singleShot(2000, lambda: done(None))   # never leave a hidden player behind if the page doesn't answer

    def _close_media_windows(self):
        """Put every popped-out view back (closing a tab or the window must never orphan a player)."""
        for i in range(self.tabbar.count()):
            v = self.tabbar.tabData(i)
            if getattr(v, "_pip_detached", None) is not None:
                self.exit_pip(v, pause=True)
            elif getattr(v, "_media_host", None) is not None:
                if v._media_host.mode == "pip":
                    self.exit_pip(v, pause=True)
                else:
                    self._unhost_view(v)

    # ------------------------------------------------------------ page (video) full screen
    def _on_fullscreen_request(self, view, req):
        req.accept()
        host = getattr(view, "_media_host", None)
        if req.toggleOn():
            if host is not None:      # already floating / full screen: the video simply fills that window
                return
            host = self._host_view(view, "full")
            host.setGeometry((self.screen() or QGuiApplication.primaryScreen()).geometry())
            host.showFullScreen()
            host.raise_()
            host.activateWindow()
        elif host is not None and host.mode == "full":
            self._unhost_view(view)
            self.raise_()
            self.activateWindow()

    def _release_media(self, view):
        """Before a tab is closed or moved: bring its view home from any floating / full-screen window."""
        view._pip_pending = False
        if getattr(view, "_pip_detached", None) is not None:
            self.exit_pip(view, pause=True)
            return
        host = getattr(view, "_media_host", None)
        if host is None:
            return
        if host.mode == "pip":
            self.exit_pip(view, pause=True)
        else:
            view.page().triggerAction(QWebEnginePage.WebAction.ExitFullScreen)
            self._unhost_view(view)

    # ------------------------------------------------------------ toolbar button
    def _on_audible(self, view, audible: bool):
        if audible:   # remember this page has played media, so the button stays while it's paused
            view._media_seen = view.url().host()
        if view is self.current_view():
            self._update_pip_button()

    def _update_pip_button(self):
        """Show the toolbar's Picture-in-picture button while the current tab plays (or has played) media on this
        site, or is floating in picture in picture (so you can bring it back)."""
        b = getattr(self, "b_pip", None)
        if b is None:
            return
        v = self.current_view()
        in_pip = self._pip_host(v) is not None
        media = v is not None and (v.page().recentlyAudible()
                                   or getattr(v, "_media_seen", None) == v.url().host())
        b.setVisible(bool(in_pip or media))
        b.setToolTip("Exit picture in picture (Ctrl+Alt+P)" if in_pip else "Picture in picture (Ctrl+Alt+P)")
