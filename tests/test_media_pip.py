"""Picture-in-picture, video full screen and YouTube background play (wyrm/mainwindow/media.py)."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEventLoop, QSettings, Qt, QTimer, QUrl
from PySide6.QtWebEngineCore import QWebEngineProfile
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QApplication, QStackedWidget, QTabBar

from wyrm.mainwindow import media

app = QApplication.instance() or QApplication([])


def _wait(ms):
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()


def _js(view, code, world=media._WORLD):
    out = {}
    loop = QEventLoop()
    view.page().runJavaScript(code, world, lambda r: (out.setdefault("r", r), loop.quit()))
    QTimer.singleShot(5000, loop.quit)
    loop.exec()
    return out.get("r")


class FakeWin(media.MediaMixin):
    def __init__(self, tmp):
        self.settings = QSettings(str(tmp / "s.ini"), QSettings.Format.IniFormat)
        self.stack = QStackedWidget()
        self.tabbar = QTabBar()
        self.toasts = []

    def toast(self, msg, ms=0):
        self.toasts.append(msg)

    def current_view(self):
        i = self.tabbar.currentIndex()
        return self.tabbar.tabData(i) if i >= 0 else None

    def _index_of(self, view):
        return next((i for i in range(self.tabbar.count()) if self.tabbar.tabData(i) is view), -1)

    # QWidget bits MediaMixin calls on the main window
    def screen(self):
        return None

    def isMinimized(self):
        return False

    def raise_(self):
        pass

    def activateWindow(self):
        pass


def _setup(tmp_path, html):
    win = FakeWin(tmp_path)
    view = QWebEngineView()
    win.stack.addWidget(view)
    i = win.tabbar.addTab("t")
    win.tabbar.setTabData(i, view)
    win.stack.setCurrentWidget(view)
    loop = QEventLoop()
    view.loadFinished.connect(lambda _ok: loop.quit())
    view.setHtml(html)
    QTimer.singleShot(8000, loop.quit)
    loop.exec()
    return win, view


VIDEO_PAGE = ("<html><body><div id=wrap style='transform:scale(1)'>"
              "<video id=v width=320 height=180></video></div><p>text</p></body></html>")


def test_enter_and_exit_pip_moves_the_live_view_and_back(tmp_path):
    # a video that can't be reopened on its own (no plain address): fall back to moving the tab's view
    win, view = _setup(tmp_path, VIDEO_PAGE)
    win.enter_pip(view)
    _wait(300)
    host = view._media_host
    assert isinstance(host, media.MediaWindow)
    assert host.mode == "pip"
    assert view.window() is host                            # the tab's own view now lives in the floating window
    assert win.stack.currentWidget() is view._media_ph      # the tab shows a placeholder meanwhile
    assert win._pip_view() is view
    _wait(300)
    assert _js(view, "document.querySelector('video[data-wyrm-pip]')?.id") == "v"
    assert host.play_btn.isVisibleTo(host)
    assert host.play_btn.text() == "▶"   # found the (paused) video
    assert not win.toasts
    assert _js(view, "getComputedStyle(document.getElementById('v')).position") == "fixed"
    win.exit_pip(view, back_to_tab=True)
    assert getattr(view, "_media_host", None) is None
    assert win.stack.currentWidget() is view                # back in its tab
    _wait(300)
    assert _js(view, "document.querySelectorAll('[data-wyrm-pip],[data-wyrm-pip-anc]').length") == 0
    assert _js(view, "!!document.getElementById('wyrm-pip-style')") is False
    assert win.settings.value(media.PIP_GEOMETRY_KEY) is not None   # remembers where you put the player


def test_toggle_and_release(tmp_path):
    win, view = _setup(tmp_path, VIDEO_PAGE)
    win.toggle_pip(view)
    _wait(300)
    assert view._media_host is not None
    win.toggle_pip(view)                                    # second toggle puts it back
    assert getattr(view, "_media_host", None) is None
    win.toggle_pip(view)
    _wait(300)
    win._release_media(view)                                # closing the tab brings it home first
    assert getattr(view, "_media_host", None) is None
    assert win.stack.indexOf(view) >= 0


def test_page_without_video_floats_whole_page(tmp_path):
    win, view = _setup(tmp_path, "<html><body>no video here</body></html>")
    win.enter_pip(view)
    _wait(400)
    assert view._media_host is not None
    assert any("No video" in t for t in win.toasts)
    win.exit_pip(view)


class _Req:
    def __init__(self, on):
        self.on, self.accepted = on, False

    def toggleOn(self):
        return self.on

    def accept(self):
        self.accepted = True


def test_page_full_screen_request_is_accepted_and_hosted(tmp_path):
    win, view = _setup(tmp_path, VIDEO_PAGE)
    r = _Req(True)
    win._on_fullscreen_request(view, r)
    assert r.accepted
    assert view._media_host.mode == "full"
    r2 = _Req(False)
    win._on_fullscreen_request(view, r2)
    assert r2.accepted
    assert getattr(view, "_media_host", None) is None
    assert win.stack.currentWidget() is view


def test_background_play_script_installs_and_removes(tmp_path):
    prof = QWebEngineProfile()
    media.install_background_play(prof, True)
    assert len(prof.scripts().find("wyrm-bgplay")) == 1
    media.install_background_play(prof, True)               # idempotent
    assert len(prof.scripts().find("wyrm-bgplay")) == 1
    media.install_background_play(prof, False)
    assert prof.scripts().find("wyrm-bgplay") == []


def test_background_play_default_on(tmp_path):
    s = QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat)
    assert media.background_play_on(s) is True
    s.setValue(media.BG_PLAY_KEY, False)
    assert media.background_play_on(s) is False


@pytest.mark.parametrize("host,patched", [("www.youtube.com", True), ("music.youtube.com", True),
                                          ("example.com", False), ("notyoutube.com", False)])
def test_background_play_only_patches_youtube(host, patched):
    js = media.BACKGROUND_PLAY_JS
    assert "(^|\\.)(youtube\\.com|youtube-nocookie\\.com)$" in js
    import re
    assert bool(re.search(r"(^|\.)(youtube\.com|youtube-nocookie\.com)$", host)) is patched


def _hidden_state(prof, base):
    from PySide6.QtCore import QUrl
    from PySide6.QtWebEngineCore import QWebEnginePage
    page = QWebEnginePage(prof)
    view = QWebEngineView()
    view.setPage(page)                 # never shown: Chromium treats the page as hidden (a background tab)
    loop = QEventLoop()
    page.loadFinished.connect(lambda _ok: loop.quit())
    page.setHtml("<html><body>x</body></html>", QUrl(base))
    QTimer.singleShot(8000, loop.quit)
    loop.exec()
    return _js(view, "document.hidden+'/'+document.visibilityState", 0)


def test_background_play_keeps_youtube_visible_when_hidden():
    prof = QWebEngineProfile()
    media.install_background_play(prof, True)
    assert _hidden_state(prof, "https://www.youtube.com/") == "false/visible"
    assert _hidden_state(prof, "https://example.com/") == "true/hidden"   # other sites untouched


def test_toolbar_button_appears_when_media_plays(tmp_path):
    from PySide6.QtWidgets import QToolButton
    win, view = _setup(tmp_path, VIDEO_PAGE)
    win.b_pip = QToolButton()
    win.b_pip.hide()
    win._update_pip_button()
    assert win.b_pip.isHidden()                       # nothing played yet: no button
    win._on_audible(view, True)                       # the page starts playing sound
    assert not win.b_pip.isHidden()
    assert "Picture in picture" in win.b_pip.toolTip()
    win._on_audible(view, False)                      # paused: stays, so you can still pop it out
    assert not win.b_pip.isHidden()
    win.enter_pip(view)
    _wait(300)
    assert win.b_pip.toolTip().startswith("Exit picture in picture")
    win.exit_pip(view)
    assert win.b_pip.toolTip().startswith("Picture in picture")
    view._media_seen = "another-site.example"         # navigated away to a different site
    win._update_pip_button()
    assert win.b_pip.isHidden()


TALL_PAGE = ("<html><body style='margin:0'><video id=v width=320 height=180></video>"
             "<div style='height:5000px'>long page</div></body></html>")


def test_page_behind_the_floating_video_cannot_scroll(tmp_path):
    from PySide6.QtCore import QPoint, QPointF
    from PySide6.QtGui import QWheelEvent
    win, view = _setup(tmp_path, TALL_PAGE)
    win.enter_pip(view)
    _wait(300)
    host = view._media_host
    _wait(300)
    assert host._locked                                         # video found: the page is locked
    # page-side lock: wheel is cancelled, and a programmatic scroll snaps back
    assert _js(view, "(function(){var e=new WheelEvent('wheel',{deltaY:400,cancelable:true});"
                     "document.body.dispatchEvent(e);return e.defaultPrevented;})()") is True
    _js(view, "scrollTo(0,800)")
    _wait(100)
    assert _js(view, "scrollY") == 0
    # Qt-side lock: wheel events aimed at the floating view (or its render child) are swallowed
    target = view.focusProxy() or view
    ev = QWheelEvent(QPointF(10, 10), QPointF(10, 10), QPoint(0, 0), QPoint(0, -120), Qt.MouseButton.NoButton,
                     Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
    assert host.eventFilter(target, ev) is True
    win.exit_pip(view, back_to_tab=True)
    assert not host._locked
    _wait(300)
    assert _js(view, "!!window.__wyrmPipLock") is False         # scrolling works again back in the tab
    _js(view, "scrollTo(0,800)")
    _wait(100)
    assert _js(view, "scrollY") == 800


# ---- Brave-style: the video plays in its own player; the tab stays a normal page you can scroll and browse

SRC_PAGE = ("<html><head><title>Clip</title></head><body style='margin:0'>"
            "<video id=v src='data:video/mp4;base64,AAAA' width=320 height=180></video>"
            "<div style='height:5000px'>more videos below</div></body></html>")


def test_video_with_an_address_plays_in_its_own_player_and_the_tab_stays_browsable(tmp_path):
    win, view = _setup(tmp_path, SRC_PAGE)
    win.enter_pip(view)
    _wait(600)
    host = view._pip_detached
    assert isinstance(host, media.MediaWindow)
    assert host.view is not view     # a separate small player
    assert getattr(view, "_media_host", None) is None
    assert win.stack.currentWidget() is view
    assert view.window() is not host   # the tab keeps its page
    assert win._pip_view() is view
    assert win._pip_host(view) is host
    _js(view, "scrollTo(0,800)")                                             # and can be scrolled
    _wait(100)
    assert _js(view, "scrollY") == 800
    assert _js(host.view, "document.querySelector('video').getAttribute('src')") == "data:video/mp4;base64,AAAA"
    assert host.view.page().profile() is view.page().profile()               # same sign-in / shields
    win.toggle_pip(view)                                                     # Back to tab closes the player
    assert getattr(view, "_pip_detached", None) is None
    assert not host.isVisible()
    assert host.view.page().isAudioMuted()                                   # silent at once
    assert win.stack.currentWidget() is view


def test_player_buttons_act_on_the_tab(tmp_path):
    win, view = _setup(tmp_path, SRC_PAGE)
    win.enter_pip(view)
    _wait(600)
    host = view._pip_detached
    win.exit_pip(host.view, pause=True)            # the ✕ on the player passes its own view
    assert getattr(view, "_pip_detached", None) is None
    win.enter_pip(view)
    _wait(600)
    win._release_media(view)                       # closing the tab closes its player too
    assert getattr(view, "_pip_detached", None) is None


@pytest.mark.parametrize("url,vid", [
    ("https://www.youtube.com/watch?v=YQHsXMglC9A&list=x", "YQHsXMglC9A"),
    ("https://m.youtube.com/watch?v=abc", "abc"),
    ("https://www.youtube.com/shorts/Short1", "Short1"),
    ("https://youtu.be/Be1?t=3", "Be1"),
    ("https://www.youtube-nocookie.com/embed/Emb", "Emb"),
    ("https://www.youtube.com/", ""),
    ("https://notyoutube.com/watch?v=x", ""),
])
def test_youtube_id(url, vid):
    assert media.youtube_id(url) == vid


def test_pip_source_choice():
    kind, url = media.pip_source(QUrl("https://www.youtube.com/watch?v=YQHsXMglC9A"),
                                 {"t": 83.7, "src": "blob:https://www.youtube.com/1", "paused": False})
    assert kind == "youtube"
    assert url.toString() == "https://www.youtube.com/watch?v=YQHsXMglC9A&t=83s"
    assert media.pip_source(QUrl("https://x.test/p"), {"t": 1, "src": "https://cdn.x.test/a.mp4"}) == \
        ("video", "https://cdn.x.test/a.mp4")
    assert media.pip_source(QUrl("https://x.test/p"), {"t": 1, "src": "blob:https://x.test/1"}) == ("", "")
    assert media.pip_source(QUrl("https://x.test/p"), None) == ("", "")
    html = media.player_html("https://cdn.x.test/a'b.mp4", 12.5, "T<1>")
    assert "src='https://cdn.x.test/a&#x27;b.mp4'" in html
    assert "T=12.500" in html
    assert "T&lt;1&gt;" in html
