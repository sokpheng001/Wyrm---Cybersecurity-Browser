#------------------------------------------------------------------------------
# Wyrm — tests/test_home_wallpaper.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""The Wyrm live wallpaper (hexagon grid + WYRM wordmark in the team colour) and start-page scroll smoothness."""
import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from wyrm import pages  # noqa: E402


def _home(anim):
    return pages.render_home({"bg": {"mode": "animated", "anim": anim}})


def test_wyrm_wallpaper_is_offered_first_with_its_own_thumbnail():
    assert list(pages.ANIM_SCENES)[0] == "wyrm"
    assert pages.ANIM_SCENES["wyrm"] == "Wyrm"
    assert "wyrm" in pages.SCENE_THUMBS
    html = _home("wyrm")
    assert "id='bgcanvas'" in html
    assert "'WYRM'" in html
    assert "--btn" in html   # wordmark, team-colour accent


def test_hacker_scenes_are_offered_with_thumbnails():
    for key in ("matrix", "terminal", "circuit", "network", "glitch"):
        assert key in pages.ANIM_SCENES, key
        assert key in pages.SCENE_THUMBS, key


@pytest.mark.parametrize("scene", ["terminal", "circuit", "glitch"])
def test_new_hacker_scene_generates_a_canvas_loop(scene):
    html = _home(scene)
    assert "id='bgcanvas'" in html
    js = pages._anim_js(scene)
    assert "function frame" in js and js.rstrip().endswith("})();")
    assert "--btn" in js   # team-colour aware


def test_sunny_sky_lifts_the_legibility_scrim_for_brightness():
    # the clear-sky weather wallpaper should read as a bright blue sky at midday, not a dimmed one:
    # the sky scene lifts the dark legibility scrim via a .bg-daylight body class while the sun is up,
    # and only the sky scene does so (every scene clears it on start)
    html = pages.render_home({"bg": {"mode": "weather"}, "weather": {"code": 0, "is_day": True}})
    assert "function skf" in html                       # the dynamic clear-sky scene is what gets drawn
    assert "classList.toggle('bg-daylight'" in html      # daytime lifts the scrim
    assert "body.hasbg.bg-daylight::after" in html       # the lighter scrim rule exists
    # a non-sky live wallpaper must not keep the daylight scrim lifted
    other = _home("aurora")
    assert "classList.remove('bg-daylight','bg-light')" in other
    assert "classList.toggle('bg-daylight'" not in other


@pytest.mark.parametrize("scene", list(pages.ANIM_SCENES))
def test_scene_frame_loop_survives_a_late_canvas_size(scene):
    # Regression: a frame loop that returns WITHOUT rescheduling while the canvas isn't ready yet (W/H still 0,
    # so the offscreen 'base' hasn't been built) dies permanently — when the start page lays out after the script
    # runs, ResizeObserver builds the canvas but nothing restarts the loop. This broke Circuit board and CRT
    # glitch. Every scene must keep polling (requestAnimationFrame) on the not-ready path, never a bare return.
    js = pages._anim_js(scene)
    assert "!run||!base)return" not in js, f"{scene}: frame() dies if base isn't ready — reschedule instead"


def test_wyrm_light_wallpaper_is_offered_with_dark_text_for_a_white_backdrop():
    # the white Wyrm wallpaper lifts the dark scrim (.bg-light) and must flip the start-page text to dark,
    # or white-on-white text would be invisible
    assert "wyrmlight" in pages.ANIM_SCENES
    assert pages.ANIM_SCENES["wyrmlight"] == "Wyrm light"
    assert "wyrmlight" in pages.SCENE_THUMBS
    js = pages._anim_js("wyrmlight")
    assert "bg-light" in js                                  # the scene lifts the dark scrim
    assert "'WYRM'" in js                                    # same wordmark as Wyrm
    html = _home("wyrmlight")
    assert "body.hasbg.bg-light::after" in html              # a light scrim, not the dark one
    assert "body.hasbg.bg-light .wordmark" in html           # dark page text on the white backdrop
    assert ".bg-light .infobar .wx" in html                  # weather chip flipped to dark-on-light too


def test_scrolling_does_not_force_full_repaints():
    html = _home("aurora")
    assert "background-attachment:fixed" not in html            # repaints the whole screen on every scroll step
    assert "will-change:transform" in html                       # fixed layers composited on the GPU
    assert "_scr=Date.now()" in html
    assert "passive:true" in html  # animation holds still while scrolling


PROBE = """<script>setTimeout(function(){var c=document.getElementById('bgcanvas'),x=c.getContext('2d'),lit=0;
if(c.width&&c.height){var d=x.getImageData(0,0,c.width,c.height).data;
for(var i=0;i<d.length;i+=4*97){if(d[i]+d[i+1]+d[i+2]>12)lit++;}}
console.log('WPRESULT '+JSON.stringify({w:c.width,h:c.height,lit:lit}));console.log('WYRM_TEST_DONE');},1800);</script>"""


def test_wyrm_wallpaper_draws_without_errors():
    pytest.importorskip("PySide6.QtWebEngineCore")
    from webharness import run_page
    with tempfile.TemporaryDirectory() as d:
        Path(d, "home.html").write_text(_home("wyrm").replace("</body>", PROBE + "</body>"), encoding="utf-8")
        msgs = run_page(d, "home.html")
    assert not [m for m in msgs if "Uncaught" in m or "Error" in m], msgs
    res = json.loads(next(m for m in msgs if m.startswith("WPRESULT "))[9:])
    if res["w"] and res["h"]:      # headless runs may have no viewport size; when sized, it must actually paint
        assert res["lit"] > 50, res
