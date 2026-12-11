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
