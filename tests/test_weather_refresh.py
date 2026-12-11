"""Start-page weather stays current: stale (15+ min, incl. sleep) or missing readings are re-fetched."""
import time

from wyrm import pages
from wyrm.mainwindow.home import HomeMixin


class _W(HomeMixin):
    ephemeral, tor = False, None

    def __init__(self, at):
        self._weather_at, self.calls = at, 0

    def _wx_enabled(self): return True
    def _start_weather(self): self.calls += 1


def test_stale_or_missing_reading_is_refetched():
    assert (w := _W(time.time() - 16 * 60))._refresh_weather_if_stale() is None
    assert w.calls == 1
    assert (w := _W(0.0))._refresh_weather_if_stale() is None
    assert w.calls == 1


def test_fresh_reading_is_kept():
    w = _W(time.time() - 60)
    w._refresh_weather_if_stale()
    assert w.calls == 0


def test_tooltip_says_actual_temperature_and_time():
    tip = pages._wx_tip({"observed": "2026-12-10T13:45"})
    assert "not 'feels like'" in tip
    assert "13:45" in tip
