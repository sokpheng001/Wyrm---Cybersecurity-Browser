"""Start-page weather accuracy: measured station temperatures, honest location labels, and the macOS location
permission request (without it Qt 6.6+ refuses OS location and we fell back to the IP's city — often Seoul)."""
import time

import pytest

from wyrm import homeinfo, pages


class _Resp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status
        self.content = b"x" if data is not None else b""

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(str(self.status_code))

    def json(self):
        return self._data


NOW = 1_800_000_000.0
BUSAN = (35.13, 129.10)


def _metar(icao, name, lat, lon, temp, age_min):
    return {"icaoId": icao, "name": name, "lat": lat, "lon": lon, "temp": temp, "obsTime": NOW - age_min * 60}


def _patch(monkeypatch, rows):
    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: _Resp(rows))


def test_picks_nearest_fresh_station(monkeypatch):
    _patch(monkeypatch, [
        _metar("RKPK", "Busan/Gimhae Intl, 26, KR", 35.18, 128.94, 9, 20),     # ~15 km
        _metar("RKPK", "Busan/Gimhae Intl, 26, KR", 35.18, 128.94, 8, 80),     # older report, same station
        _metar("RKTH", "Far away", 36.0, 129.4, 2, 10),                        # ~100 km: ignored
    ])
    o = homeinfo.nearest_observation(*BUSAN, now=NOW)
    assert o["icao"] == "RKPK"
    assert o["temp_c"] == 9
    assert o["station"] == "Busan/Gimhae Intl"
    assert 10 < o["km"] < 20


def test_stale_or_far_reports_are_ignored(monkeypatch):
    _patch(monkeypatch, [_metar("RKPK", "Gimhae", 35.18, 128.94, 9, 200),
                         _metar("RKTH", "Far", 36.0, 129.4, 2, 10)])
    assert homeinfo.nearest_observation(*BUSAN, now=NOW) is None


def test_no_content_or_errors_mean_no_observation(monkeypatch):
    _patch(monkeypatch, None)
    assert homeinfo.nearest_observation(*BUSAN, now=NOW) is None
    import requests

    def boom(*a, **k):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(requests, "get", boom)
    assert homeinfo.nearest_observation(*BUSAN, now=NOW) is None


def test_fetch_prefers_measured_temperature(monkeypatch):
    import requests

    def get(url, **k):
        if "open-meteo" in url:
            return _Resp({"current": {"temperature_2m": 3.2, "weather_code": 3, "is_day": 1, "time": "x"},
                          "utc_offset_seconds": 9 * 3600})
        return _Resp([_metar("RKPK", "Busan/Gimhae Intl, 26, KR", 35.18, 128.94, 9, 20)])
    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(time, "time", lambda: NOW)
    info = homeinfo.fetch(place={"city": "Busan", "country": "South Korea", "lat": BUSAN[0], "lon": BUSAN[1],
                                 "source": "device"})
    assert info["temp_c"] == 9
    assert info["model_temp_c"] == 3.2
    assert info["station"] == "Busan/Gimhae Intl"
    assert info["loc_source"] == "device"
    assert info["observed"] == time.strftime("%Y-%m-%dT%H:%M", time.gmtime(NOW - 20 * 60 + 9 * 3600))
    tip = pages._wx_tip(info)
    assert "measured at Busan/Gimhae Intl" in tip
    assert "not 'feels like'" in tip


def test_fetch_falls_back_to_model_without_station(monkeypatch):
    import requests

    def get(url, **k):
        if "open-meteo" in url:
            return _Resp({"current": {"temperature_2m": 3.2, "weather_code": 3, "is_day": 1}})
        return _Resp([])
    monkeypatch.setattr(requests, "get", get)
    info = homeinfo.fetch(place={"city": "X", "lat": 1.0, "lon": 2.0})
    assert info["temp_c"] == 3.2
    assert "station" not in info
    assert info["loc_source"] == "manual"
    assert "forecast-model estimate" in pages._wx_tip(info)


@pytest.mark.parametrize("src,needle", [("ip", "internet connection"), ("device", "location service"),
                                        ("manual", "detect your location automatically"), ("wifi", "Wi-Fi")])
def test_location_tooltip_explains_the_source(src, needle):
    assert needle in pages._loc_tip({"loc_source": src})


def test_ip_location_is_marked_approximate():
    html = pages.render_home({"weather": {"city": "Seoul", "country": "South Korea", "temp_c": 5, "loc_source": "ip"}})
    assert "class='approx'>≈</span>Seoul" in html
    assert "internet connection" in html
    html = pages.render_home({"weather": {"city": "Busan", "country": "South Korea", "temp_c": 9,
                                          "loc_source": "device"}})
    assert "≈" not in html
    assert "Busan" in html


# ------------------------------------------------------------------ device location (home.py)
class _FakeLocator:
    def __init__(self, parent=None, timeout_ms=0):
        from PySide6.QtCore import QObject, Signal

        class _Sig(QObject):
            located = Signal(float, float, float)
            failed = Signal(str)
        self._s = _Sig()
        self.located, self.failed, self.timeout_ms, self.stopped = self._s.located, self._s.failed, timeout_ms, False
        _FakeLocator.last = self

    def start(self):
        return True

    def stop(self):
        self.stopped = True

    def deleteLater(self):
        pass


def _win(monkeypatch, platform="darwin", usable=True, status=4):
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from wyrm import maclocation
    from wyrm.mainwindow import home
    monkeypatch.setattr(home.sys, "platform", platform)
    monkeypatch.setattr(maclocation, "usable", lambda: usable)
    monkeypatch.setattr(maclocation, "status", lambda: status)
    monkeypatch.setattr(maclocation, "MacLocator", _FakeLocator)

    class W(home.HomeMixin):
        def __init__(self):
            self.fetched, self.fixes, self.qt = 0, [], 0

        def _fetch_weather(self):
            self.fetched += 1

        def _auto_fallback(self):            # Wi-Fi → IP (tested in test_wifiloc.py)
            self.fetched += 1

        def _on_device_fix(self, lat, lon, source="device"):
            self.fixes.append((lat, lon))

        def _begin_os_fix(self):
            self.qt += 1
            return True
    return W()


def test_mac_uses_core_location_not_qt(monkeypatch):
    w = _win(monkeypatch)
    assert w._start_oslocation() is True
    assert w.qt == 0
    assert w.fetched == 0                                    # already allowed: wait for the precise fix
    _FakeLocator.last.located.emit(35.13, 129.10, 40.0)
    assert w.fixes == [(35.13, 129.10)]


def test_mac_first_time_asks_and_shows_ip_weather_meanwhile(monkeypatch):
    from wyrm import maclocation
    w = _win(monkeypatch, status=maclocation.NOT_DETERMINED)
    assert w._start_oslocation() is True
    assert w.fetched == 1
    assert _FakeLocator.last.timeout_ms >= 60000   # time to answer the macOS prompt
    _FakeLocator.last.failed.emit("denied")
    assert w.fetched == 2                                    # falls back cleanly


def test_mac_denied_or_off_falls_back(monkeypatch):
    w = _win(monkeypatch, usable=False)
    assert w._start_oslocation() is False
    assert w.qt == 0


def test_other_platforms_use_qt_positioning(monkeypatch):
    w = _win(monkeypatch, platform="win32")
    assert w._start_oslocation() is True
    assert w.qt == 1


@pytest.mark.skipif(__import__("sys").platform != "darwin", reason="Core Location is macOS-only")
def test_core_location_bridge_reads_status_without_prompting():
    from wyrm import maclocation
    assert maclocation.available()
    assert isinstance(maclocation.services_enabled(), bool)
    assert maclocation.status() in (0, 1, 2, 3, 4)


def test_feels_like_follows_measurement_and_high_low_bracket_it(monkeypatch):
    import requests

    def get(url, **k):
        if "open-meteo" in url:
            return _Resp({"current": {"temperature_2m": 9.6, "apparent_temperature": 7.7, "weather_code": 51,
                                      "is_day": 1}, "daily": {"temperature_2m_max": [10.4], "temperature_2m_min": [7.4]},
                          "utc_offset_seconds": 32400})
        return _Resp([_metar("RKPK", "Busan/Gimhae Intl, 26, KR", 35.18, 128.94, 11, 20)])
    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(time, "time", lambda: NOW)
    info = homeinfo.fetch(place={"city": "Busan", "lat": BUSAN[0], "lon": BUSAN[1], "source": "device"})
    assert info["temp_c"] == 11
    assert abs(info["feels_c"] - (7.7 + 11 - 9.6)) < 1e-9      # shifted with the measured temperature
    assert info["high_c"] == 11
    assert info["low_c"] == 7.4         # the high never below "now"
