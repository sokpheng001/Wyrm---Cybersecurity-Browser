"""Automatic location without typing: Wi-Fi positioning (BeaconDB), IP consensus, and the fallback order
(OS location service → nearby Wi-Fi → IP)."""
from wyrm import homeinfo, wifiloc

NETSH = """
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    BSSID 1                 : 9C:3D:CF:11:22:33
         Signal             : 80%
         Radio type         : 802.11ac
    BSSID 2                 : 9c:3d:cf:11:22:34
         Signal             : 40%

SSID 2 : Cafe_nomap
    BSSID 1                 : 00:1a:2b:3c:4d:5e
         Signal             : 90%

SSID 3 : PhoneHotspot
    BSSID 1                 : 06:aa:bb:cc:dd:ee
         Signal             : 99%
"""


def test_netsh_parsing_and_privacy_filters():
    aps = wifiloc.parse_netsh(NETSH)
    macs = [a["macAddress"] for a in aps]
    assert macs == ["9c:3d:cf:11:22:33", "9c:3d:cf:11:22:34"]       # lower-cased
    assert "00:1a:2b:3c:4d:5e" not in macs                            # "_nomap" opt-out respected
    assert "06:aa:bb:cc:dd:ee" not in macs                            # randomised / hotspot address skipped
    assert aps[0]["signalStrength"] == -60
    assert aps[1]["signalStrength"] == -80   # % → dBm


def test_nmcli_parsing():
    text = "HomeNet:9C\\:3D\\:CF\\:11\\:22\\:33:80\nOther:9C\\:3D\\:CF\\:11\\:22\\:35:30\nx_nomap:AA\\:BB\\:CC\\:00\\:00\\:01:70\n"
    assert [a["macAddress"] for a in wifiloc.parse_nmcli(text)] == ["9c:3d:cf:11:22:33", "9c:3d:cf:11:22:35"]


class _R:
    def __init__(self, code, data):
        self.status_code, self._d = code, data

    def json(self):
        return self._d


def test_locate_needs_two_aps_and_never_sends_ssids_or_ip(monkeypatch):
    import requests
    sent = {}

    def post(url, json=None, **k):
        sent.update(json)
        return _R(200, {"location": {"lat": 35.13, "lng": 129.10}, "accuracy": 40})
    monkeypatch.setattr(requests, "post", post)
    assert wifiloc.locate([{"macAddress": "9c:3d:cf:11:22:33", "signalStrength": -60}]) is None   # one AP: no
    aps = wifiloc.parse_netsh(NETSH)
    fix = wifiloc.locate(aps)
    assert fix == {"lat": 35.13, "lon": 129.10, "accuracy": 40.0}
    assert sent["considerIp"] is False
    assert all(set(a) == {"macAddress", "signalStrength"}
               for a in sent["wifiAccessPoints"])


def test_locate_rejects_coarse_or_missing_results(monkeypatch):
    import requests
    aps = wifiloc.parse_netsh(NETSH)
    monkeypatch.setattr(requests, "post", lambda *a, **k: _R(200, {"location": {"lat": 1, "lng": 2}, "accuracy": 50000}))
    assert wifiloc.locate(aps) is None
    monkeypatch.setattr(requests, "post", lambda *a, **k: _R(404, {"error": {}}))
    assert wifiloc.locate(aps) is None


def test_scan_is_empty_on_macos(monkeypatch):
    monkeypatch.setattr(wifiloc.sys, "platform", "darwin")
    assert wifiloc.scan() == []          # macOS uses Core Location instead (BSSIDs need location permission)


def test_ip_consensus_picks_majority_city():
    a = {"city": "Busan", "lat": 1, "lon": 2}
    b = {"city": "Seoul", "lat": 3, "lon": 4}
    assert homeinfo.pick_consensus([b, a, None, dict(a)])["city"] == "Busan"     # 2 vs 1
    assert homeinfo.pick_consensus([a, b])["city"] == "Busan"                    # tie → first (most accurate)
    assert homeinfo.pick_consensus([None, None]) is None


def test_fallback_order_wifi_before_ip(monkeypatch):
    from wyrm.mainwindow.home import HomeMixin

    class Runner:
        def run(self, fn, cb):
            cb(True, fn())

    class W(HomeMixin):
        runner = Runner()

        def __init__(self):
            self.fetched, self.fixes, self._geo_place = 0, [], None

        def proxies(self):
            return None

        def verify_tls(self):
            return True

        def _weather_place(self):
            return None

        def _fetch_weather(self):
            self.fetched += 1

        def _on_device_fix(self, lat, lon, source="device"):
            self.fixes.append((lat, lon, source))

    monkeypatch.setattr(wifiloc, "detect", lambda *a: {"lat": 35.1, "lon": 129.0, "accuracy": 30})
    w = W()
    w._auto_fallback()
    assert w.fixes == [(35.1, 129.0, "wifi")]
    assert w.fetched == 0
    monkeypatch.setattr(wifiloc, "detect", lambda *a: None)          # no Wi-Fi fix → IP
    w = W()
    w._auto_fallback()
    assert w.fixes == []
    assert w.fetched == 1
    w = W()
    w._geo_place = {"lat": 1, "lon": 2, "source": "device"}          # keep the last precise fix
    w._auto_fallback()
    assert w.fetched == 1
    assert w.fixes == []
