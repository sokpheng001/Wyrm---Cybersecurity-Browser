#------------------------------------------------------------------------------
# Wyrm — wyrm/homeinfo.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Location + weather for the start page (date and time are a live clock drawn in the page itself).

Location: a city you set, else the OS location service (Wi-Fi/GPS, with permission — like Apple Weather), else the
IP address (coarse: it often points at the ISP's hub city). Weather from Open-Meteo (no key); the temperature is
the latest *measured* reading from an official station (airport METAR, aviationweather.gov, no key) within
OBS_MAX_KM when one is fresh, because a forecast model's "current" value can be several degrees off. Both are fetched through
the browser's own network settings, so a proxy / Tor route them too — meaning the "location" reflects the exit
IP you are browsing from, which is what a tester usually wants to confirm. Off by default in private / Tor
windows; the user can turn it off entirely in Settings.
"""
from __future__ import annotations

# WMO weather codes (Open-Meteo) -> (emoji, text)
_WMO = {
    0: ("☀️", "Clear"), 1: ("🌤️", "Mainly clear"), 2: ("⛅", "Partly cloudy"), 3: ("☁️", "Overcast"),
    45: ("🌫️", "Fog"), 48: ("🌫️", "Rime fog"),
    51: ("🌦️", "Light drizzle"), 53: ("🌦️", "Drizzle"), 55: ("🌧️", "Heavy drizzle"),
    56: ("🌧️", "Freezing drizzle"), 57: ("🌧️", "Freezing drizzle"),
    61: ("🌦️", "Light rain"), 63: ("🌧️", "Rain"), 65: ("🌧️", "Heavy rain"),
    66: ("🌧️", "Freezing rain"), 67: ("🌧️", "Freezing rain"),
    71: ("🌨️", "Light snow"), 73: ("🌨️", "Snow"), 75: ("❄️", "Heavy snow"), 77: ("❄️", "Snow grains"),
    80: ("🌦️", "Showers"), 81: ("🌧️", "Showers"), 82: ("⛈️", "Violent showers"),
    85: ("🌨️", "Snow showers"), 86: ("❄️", "Snow showers"),
    95: ("⛈️", "Thunderstorm"), 96: ("⛈️", "Thunderstorm, hail"), 99: ("⛈️", "Thunderstorm, hail"),
}

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Wyrm/1.0 (start page)"}


_IP_PROVIDERS = [   # most accurate first: it wins ties
    ("https://ipinfo.io/json", lambda d: (d.get("city"), d.get("region"), d.get("country"),
                                          *(float(x) for x in (d.get("loc") or "nan,nan").split(",")[:2]))),
    ("https://ipwho.is/", lambda d: (d.get("city"), d.get("region"), d.get("country"),
                                     d.get("latitude"), d.get("longitude")) if d.get("success", True) else (None,) * 5),
    ("https://ipapi.co/json/", lambda d: (d.get("city"), d.get("region"),
                                          d.get("country_name") or d.get("country"), d.get("latitude"),
                                          d.get("longitude"))),
    ("https://free.freeipapi.com/api/json", lambda d: (d.get("cityName"), d.get("regionName"), d.get("countryName"),
                                                      d.get("latitude"), d.get("longitude"))),
]


def _ip_lookup(url, parse, proxies, verify) -> dict | None:
    import math
    import requests
    try:
        r = requests.get(url, headers=UA, timeout=10, proxies=proxies, verify=verify)
        r.raise_for_status()
        city, region, country, lat, lon = parse(r.json())
        if lat is None or lon is None or (isinstance(lat, float) and math.isnan(lat)):
            return None
        return {"city": city or "", "region": region or "", "country": country or "", "lat": lat, "lon": lon}
    except (requests.RequestException, ValueError, TypeError):
        return None


def pick_consensus(results: list) -> dict | None:
    """The city most IP databases agree on (ties → the earlier provider). One database alone is often wrong."""
    got = [r for r in results if r]
    if not got:
        return None
    votes: dict = {}
    for r in got:
        votes.setdefault((r["city"] or "").strip().lower(), []).append(r)
    best = max(votes.values(), key=lambda rs: (len(rs), bool(rs[0]["city"]), -got.index(rs[0])))
    return best[0]


def _geolocate(proxies, verify) -> dict | None:
    """Last-resort IP geolocation: ask several free, keyless HTTPS providers at once and take the city most of them
    agree on. (An IP only reveals where the provider registered it — often their hub city — so the device location
    service and Wi-Fi positioning come first.)"""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(_IP_PROVIDERS)) as ex:
        results = list(ex.map(lambda p: _ip_lookup(p[0], p[1], proxies, verify), _IP_PROVIDERS))
    return pick_consensus(results)


def geocode_all(query: str, proxies=None, verify=True, count: int = 8) -> list[dict]:
    """Up to `count` place matches for what the user typed, so they can pick the exact one (disambiguation —
    the accurate pattern other browsers use). Each: {city, region, country, lat, lon, label}."""
    import requests
    q = (query or "").strip()
    if not q:
        return []
    try:
        r = requests.get("https://geocoding-api.open-meteo.com/v1/search", headers=UA, timeout=10,
                         proxies=proxies, verify=verify,
                         params={"name": q, "count": count, "language": "en", "format": "json"})
        r.raise_for_status()
        out = []
        for g in (r.json() or {}).get("results") or []:
            if g.get("latitude") is None or g.get("longitude") is None:
                continue
            city, region, country = g.get("name") or "", g.get("admin1") or "", g.get("country") or ""
            label = ", ".join(x for x in (city, region, country) if x)
            out.append({"city": city, "region": region, "country": country,
                        "lat": g["latitude"], "lon": g["longitude"], "label": label})
        return out
    except (requests.RequestException, ValueError, TypeError):
        return []


def geocode(query: str, proxies=None, verify=True) -> dict | None:
    """Look up a place the user typed (e.g. "Busan") -> {city, region, country, lat, lon}, via Open-Meteo's
    keyless geocoding API. Used to let the user set their location manually when IP geolocation is wrong
    (IP points at the ISP/exit, not the user)."""
    import requests
    q = (query or "").strip()
    if not q:
        return None
    try:
        r = requests.get("https://geocoding-api.open-meteo.com/v1/search", headers=UA, timeout=10,
                         proxies=proxies, verify=verify,
                         params={"name": q, "count": 1, "language": "en", "format": "json"})
        r.raise_for_status()
        res = (r.json() or {}).get("results") or []
        if not res:
            return None
        g = res[0]
        if g.get("latitude") is None or g.get("longitude") is None:
            return None
        return {"city": g.get("name") or "", "region": g.get("admin1") or "",
                "country": g.get("country") or "", "lat": g["latitude"], "lon": g["longitude"]}
    except (requests.RequestException, ValueError, TypeError):
        return None


def _link_tags(html: str):
    """Yield the body of each `<link ...` tag (up to its '>' or the end of the text), in linear time. Every
    '<link' before the same '>' shares that tag's end, so only the first of them is yielded (its body contains
    the later ones') — the same text the old `<link[^>]+` regex scanned, without re-scanning it per '<link'."""
    import re
    open_rx, pos = re.compile(r"<link", re.I), 0
    while m := open_rx.search(html, pos):
        end = html.find(">", m.end())
        yield html[m.end():end if end != -1 else len(html)]
        if end == -1:
            return
        pos = end + 1


def declared_icon_href(html: str) -> str | None:
    """The href of the page's declared icon (`<link rel="...icon..." href="...">`, either attribute order), or None.
    Attribute scanning is done per tag with simple, non-backtracking patterns (no ReDoS on hostile pages)."""
    import re
    rel_rx = re.compile(r"rel=[\"']([^\"']*)", re.I)
    href_rx = re.compile(r"href=[\"']([^\"']+)[\"']", re.I)
    tags = list(_link_tags(html or ""))

    def icon_rels(tag, closed):
        return [m for m in rel_rx.finditer(tag, 1) if "icon" in m.group(1).lower()
                and (not closed or m.end() < len(tag) and tag[m.end()] in "\"'")]

    for tag in tags:  # rel="…icon…" … href="…" (the last href after the first icon rel, as the old greedy regex)
        rels = icon_rels(tag, True)
        hrefs = [h for h in href_rx.finditer(tag, 1) if h.start() >= rels[0].end()] if rels else []
        if hrefs:
            return hrefs[-1].group(1)
    for tag in tags:  # href="…" … rel="…icon" (the last href before the last icon rel)
        rels = icon_rels(tag, False)
        hrefs = [h for h in href_rx.finditer(tag, 1) if h.end() <= rels[-1].start()] if rels else []
        if hrefs:
            return hrefs[-1].group(1)
    return None


def fetch_favicon(domain: str, url: str, proxies=None, verify=True) -> bytes | None:
    """Fetch a site's favicon for the start-page shortcuts — directly from the site (privacy-respecting: it only
    contacts the sites you bookmarked, never a third-party icon service). Tries /favicon.ico, then the page's
    <link rel=icon>. Returns raw image bytes, or None."""
    from urllib.parse import urljoin
    import requests

    def ok_image(r) -> bytes | None:
        ct = r.headers.get("content-type", "")
        if r.ok and r.content and len(r.content) < 600_000 and ("image" in ct or "icon" in ct
                                                                or "octet-stream" in ct or not ct):
            return r.content
        return None
    for u in (f"https://{domain}/favicon.ico", f"https://www.{domain}/favicon.ico"):
        try:
            data = ok_image(requests.get(u, headers=UA, timeout=8, proxies=proxies, verify=verify))
            if data:
                return data
        except requests.RequestException:
            continue
    try:  # parse the homepage for a declared icon
        r = requests.get(url if "://" in url else "https://" + url, headers=UA, timeout=8,
                         proxies=proxies, verify=verify)
        href = declared_icon_href(r.text)
        if href:
            ir = requests.get(urljoin(r.url, href), headers=UA, timeout=8, proxies=proxies, verify=verify)
            return ok_image(ir)
    except requests.RequestException:
        pass
    return None


def reverse_geocode(lat, lon, proxies=None, verify=True) -> dict | None:
    """Coordinates (from the OS location service) -> {city, region, country, lat, lon}, via BigDataCloud's
    keyless reverse-geocoding. Used to label a precise Wi-Fi/GPS fix with a human place name."""
    import requests
    try:
        r = requests.get("https://api.bigdatacloud.net/data/reverse-geocode-client", headers=UA, timeout=10,
                         proxies=proxies, verify=verify,
                         params={"latitude": lat, "longitude": lon, "localityLanguage": "en"})
        r.raise_for_status()
        d = r.json() or {}
        city = d.get("city") or d.get("locality") or d.get("principalSubdivision") or ""
        return {"city": city, "region": d.get("principalSubdivision") or "",
                "country": d.get("countryName") or "", "lat": lat, "lon": lon}
    except (requests.RequestException, ValueError, TypeError):
        return {"city": "", "region": "", "country": "", "lat": lat, "lon": lon}


OBS_MAX_KM = 25            # only use a station this close (beyond that, local conditions differ too much)
OBS_MAX_AGE = 90 * 60      # seconds; stations report every 30-60 minutes


def _km(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in km."""
    import math
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (math.sin((p2 - p1) / 2) ** 2
         + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2)
    return 6371.0 * 2 * math.asin(math.sqrt(a))


def nearest_observation(lat, lon, proxies=None, verify=True, now: float | None = None) -> dict | None:
    """The freshest measured temperature from the nearest official weather station (METAR) within OBS_MAX_KM:
    {temp_c, station, icao, km, obs_time}. None if there's no recent report nearby (or the service is down)."""
    import math
    import time
    import requests
    dlat = OBS_MAX_KM / 111.0
    dlon = dlat / max(0.2, math.cos(math.radians(lat)))
    try:
        r = requests.get("https://aviationweather.gov/api/data/metar", headers=UA, timeout=10,
                         proxies=proxies, verify=verify,
                         params={"bbox": f"{lat - dlat:.3f},{lon - dlon:.3f},{lat + dlat:.3f},{lon + dlon:.3f}",
                                 "format": "json", "hours": 2})
        r.raise_for_status()
        rows = r.json() if r.content else []
    except (requests.RequestException, ValueError, TypeError):
        return None
    now = time.time() if now is None else now
    best = None
    for m in rows if isinstance(rows, list) else []:
        try:
            temp, at = float(m["temp"]), float(m["obsTime"])
            km = _km(lat, lon, float(m["lat"]), float(m["lon"]))
        except (KeyError, TypeError, ValueError):
            continue
        if km > OBS_MAX_KM or not 0 <= now - at <= OBS_MAX_AGE:
            continue
        if best is None or km < best["km"] - 0.05 or (abs(km - best["km"]) <= 0.05 and at > best["obs_time"]):
            name = (m.get("name") or m.get("icaoId") or "").split(",")[0].strip()
            best = {"temp_c": temp, "station": name, "icao": m.get("icaoId") or "", "km": km, "obs_time": at}
    return best


def fetch(proxies=None, verify=True, place: dict | None = None) -> dict | None:
    """{city, region, country, lat, lon, temp_c, code, is_day, emoji, desc} or None if it can't be fetched.

    When `place` (a {city, country, lat, lon} the user set manually) is given, use it instead of IP geolocation."""
    import requests
    if place and place.get("lat") is not None and place.get("lon") is not None:
        loc = {"city": place.get("city", ""), "region": place.get("region", ""),
               "country": place.get("country", ""), "lat": place["lat"], "lon": place["lon"],
               "loc_source": place.get("source") or "manual"}
    else:
        loc = _geolocate(proxies, verify)
        if loc is not None:
            loc["loc_source"] = "ip"    # approximate: the ISP's location, often another city
    if loc is None:
        return None
    lat, lon = loc["lat"], loc["lon"]
    info = {**loc, "temp_c": None, "code": None, "is_day": True, "emoji": "", "desc": ""}
    try:
        w = requests.get("https://api.open-meteo.com/v1/forecast", headers=UA, timeout=12,
                         proxies=proxies, verify=verify,
                         params={"latitude": lat, "longitude": lon, "timezone": "auto", "forecast_days": 1,
                                 "current": "temperature_2m,apparent_temperature,weather_code,is_day",
                                 "daily": "temperature_2m_max,temperature_2m_min"})
        w.raise_for_status()
        wj = w.json() or {}
        cur = wj.get("current") or {}
        daily = wj.get("daily") or {}
        code = int(cur.get("weather_code", -1))
        info["temp_c"] = cur.get("temperature_2m")     # actual air temperature at 2 m (not "feels like")
        info["observed"] = cur.get("time") or ""          # local time of this reading, e.g. "2026-12-10T13:45"
        info["code"] = code
        info["is_day"] = bool(cur.get("is_day", 1))
        info["emoji"], info["desc"] = _WMO.get(code, ("🌡️", ""))
        info["utc_offset"] = int(wj.get("utc_offset_seconds") or 0)
        info["feels_c"] = cur.get("apparent_temperature")      # "feels like" (wind chill / humidity)
        info["high_c"] = (daily.get("temperature_2m_max") or [None])[0]   # today's high / low
        info["low_c"] = (daily.get("temperature_2m_min") or [None])[0]
    except (requests.RequestException, ValueError, TypeError):
        pass
    obs = nearest_observation(lat, lon, proxies, verify)
    if obs is not None:   # a real measurement beats the model's estimate (what Apple Weather blends in too)
        import time
        model = info["temp_c"]
        info["model_temp_c"] = model
        info["temp_c"] = obs["temp_c"]
        if model is not None and info.get("feels_c") is not None:   # keep "feels like" relative to what's shown
            info["feels_c"] = info["feels_c"] + (obs["temp_c"] - model)
        info["station"], info["station_km"] = obs["station"], round(obs["km"])
        info["observed"] = time.strftime("%Y-%m-%dT%H:%M",
                                         time.gmtime(obs["obs_time"] + info.get("utc_offset", 0)))
    t = info.get("temp_c")
    if t is not None:   # like Apple Weather: today's high / low always bracket the current temperature
        if info.get("high_c") is not None:
            info["high_c"] = max(info["high_c"], t)
        if info.get("low_c") is not None:
            info["low_c"] = min(info["low_c"], t)
    return info
