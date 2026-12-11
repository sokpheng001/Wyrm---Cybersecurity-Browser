#------------------------------------------------------------------------------
# Wyrm — wyrm/wifiloc.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Automatic Wi-Fi positioning — how browsers and phones find you without GPS.

The nearby Wi-Fi access points (their hardware addresses, BSSIDs, and signal strength) are looked up in BeaconDB,
the open, keyless community successor to Mozilla Location Service (MLS-compatible API). That's typically accurate
to a street, versus an IP lookup that often names the internet provider's hub city (e.g. Seoul for most of Korea).

Used when the OS location service isn't available (Windows / Linux without one). On macOS the Wi-Fi scan itself
needs location permission, so Core Location (wyrm/maclocation.py) is used there instead.

Privacy: only BSSIDs + signal strength are sent (no SSID names, no IP fallback), through the browser's proxy
settings; randomised/locally-administered addresses and networks whose name ends in "_nomap" (the standard opt-out)
are never sent; at least two access points are required, as the MLS API does, so one router can't be tracked."""
from __future__ import annotations

import re
import subprocess
import sys

BEACONDB_URL = "https://api.beacondb.net/v1/geolocate"
MAX_ACCURACY_M = 5000      # a Wi-Fi fix worse than this isn't worth more than an IP lookup
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _usable(mac: str, ssid: str) -> bool:
    mac = mac.lower()
    if not _MAC.match(mac) or mac == "00:00:00:00:00:00":
        return False
    if int(mac[:2], 16) & 0x02:           # locally administered (randomised / hotspot): not a fixed location
        return False
    return not (ssid or "").strip().lower().endswith("_nomap")


def parse_netsh(text: str) -> list[dict]:
    """`netsh wlan show networks mode=bssid` (Windows) -> [{macAddress, signalStrength}]."""
    out, ssid, bssid = [], "", None
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^SSID \d+\s*:(.*)$", line)
        if m:
            ssid = m.group(1).lstrip()
            continue
        m = re.match(r"^BSSID \d+\s*:\s*([0-9A-Fa-f:]{17})", line)
        if m:
            bssid = m.group(1).lower()
            continue
        m = re.match(r"^Signal\s*:\s*(\d+)%", line)
        if m and bssid:
            if _usable(bssid, ssid):
                out.append({"macAddress": bssid, "signalStrength": int(int(m.group(1)) / 2 - 100)})  # % -> dBm
            bssid = None
    return out


def parse_nmcli(text: str) -> list[dict]:
    """`nmcli -t -f SSID,BSSID,SIGNAL dev wifi list` (Linux; ':' inside fields escaped as '\\:')."""
    out = []
    for line in (text or "").splitlines():
        parts = re.split(r"(?<!\\):", line.strip())
        if len(parts) < 3:
            continue
        ssid, bssid, sig = parts[0].replace("\\:", ":"), parts[1].replace("\\:", ":").lower(), parts[2]
        if sig.isdigit() and _usable(bssid, ssid):
            out.append({"macAddress": bssid, "signalStrength": int(int(sig) / 2 - 100)})
    return out


def _run(cmd: list[str]) -> str:
    kw = {"capture_output": True, "text": True, "timeout": 10}
    if sys.platform == "win32":
        kw["creationflags"] = 0x08000000   # CREATE_NO_WINDOW: no console flash
    try:
        r = subprocess.run(cmd, **kw)
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


def scan() -> list[dict]:
    """Nearby access points, strongest first (empty if Wi-Fi is off or scanning isn't possible here)."""
    if sys.platform == "win32":
        aps = parse_netsh(_run(["netsh", "wlan", "show", "networks", "mode=bssid"]))
    elif sys.platform.startswith("linux"):
        aps = parse_nmcli(_run(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL", "dev", "wifi", "list"]))
    else:
        return []          # macOS: BSSIDs are only visible with location permission → Core Location instead
    seen, uniq = set(), []
    for ap in sorted(aps, key=lambda a: -a["signalStrength"]):
        if ap["macAddress"] not in seen:
            seen.add(ap["macAddress"])
            uniq.append(ap)
    return uniq[:20]


def locate(aps: list[dict], proxies=None, verify=True) -> dict | None:
    """BeaconDB lookup -> {lat, lon, accuracy} or None (needs >= 2 access points; never falls back to the IP)."""
    if len(aps) < 2:
        return None
    import requests
    try:
        r = requests.post(BEACONDB_URL, json={"considerIp": False, "wifiAccessPoints": aps}, timeout=10,
                          headers={"User-Agent": "Wyrm/1.0 (location for start-page weather)"},
                          proxies=proxies, verify=verify)
        if r.status_code != 200:
            return None
        d = r.json() or {}
        loc, acc = d.get("location") or {}, float(d.get("accuracy") or 1e9)
        if loc.get("lat") is None or loc.get("lng") is None or acc > MAX_ACCURACY_M:
            return None
        return {"lat": float(loc["lat"]), "lon": float(loc["lng"]), "accuracy": acc}
    except (requests.RequestException, ValueError, TypeError):
        return None


def detect(proxies=None, verify=True) -> dict | None:
    """Scan + look up, in one call (run it off the UI thread)."""
    return locate(scan(), proxies, verify)
