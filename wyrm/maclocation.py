#------------------------------------------------------------------------------
# Wyrm — wyrm/maclocation.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Precise location on macOS through Core Location, the same service Apple Weather uses (Wi-Fi positioning).

Why not Qt Positioning: since Qt 6.6 its Core Location backend needs QLocationPermission, and the permission
plugin that implements it on macOS is not part of the PySide6 build we ship ("Could not find permission plugin
for QLocationPermission"), so every request was refused and Wyrm fell back to IP geolocation, which in Korea
(and many countries) points at the ISP's hub city instead of you.

This talks to CLLocationManager directly through the Objective-C runtime (ctypes, no extra dependency):
request "when in use" authorization (the standard macOS prompt, worded by NSLocationWhenInUseUsageDescription
in the app's Info.plist), start updates, and poll the manager's last known location from the Qt event loop —
no delegate class needed. Only coordinates leave this module; nothing is stored."""
from __future__ import annotations

import ctypes
import ctypes.util
import sys

from PySide6.QtCore import QObject, QTimer, Signal

# CLAuthorizationStatus
NOT_DETERMINED, RESTRICTED, DENIED, AUTHORIZED_ALWAYS, AUTHORIZED_WHEN_IN_USE = 0, 1, 2, 3, 4
GOOD_ENOUGH_M = 3000.0        # accept a fix this accurate (Wi-Fi positioning is typically 20-100 m)


class _CLCoordinate(ctypes.Structure):
    _fields_ = [("latitude", ctypes.c_double), ("longitude", ctypes.c_double)]


_rt = None


def _runtime():
    """Objective-C runtime handles, or None when unavailable (not macOS, or a broken environment)."""
    global _rt
    if _rt is not None:
        return _rt or None
    _rt = False
    if sys.platform != "darwin":
        return None
    try:
        objc = ctypes.cdll.LoadLibrary(ctypes.util.find_library("objc"))
        ctypes.cdll.LoadLibrary("/System/Library/Frameworks/CoreLocation.framework/CoreLocation")
        objc.objc_getClass.restype = ctypes.c_void_p
        objc.objc_getClass.argtypes = [ctypes.c_char_p]
        objc.sel_registerName.restype = ctypes.c_void_p
        objc.sel_registerName.argtypes = [ctypes.c_char_p]
        cls = objc.objc_getClass(b"CLLocationManager")
        if not cls:
            return None
        addr = ctypes.cast(objc.objc_msgSend, ctypes.c_void_p).value
        V, P = ctypes.c_void_p, ctypes.c_void_p

        def fn(restype, *args):
            return ctypes.CFUNCTYPE(restype, V, P, *args)(addr)
        _rt = {
            "cls": cls, "sel": lambda name: objc.sel_registerName(name.encode()),
            "obj": fn(ctypes.c_void_p), "bool": fn(ctypes.c_bool), "int": fn(ctypes.c_int),
            "void": fn(None), "void_dbl": fn(None, ctypes.c_double), "dbl": fn(ctypes.c_double),
            "bool_sel": fn(ctypes.c_bool, ctypes.c_void_p), "coord": fn(_CLCoordinate),
        }
    except (OSError, AttributeError, TypeError, ValueError):
        _rt = False
        return None
    return _rt


def available() -> bool:
    return _runtime() is not None


def services_enabled() -> bool:
    rt = _runtime()
    return bool(rt and rt["bool"](rt["cls"], rt["sel"]("locationServicesEnabled")))


def status() -> int:
    """CLAuthorizationStatus for this app (-1 when Core Location isn't available)."""
    rt = _runtime()
    if rt is None:
        return -1
    return int(rt["int"](rt["cls"], rt["sel"]("authorizationStatus")))


def usable() -> bool:
    """True if asking can still succeed: services on and the user hasn't refused Wyrm."""
    return available() and services_enabled() and status() not in (RESTRICTED, DENIED)


class MacLocator(QObject):
    """One location request. Emits located(lat, lon, accuracy_m) once, or failed(reason)."""
    located = Signal(float, float, float)
    failed = Signal(str)

    def __init__(self, parent=None, timeout_ms: int = 15000):
        super().__init__(parent)
        self._mgr = None
        self._done = False
        self._poll = QTimer(self, interval=500)
        self._poll.timeout.connect(self._check)
        self._timeout = QTimer(self, singleShot=True, interval=timeout_ms)
        self._timeout.timeout.connect(lambda: self._finish(None, "timeout"))

    def start(self) -> bool:
        rt = _runtime()
        if rt is None or not services_enabled():
            return False
        st = status()
        if st in (RESTRICTED, DENIED):
            return False
        S = rt["sel"]
        mgr = rt["obj"](rt["obj"](rt["cls"], S("alloc")), S("init"))
        if not mgr:
            return False
        self._mgr = mgr
        rt["void_dbl"](mgr, S("setDesiredAccuracy:"), 100.0)        # kCLLocationAccuracyHundredMeters
        if st == NOT_DETERMINED and rt["bool_sel"](mgr, S("respondsToSelector:"), S("requestWhenInUseAuthorization")):
            rt["void"](mgr, S("requestWhenInUseAuthorization"))      # the standard macOS "Allow location" prompt
        rt["void"](mgr, S("startUpdatingLocation"))
        self._poll.start()
        self._timeout.start()
        return True

    def _check(self):
        rt = _runtime()
        if rt is None or self._mgr is None:
            return self._finish(None, "unavailable")
        if status() in (RESTRICTED, DENIED):
            return self._finish(None, "denied")
        S = rt["sel"]
        loc = rt["obj"](self._mgr, S("location"))
        if not loc:
            return
        acc = float(rt["dbl"](loc, S("horizontalAccuracy")))
        if acc < 0 or acc > GOOD_ENOUGH_M:   # negative = invalid; too coarse = wait for a better one
            return
        c = rt["coord"](loc, S("coordinate"))
        self._finish((c.latitude, c.longitude, acc), "")

    def _finish(self, fix, reason):
        if self._done:
            return
        self._done = True
        self._poll.stop()
        self._timeout.stop()
        self.stop()
        if fix is not None:
            self.located.emit(*fix)
        else:
            self.failed.emit(reason)

    def stop(self):
        rt = _runtime()
        if rt is not None and self._mgr:
            try:
                rt["void"](self._mgr, rt["sel"]("stopUpdatingLocation"))
                rt["void"](self._mgr, rt["sel"]("release"))
            except (OSError, ValueError, TypeError):
                pass
        self._mgr = None
