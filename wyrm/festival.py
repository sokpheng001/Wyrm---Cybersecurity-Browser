#------------------------------------------------------------------------------
# Wyrm — wyrm/festival.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Festive app icon.

Like Mobile Legends dresses its launcher icon for in-game events, Wyrm dresses its taskbar/window icon for the
festival of the moment — Christmas, Khmer New Year, the Water Festival (Bon Om Touk), and a few others. The badge
appears only during the festival's days and comes off by itself afterwards.

Scope: Cambodian (Khmer) and international celebrations only. Thai-named events (e.g. Songkran, Loy Krathong) are
deliberately excluded — the Khmer equivalents (Choul Chnam Thmey, Bon Om Touk) stand in their place.

This module is split in two: the calendar logic (``current_festival``) is pure Python and unit-tested without Qt;
``festival_icon`` imports Qt lazily to composite the badge onto the base icon.
"""
from __future__ import annotations

import datetime
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Festival:
    """One celebration: a stable ``key``, a human ``name``, an ``emoji`` badge, and an ``accent`` ring colour."""
    key: str
    name: str
    emoji: str
    accent: str  # hex colour for the badge ring


# --- Fixed-date festivals (same Gregorian day every year) -----------------------------------------------------
# (festival, (start_month, start_day), (end_month, end_day)); an inclusive window that MAY wrap the year end.
_FIXED: list[tuple[Festival, tuple[int, int], tuple[int, int]]] = [
    (Festival("newyear", "Happy New Year", "🎉", "#f4c430"), (12, 31), (1, 1)),
    (Festival("khmer_new_year", "Khmer New Year", "🎊", "#e39ac7"), (4, 13), (4, 16)),
    (Festival("intl_womens_day", "International Women's Day", "🌷", "#d6477f"), (3, 8), (3, 8)),
    (Festival("cambodia_independence", "Cambodia Independence Day", "🇰🇭", "#2b57a7"), (11, 9), (11, 9)),
    (Festival("christmas", "Merry Christmas", "🎄", "#1f8a4c"), (12, 20), (12, 26)),
]

# --- Lunar / movable festivals (computed, never hand-maintained) ----------------------------------------------
# These follow the Khmer lunar calendar, so their Gregorian dates shift each year — but they're anchored to a moon
# phase, so we COMPUTE them astronomically instead of keeping a per-year table. Each spec is
# (festival, phase, (anchor_month, anchor_day), half_window_days): we find the moon phase (0.0 = new, 0.5 = full)
# nearest the anchor date each year — the Water Festival is the full moon of Kadeuk (~mid-Nov), Pchum Ben the new
# moon of Photrobot (~early Oct) — and light the badge for ``half_window`` days either side. A 2-day half-window
# (5 days) comfortably covers the multi-day holiday even though the official arithmetic calendar can run ~1 day off
# the true astronomical instant. Validated against the published 2023–2028 festival dates.
_LUNAR_SPECS: list[tuple[Festival, float, tuple[int, int], int]] = [
    (Festival("water_festival", "Water Festival (Bon Om Touk)", "🌕", "#2a7fb8"), 0.5, (11, 14), 2),
    (Festival("pchum_ben", "Pchum Ben", "🕯️", "#9a6a3a"), 0.0, (10, 2), 2),
]


def _phase_jde(k_int: int, phase: float) -> float:
    """Julian Ephemeris Day of the ``phase`` (0.0 new, 0.5 full) moon for lunation ``k_int`` (Meeus, ch. 49;
    principal periodic terms — good to well under a day). Full and new moons share one correction table."""
    k = k_int + phase
    t = k / 1236.85
    jde = (2451550.09766 + 29.530588861 * k + 0.00015437 * t ** 2
           - 0.000000150 * t ** 3 + 0.00000000073 * t ** 4)
    e = 1 - 0.002516 * t - 0.0000074 * t ** 2
    m = math.radians((2.5534 + 29.10535670 * k - 0.0000014 * t ** 2 - 0.00000011 * t ** 3) % 360)
    mp = math.radians((201.5643 + 385.81693528 * k + 0.0107582 * t ** 2
                       + 0.00001238 * t ** 3 - 0.000000058 * t ** 4) % 360)
    f = math.radians((160.7108 + 390.67050284 * k - 0.0016118 * t ** 2
                      - 0.00000227 * t ** 3 + 0.000000011 * t ** 4) % 360)
    om = math.radians((124.7746 - 1.56375588 * k + 0.0020672 * t ** 2 + 0.00000215 * t ** 3) % 360)
    s = math.sin
    corr = (-0.40720 * s(mp) + 0.17241 * e * s(m) + 0.01608 * s(2 * mp) + 0.01039 * s(2 * f)
            + 0.00739 * e * s(mp - m) - 0.00514 * e * s(mp + m) + 0.00208 * e * e * s(2 * m)
            - 0.00111 * s(mp - 2 * f) - 0.00057 * s(mp + 2 * f) + 0.00056 * e * s(2 * mp + m)
            - 0.00042 * s(3 * mp) + 0.00042 * e * s(m + 2 * f) + 0.00038 * e * s(m - 2 * f)
            - 0.00024 * e * s(2 * mp - m) - 0.00017 * s(om) - 0.00007 * s(mp + 2 * m)
            + 0.00004 * s(2 * mp - 2 * f) + 0.00004 * s(3 * m) + 0.00003 * s(mp + m - 2 * f)
            + 0.00003 * s(2 * mp + 2 * f) - 0.00003 * s(mp + m + 2 * f) + 0.00003 * s(mp - m + 2 * f)
            - 0.00002 * s(mp - m - 2 * f) - 0.00002 * s(3 * mp + m) + 0.00002 * s(4 * mp))
    return jde + corr


def _jd_to_date(jd: float) -> datetime.date:
    """Civil (proleptic-Gregorian) date of a Julian Day (fractional day floored), via Meeus' algorithm."""
    jd += 0.5
    z = math.floor(jd)
    fr = jd - z
    if z < 2299161:
        a = z
    else:
        alpha = math.floor((z - 1867216.25) / 36524.25)
        a = z + 1 + alpha - math.floor(alpha / 4)
    b = a + 1524
    c = math.floor((b - 122.1) / 365.25)
    dd = math.floor(365.25 * c)
    e = math.floor((b - dd) / 30.6001)
    day = int(b - dd - math.floor(30.6001 * e) + fr)
    month = e - 1 if e < 14 else e - 13
    year = c - 4716 if month > 2 else c - 4715
    return datetime.date(int(year), int(month), day)


def _phase_date_near(year: int, month: int, day: int, phase: float) -> datetime.date:
    """Local (Cambodia, UTC+7) calendar date of the ``phase`` moon falling nearest the given anchor date."""
    anchor = datetime.date(year, month, day)
    k0 = round((year + anchor.timetuple().tm_yday / 365.25 - 2000.0) * 12.3685)
    best: tuple[int, datetime.date] | None = None
    for kk in range(k0 - 2, k0 + 3):
        dt = _jd_to_date(_phase_jde(kk, phase) + 7 / 24.0)   # +7h -> Indochina Time
        diff = abs((dt - anchor).days)
        if best is None or diff < best[0]:
            best = (diff, dt)
    assert best is not None
    return best[1]


def _in_window(d: datetime.date, start: tuple[int, int], end: tuple[int, int]) -> bool:
    """True when date ``d`` falls in the inclusive (start_month, start_day)..(end_month, end_day) window. The
    window may wrap the year boundary (e.g. Dec 31 -> Jan 1), handled by comparing (month, day) tuples."""
    md = (d.month, d.day)
    if start <= end:
        return start <= md <= end
    return md >= start or md <= end   # wraps past New Year


def current_festival(today: datetime.date | None = None) -> Festival | None:
    """The festival active on ``today`` (defaults to the local date), or ``None`` on an ordinary day. Movable
    (lunar) festivals are computed from the moon phase and checked first, so they win over any fixed window."""
    d = today or datetime.date.today()
    for fest, phase, (am, ad), half in _LUNAR_SPECS:
        center = _phase_date_near(d.year, am, ad, phase)
        if abs((d - center).days) <= half:
            return fest
    for fest, start, end in _FIXED:
        if _in_window(d, start, end):
            return fest
    return None


def festival_icon(base_png: str, fest: Festival, size: int = 256):
    """Composite ``fest``'s emoji badge onto the base icon and return a QIcon. Qt is imported lazily so the
    calendar logic above stays usable (and testable) in a headless/non-Qt context."""
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap

    base = QPixmap(base_png)
    if base.isNull():
        return QIcon(base_png)
    canvas = base.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatio,
                         Qt.TransformationMode.SmoothTransformation)
    # a badge disc in the bottom-right quadrant, ringed in the festival's accent colour
    d = size * 0.46
    rect = QRectF(size - d - size * 0.03, size - d - size * 0.03, d, d)
    with QPainter(canvas) as p:
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(255, 255, 255, 235))
        p.drawEllipse(rect)
        rp = QPen(QColor(fest.accent))
        rp.setWidthF(max(2.0, size * 0.018))
        p.setPen(rp)
        p.setBrush(Qt.BrushStyle.NoBrush)
        inset = rp.widthF() / 2
        p.drawEllipse(rect.adjusted(inset, inset, -inset, -inset))
        # the emoji, centred in the disc (colour emoji where the platform font supports it, glyph otherwise)
        f = QFont()
        f.setPointSizeF(d * 0.52)
        p.setFont(f)
        p.setPen(QColor("#20242c"))
        p.drawText(rect, Qt.AlignmentFlag.AlignCenter, fest.emoji)
    return QIcon(canvas)
