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

# --- Lunar / movable festivals (no fixed Gregorian date) ------------------------------------------------------
# These follow the Khmer lunar calendar, so their Gregorian dates shift each year. Kept as a small per-year table
# of inclusive (start, end) windows; extend it as new years are confirmed (dates here are the public holiday run).
_LUNAR: dict[str, tuple[Festival, dict[int, tuple[tuple[int, int], tuple[int, int]]]]] = {
    "water_festival": (
        Festival("water_festival", "Water Festival (Bon Om Touk)", "🌕", "#2a7fb8"),
        {
            2024: ((11, 14), (11, 16)),
            2025: ((11, 4), (11, 6)),
            2026: ((11, 23), (11, 25)),
            2027: ((11, 13), (11, 15)),
            2028: ((11, 1), (11, 3)),
        },
    ),
    "pchum_ben": (
        Festival("pchum_ben", "Pchum Ben", "🕯️", "#9a6a3a"),
        {
            2024: ((10, 1), (10, 3)),
            2025: ((9, 21), (9, 23)),
            2026: ((10, 10), (10, 12)),
            2027: ((9, 29), (10, 1)),
            2028: ((9, 17), (9, 19)),
        },
    ),
}


def _in_window(d: datetime.date, start: tuple[int, int], end: tuple[int, int]) -> bool:
    """True when date ``d`` falls in the inclusive (start_month, start_day)..(end_month, end_day) window. The
    window may wrap the year boundary (e.g. Dec 31 -> Jan 1), handled by comparing (month, day) tuples."""
    md = (d.month, d.day)
    if start <= end:
        return start <= md <= end
    return md >= start or md <= end   # wraps past New Year


def current_festival(today: datetime.date | None = None) -> Festival | None:
    """The festival active on ``today`` (defaults to the local date), or ``None`` on an ordinary day. Movable
    (lunar) festivals are checked first so their precise per-year dates win over any fixed window."""
    d = today or datetime.date.today()
    for fest, years in _LUNAR.values():
        win = years.get(d.year)
        if win and _in_window(d, win[0], win[1]):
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
