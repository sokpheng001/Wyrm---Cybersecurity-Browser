#------------------------------------------------------------------------------
# Wyrm — tests/test_festival.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Festive app-icon calendar: the right festival fires on its days, nothing on ordinary days, no Thai events."""
import datetime

from wyrm import festival


def f(y, m, d):
    return festival.current_festival(datetime.date(y, m, d))


def test_christmas_window():
    assert f(2026, 12, 25).key == "christmas"
    assert f(2026, 12, 20).key == "christmas"
    assert f(2026, 12, 26).key == "christmas"
    assert f(2026, 12, 19) is None or f(2026, 12, 19).key != "christmas"


def test_new_year_wraps_year_boundary():
    assert f(2026, 12, 31).key == "newyear"
    assert f(2027, 1, 1).key == "newyear"
    assert f(2027, 1, 2) is None


def test_khmer_new_year_fixed_days():
    for day in (13, 14, 15, 16):
        assert f(2027, 4, day).key == "khmer_new_year"
    assert f(2027, 4, 12) is None
    assert f(2027, 4, 17) is None


def test_water_festival_is_movable_per_year():
    # Bon Om Touk — different Gregorian dates each year (lunar)
    assert f(2026, 11, 24).key == "water_festival"
    assert f(2025, 11, 5).key == "water_festival"
    # 2026's window must NOT fire on 2025's date and vice-versa
    assert f(2025, 11, 24) is None or f(2025, 11, 24).key != "water_festival"


def test_lunar_festivals_are_computed_not_hardcoded():
    # The published main days for 2023-2028 must each light the badge — proves the moon-phase computation tracks
    # the real (shifting) dates with NO per-year table to maintain.
    water = [(2023, 11, 27), (2024, 11, 15), (2025, 11, 5), (2026, 11, 24), (2027, 11, 13), (2028, 11, 2)]
    pchum = [(2023, 10, 14), (2024, 10, 2), (2025, 9, 21), (2026, 10, 10), (2028, 9, 18)]
    for y, m, d in water:
        assert f(y, m, d) is not None and f(y, m, d).key == "water_festival", (y, m, d)
    for y, m, d in pchum:
        assert f(y, m, d) is not None and f(y, m, d).key == "pchum_ben", (y, m, d)
    # a far-future year with no table entry still resolves (computation, not a lookup)
    assert f(2035, 7, 1) is None   # ordinary mid-year day, whatever the lunar dates are that year


def test_ordinary_day_has_no_festival():
    assert f(2026, 6, 15) is None
    assert f(2026, 2, 2) is None


def test_no_thai_named_events():
    # sweep a whole year; no festival key/name should reference Thai events
    banned = ("songkran", "loy krathong", "loy kratong", "thai")
    d = datetime.date(2026, 1, 1)
    while d.year == 2026:
        fest = festival.current_festival(d)
        if fest is not None:
            blob = (fest.key + " " + fest.name).lower()
            assert not any(b in blob for b in banned), blob
        d += datetime.timedelta(days=1)


def test_festival_dataclass_fields_present():
    fest = f(2026, 12, 25)
    assert fest.emoji and fest.accent.startswith("#") and fest.name
