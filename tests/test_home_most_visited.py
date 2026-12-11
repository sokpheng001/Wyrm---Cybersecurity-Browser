#------------------------------------------------------------------------------
# Wyrm — tests/test_home_most_visited.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""'Most visited' counts the DAYS you opened a site, not how many of its pages you clicked: a site visited twice
(even with many pages each time) must not show up; one opened on 3+ different days does."""
import time

from wyrm.history import History
from wyrm.mainwindow.home import HomeMixin

DAY = 86400


class _Settings:
    def value(self, key, default=None, type=None):
        return default


class _W(HomeMixin):
    def __init__(self, hist):
        self.history_db, self.settings = hist, _Settings()

    def _shortcuts(self):
        return []

    def _topsites_hidden(self):
        return set()

    def _shortcut_icon(self, dom):
        return ""


def _add(h, url, ts, title=""):
    h.db.execute("INSERT INTO visits (url, title, ts) VALUES (?, ?, ?)", (url, title, ts))
    h.db.commit()


def _w(tmp_path):
    return _W(History(str(tmp_path / "h.db")))


def _urls(w):
    return [t["url"] for t in w._top_sites()]


def test_two_visits_with_many_pages_do_not_count(tmp_path):
    w = _w(tmp_path)
    now = time.time()
    for day in (0, 1):                       # visited on 2 days, 5 pages each time
        for p in range(5):
            _add(w.history_db, f"https://news.example.com/a{p}", now - day * DAY - p * 60)
    assert _urls(w) == []


def test_three_different_days_counts(tmp_path):
    w = _w(tmp_path)
    now = time.time()
    for day in (0, 2, 5):
        _add(w.history_db, "https://docs.python.org/3/", now - day * DAY, "Python docs")
    assert _urls(w) == ["https://docs.python.org/3/"]


def test_ranked_by_days_then_visits(tmp_path):
    w = _w(tmp_path)
    now = time.time()
    for day in range(6):
        _add(w.history_db, "https://github.com/", now - day * DAY)
    for day in range(3):
        for p in range(10):                  # many pages, but fewer days
            _add(w.history_db, f"https://stackoverflow.com/q/{p}", now - day * DAY - p)
    assert _urls(w)[0] == "https://github.com/"
    assert _urls(w)[1].startswith("https://stackoverflow.com/")


def test_old_visits_are_ignored(tmp_path):
    w = _w(tmp_path)
    now = time.time()
    for day in (100, 120, 150):              # all older than 90 days
        _add(w.history_db, "https://old.example.org/", now - day * DAY)
    assert _urls(w) == []


def test_tile_opens_the_page_you_use_most(tmp_path):
    w = _w(tmp_path)
    now = time.time()
    for day in range(3):
        _add(w.history_db, "https://mail.example.net/inbox", now - day * DAY)
        _add(w.history_db, "https://mail.example.net/inbox", now - day * DAY - 3600)
        _add(w.history_db, "https://mail.example.net/settings", now - day * DAY - 7200)
    assert _urls(w) == ["https://mail.example.net/inbox"]
