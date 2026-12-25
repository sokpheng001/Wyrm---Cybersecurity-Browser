#------------------------------------------------------------------------------
# Wyrm — tests/test_roadmap.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""The ROADMAP.md parser behind the in-app wyrm://roadmap page."""
from wyrm import roadmap

SAMPLE = """<!--
  a comment that must be ignored, even with ## and - 🧪 markers inside it
-->
# Wyrm — Development Roadmap

**Cadence:** one item at a time. Status legend: shipped / in review / planned.

## HTTP track
- ✅ **Request smuggling** (Tools → Smuggle) — confirmed via a timing probe.
  Backend `smuggle.py` (+tests), UI in `panels/tools.py`.
- 🧪 **Host-header injection** — classifies where a spoofed `Host` reflects.

## Reporting track
- ⏳ **Roadmap in-app** — surface this file in the app.

---
_Footer text with a stray - ⏳ marker that must not be parsed._
"""


def test_parses_title_intro_and_sections():
    d = roadmap.parse(SAMPLE)
    assert d["title"] == "Wyrm — Development Roadmap"
    assert d["intro"].startswith("Cadence:")
    assert [s["name"] for s in d["sections"]] == ["HTTP track", "Reporting track"]


def test_item_status_name_and_continuation_description():
    d = roadmap.parse(SAMPLE)
    http = d["sections"][0]["items"]
    assert [i["status"] for i in http] == ["shipped", "review"]
    assert http[0]["name"] == "Request smuggling"               # bold text, markdown stripped
    assert "timing probe" in http[0]["desc"]
    assert "smuggle.py" in http[0]["desc"]                       # continuation line folded in
    assert "`" not in http[0]["desc"]                           # inline code backticks stripped
    assert http[1]["status"] == "review" and http[1]["name"] == "Host-header injection"


def test_counts_and_footer_and_comment_ignored():
    d = roadmap.parse(SAMPLE)
    assert d["counts"] == {"shipped": 1, "review": 1, "planned": 1}
    # the comment's and footer's stray markers never become items
    all_names = [i["name"] for s in d["sections"] for i in s["items"]]
    assert len(all_names) == 3
    assert d["sections"][1]["items"][0]["name"] == "Roadmap in-app"


def test_load_reads_the_real_bundled_roadmap():
    d = roadmap.load()
    assert d is not None                       # ROADMAP.md is present in the source tree
    assert d["sections"] and any(it for s in d["sections"] for it in s["items"])
    assert set(d["counts"]) == {"shipped", "review", "planned"}
