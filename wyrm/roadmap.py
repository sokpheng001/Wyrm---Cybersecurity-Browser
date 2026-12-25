#------------------------------------------------------------------------------
# Wyrm — wyrm/roadmap.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Parse ROADMAP.md into tracks + items with a shipped / in-review / planned status, for the in-app
wyrm://roadmap page. Pure parsing lives in parse(); load() locates the bundled or source file."""
from __future__ import annotations

import re

# emoji marker -> (status key, human label)
STATUS = {
    "✅": ("shipped", "Shipped"),
    "🧪": ("review", "In review"),
    "⏳": ("planned", "Planned"),
}
STATUS_ORDER = ("shipped", "review", "planned")

_COMMENT = re.compile(r"<!--.*?-->", re.S)
_ITEM = re.compile(r"^-\s*([✅🧪⏳])\s*(.*)$")
_BOLD = re.compile(r"\*\*(.+?)\*\*")


def _clean(text: str) -> str:
    """Strip Markdown emphasis/code/link syntax so the parsed text reads as plain prose."""
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)      # bold
    text = re.sub(r"(?<!\w)_(.+?)_(?!\w)", r"\1", text)  # italic
    text = re.sub(r"`(.+?)`", r"\1", text)            # inline code
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)  # links -> text
    return re.sub(r"\s+", " ", text).strip()


def parse(md: str) -> dict:
    """Parse ROADMAP.md text into {title, intro, sections:[{name, items:[{status, name, desc}]}], counts}.

    Items are lines like ``- 🧪 **Name** — description``; continuation lines (indented) extend the last
    item's description. The leading HTML comment and the trailing ``---`` footer are ignored."""
    md = _COMMENT.sub("", md)
    md = md.split("\n---", 1)[0]          # drop the footer after the final horizontal rule
    title, intro = "", ""
    sections: list[dict] = []
    cur_item: dict | None = None
    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("# "):
            title = line[2:].strip()
            cur_item = None
            continue
        if line.startswith("## "):
            sections.append({"name": line[3:].strip(), "items": []})
            cur_item = None
            continue
        m = _ITEM.match(line)
        if m:
            status = STATUS.get(m.group(1), ("planned", "Planned"))[0]
            rest = m.group(2).strip()
            bold = _BOLD.search(rest)
            name = _clean(bold.group(1)) if bold else _clean(rest.split("—", 1)[0])
            desc = rest[bold.end():] if bold else rest
            desc = _clean(desc.lstrip(" —-·"))
            if not sections:                       # an item before any "## " heading
                sections.append({"name": "Roadmap", "items": []})
            cur_item = {"status": status, "name": name, "desc": desc}
            sections[-1]["items"].append(cur_item)
            continue
        if cur_item is not None and line.strip() and raw[:1] in (" ", "\t"):
            cur_item["desc"] = (cur_item["desc"] + " " + _clean(line)).strip()
            continue
        if line.startswith("**") and not intro and title:   # the cadence paragraph under the title
            intro = _clean(line)
        cur_item = None
    sections = [s for s in sections if s["items"]]
    counts = {k: 0 for k in STATUS_ORDER}
    for s in sections:
        for it in s["items"]:
            counts[it["status"]] = counts.get(it["status"], 0) + 1
    return {"title": title, "intro": intro, "sections": sections, "counts": counts}


def _roadmap_path():
    """Locate ROADMAP.md in a frozen build (bundled at the top level) or a source checkout."""
    import sys
    from pathlib import Path
    for base in (getattr(sys, "_MEIPASS", None), Path(__file__).resolve().parent.parent):
        if base:
            p = Path(base) / "ROADMAP.md"
            if p.is_file():
                return p
    return None


def load() -> dict | None:
    """Parse the bundled/source ROADMAP.md, or None when it isn't shipped with this build."""
    p = _roadmap_path()
    if not p:
        return None
    try:
        return parse(p.read_text(encoding="utf-8"))
    except OSError:
        return None
