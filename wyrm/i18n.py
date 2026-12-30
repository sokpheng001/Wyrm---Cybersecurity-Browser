#------------------------------------------------------------------------------
# Wyrm — wyrm/i18n.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Internationalization foundation — a lazy, dependency-free translation layer.

Design goals: cost nothing at startup (English is in-code; other locales load
from a bundled JSON only when actually selected), never crash on a missing key
or locale (fall back English → key), and never ship a human translation that a
person hasn't verified (non-English languages are registered as *planned* until
a reviewed `wyrm/locales/<code>.json` exists).

UI code calls ``t("key", **fmt)``; the current language is set once from the
user's setting via ``set_language`` and otherwise defaults to English.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

BASE = "en"  # the complete, authoritative catalog lives here, in-code.

# Registry of languages. status: "available" (a reviewed catalog exists) or
# "planned" (listed honestly in the picker, not yet translated). endonym is the
# language's own name; english is its English name.
LANGUAGES: dict[str, dict] = {
    "en": {"endonym": "English",   "english": "English",            "status": "available"},
    "km": {"endonym": "ខ្មែរ",      "english": "Khmer",              "status": "available", "beta": True},
    "ko": {"endonym": "한국어",      "english": "Korean",             "status": "planned"},
    "zh": {"endonym": "中文",        "english": "Chinese (Simplified)", "status": "planned"},
    "ja": {"endonym": "日本語",      "english": "Japanese",           "status": "planned"},
    "es": {"endonym": "Español",    "english": "Spanish",            "status": "planned"},
    "fr": {"endonym": "Français",   "english": "French",             "status": "planned"},
}

# The authoritative English catalog. Keys are dotted, stable identifiers; UI code
# references the key, never the English text, so a translation can replace it.
_EN: dict[str, str] = {
    "menu.help": "Help — how to use Wyrm",
    "menu.docs": "Security tools guide",
    "menu.roadmap": "Roadmap — what's shipped & coming",
    "menu.editions": "Editions — Standard vs Enterprise",
    "menu.about": "About Wyrm Browser",
    "menu.new_window": "New window",
    "menu.new_private_window": "New private window",
    "menu.theme": "Theme",
    "menu.layout": "Layout",
    "menu.settings": "Settings…",
    "menu.history": "History",
    "menu.downloads": "Downloads",
    "menu.extensions": "Extensions",
    "menu.more_tools": "More tools",
    "menu.check_updates": "Check for updates…",
    "menu.bookmark": "Bookmark this page",
    "menu.clear_data": "Clear browsing data…",
    "editions.title": "Wyrm editions",
    "editions.standard": "Standard",
    "editions.enterprise": "Enterprise",
    "editions.your_edition": "Your edition",
    "editions.capability": "Capability",
    "editions.lead": ("Wyrm ships as one app. Standard is the open, single-user edition every hunter gets "
                      "today — the complete toolkit, engagements and reports, no account required. Enterprise "
                      "is the team/org direction: collaboration, governance and support, built on the same "
                      "tools. Items marked Planned aren't built yet — this page is honest positioning, not a "
                      "paywall; nothing here is locked."),
    "editions.foot": ("Shipped capabilities are documented in the Security tools guide; what's next is on the "
                      "roadmap. Want an Enterprise capability sooner? Tell us at bykh.org."),
    "cell.yes": "Yes",
    "cell.planned": "Planned",
    "settings.language": "Language",
    "settings.language.hint": "Want to help translate Wyrm? Visit bykh.org.",
    "settings.language.changed": "Language applied.",
    "welcome.subtitle": ("A privacy- and security-focused browser for ethical hackers and pentesters, "
                         "by ByKh R&D Group · HackPi."),
    "welcome.note": "Only test systems you own or are explicitly authorized to test.",
    "welcome.get_started": "Get started",
    "welcome.read_guide": "Read the guide (F1)",
}

_CATALOGS: dict[str, dict[str, str]] = {BASE: _EN}  # loaded locales, cached
_current = BASE


def _locales_dir() -> Path:
    here = Path(__file__).resolve().parent
    meipass = getattr(sys, "_MEIPASS", None)
    candidates = [here / "locales"]
    if meipass:
        candidates += [Path(meipass) / "wyrm" / "locales", Path(meipass) / "locales"]
    for p in candidates:
        if p.is_dir():
            return p
    return here / "locales"


def _load_catalog(lang: str) -> dict[str, str]:
    """Load (and cache) a locale's JSON catalog; empty dict if none/invalid."""
    if lang in _CATALOGS:
        return _CATALOGS[lang]
    cat: dict[str, str] = {}
    try:
        f = _locales_dir() / f"{lang}.json"
        if f.is_file():
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                cat = {str(k): str(v) for k, v in data.items()}
    except Exception:  # noqa: BLE001 - a bad locale file must never break the UI
        cat = {}
    _CATALOGS[lang] = cat
    return cat


def available_languages() -> list[str]:
    """Codes with a usable catalog: those marked available, plus any with a
    present locale file (so dropping in a reviewed JSON 'turns on' a language)."""
    out = []
    for code, meta in LANGUAGES.items():
        if code == BASE or meta.get("status") == "available" or _load_catalog(code):
            out.append(code)
    return out


def language_name(code: str) -> str:
    meta = LANGUAGES.get(code)
    return meta["endonym"] if meta else code


def is_beta(code: str) -> bool:
    """Whether a language is still a work-in-progress (shown as 'beta' in the picker)."""
    return bool(LANGUAGES.get(code, {}).get("beta"))


def display_name(code: str) -> str:
    """Endonym with a ' (beta)' suffix for languages still being refined."""
    name = language_name(code)
    return f"{name} (beta)" if is_beta(code) else name


def set_language(lang: str | None) -> str:
    """Set the active language; falls back to English if unknown/unavailable."""
    global _current
    _current = lang if lang in available_languages() else BASE
    return _current


def current() -> str:
    return _current


def t(key: str, lang: str | None = None, **fmt) -> str:
    """Translate a key for the given (or current) language.

    Falls back locale → English → the key itself, so a missing translation
    degrades gracefully. ``**fmt`` are applied with str.format when present.
    """
    lang = lang or _current
    text = None
    if lang != BASE:
        text = _load_catalog(lang).get(key)
    if text is None:
        text = _EN.get(key, key)
    if fmt:
        try:
            text = text.format(**fmt)
        except Exception:  # noqa: BLE001 - never crash on a bad placeholder
            pass
    return text


if __name__ == "__main__":  # pragma: no cover
    import subprocess
    raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q",
                                      "tests/test_i18n.py"]))
