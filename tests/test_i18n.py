"""Tests for wyrm/i18n.py — the English + Khmer translation layer."""
import json

from wyrm import i18n


def setup_function(_):
    # Each test starts from English so set_language side-effects don't leak.
    i18n.set_language(i18n.BASE)


def test_base_is_english_and_default():
    assert i18n.BASE == "en"
    assert i18n.current() == "en"
    assert i18n.t("menu.about") == "About Wyrm Browser"


def test_khmer_is_available_with_a_catalog():
    assert "km" in i18n.available_languages()
    assert "en" in i18n.available_languages()


def test_khmer_translation_differs_from_english():
    en = i18n.t("menu.about", lang="en")
    km = i18n.t("menu.about", lang="km")
    assert km and km != en
    # A real Khmer string (contains Khmer-script codepoints).
    assert any("\u1780" <= ch <= "\u17ff" for ch in km)


def test_every_english_key_is_translated_in_khmer():
    # Product tier names are intentional brands, kept identical across languages
    # (they fall back to English rather than appearing in each locale file).
    BRAND_KEYS = {"editions.standard", "editions.enterprise"}
    km = i18n._load_catalog("km")
    missing = [k for k in i18n._EN if k not in km and k not in BRAND_KEYS]
    assert not missing, f"Khmer catalog missing keys: {missing}"


def test_locale_file_is_valid_json_and_strings():
    f = i18n._locales_dir() / "km.json"
    assert f.is_file()
    data = json.loads(f.read_text(encoding="utf-8"))
    assert isinstance(data, dict) and data
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in data.items())


def test_unknown_key_falls_back_to_the_key():
    assert i18n.t("no.such.key") == "no.such.key"
    assert i18n.t("no.such.key", lang="km") == "no.such.key"


def test_missing_translation_falls_back_to_english():
    # A key present in English but (hypothetically) absent from a locale returns English.
    # Use a synthetic locale injected into the cache to prove the fallback path.
    i18n._CATALOGS["xx"] = {}
    assert i18n.t("menu.about", lang="xx") == "About Wyrm Browser"
    del i18n._CATALOGS["xx"]


def test_set_language_rejects_unknown():
    assert i18n.set_language("zz") == i18n.BASE
    assert i18n.set_language("km") == "km"
    assert i18n.current() == "km"


def test_format_placeholders_apply_and_never_crash():
    i18n._CATALOGS["xx"] = {"greet": "Hi {name}"}
    i18n.LANGUAGES.setdefault("xx", {"endonym": "xx", "english": "xx", "status": "available"})
    assert i18n.t("greet", lang="xx", name="Kim") == "Hi Kim"
    # Bad placeholder must not raise.
    i18n._CATALOGS["xx"]["bad"] = "Hi {missing}"
    assert i18n.t("bad", lang="xx") == "Hi {missing}"
    del i18n._CATALOGS["xx"]
    del i18n.LANGUAGES["xx"]


def test_language_name_endonym():
    assert i18n.language_name("km") == "ខ្មែរ"
    assert i18n.language_name("en") == "English"


def test_khmer_is_beta_english_is_not():
    assert i18n.is_beta("km") is True
    assert i18n.is_beta("en") is False
    assert i18n.is_beta("zz") is False


def test_display_name_marks_beta():
    assert i18n.display_name("km") == "ខ្មែរ (beta)"
    assert i18n.display_name("en") == "English"
    assert "(beta)" not in i18n.display_name("en")


if __name__ == "__main__":
    import subprocess
    import sys
    raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q", __file__]))
