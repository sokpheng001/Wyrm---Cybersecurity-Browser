#------------------------------------------------------------------------------
# Wyrm — tests/test_jslibs.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Known-vulnerable front-end JS library detection (retire.js-style)."""
from wyrm.security import jslibs


def test_flags_old_jquery_filename():
    hits = jslibs.scan('<script src="/assets/jquery-3.4.1.min.js"></script>')
    assert len(hits) == 1
    assert hits[0]["library"] == "jQuery"
    assert hits[0]["version"] == "3.4.1"
    assert hits[0]["fixed"] == "3.5.0"
    assert "CVE-2020-11022" in hits[0]["note"]


def test_does_not_flag_patched_jquery():
    assert jslibs.scan('<script src="/jquery-3.5.1.min.js"></script>') == []
    assert jslibs.scan('<script src="/jquery-3.7.1.min.js"></script>') == []


def test_flags_lodash_banner_and_version():
    # banner form "lodash <...> v4.17.15"
    hits = jslibs.scan("/** @license lodash <https://lodash.com/license> v4.17.15 */")
    assert any(h["library"] == "Lodash" and h["version"] == "4.17.15" for h in hits)


def test_flags_old_bootstrap_and_angularjs():
    hits = jslibs.scan('bootstrap-4.1.3.min.css and <script src="angular-1.7.9.min.js">')
    libs = {h["library"]: h["version"] for h in hits}
    assert libs.get("Bootstrap") == "4.1.3"
    assert libs.get("AngularJS") == "1.7.9"


def test_jquery_ui_not_confused_with_jquery():
    # jquery-ui should be attributed to jQuery UI, not jQuery core
    hits = jslibs.scan('<link href="jquery-ui-1.12.1.css">')
    libs = {h["library"] for h in hits}
    assert "jQuery UI" in libs
    assert "jQuery" not in libs


def test_no_false_positive_on_bare_numbers():
    # a version-looking number not tied to a known library must not be flagged
    assert jslibs.scan("build 3.4.1 of our internal app, see v4.17.15 of the spec") == []


def test_lowest_version_wins_per_library():
    hits = jslibs.scan("jquery-3.4.1.min.js later also jquery-3.2.1.min.js")
    jq = [h for h in hits if h["library"] == "jQuery"]
    assert len(jq) == 1
    assert jq[0]["version"] == "3.2.1"   # worst (lowest) version reported


def test_flags_axios_underscore_highlight_marked():
    hits = jslibs.scan('axios/0.21.0/axios.min.js underscore-1.9.1.min.js '
                       'highlight.js/10.1.0/highlight.min.js marked-3.0.0.min.js')
    libs = {h["library"]: h for h in hits}
    assert libs["Axios"]["version"] == "0.21.0" and "CVE-2023-45857" in libs["Axios"]["note"]
    assert libs["Underscore.js"]["version"] == "1.9.1" and "CVE-2021-23358" in libs["Underscore.js"]["note"]
    assert libs["Highlight.js"]["version"] == "10.1.0" and "prototype pollution" in libs["Highlight.js"]["note"]
    assert libs["Marked"]["version"] == "3.0.0"


def test_does_not_flag_patched_new_libs():
    assert jslibs.scan("axios@1.6.2 underscore@1.13.1 highlight.js/11.9.0/ marked-4.0.12.min.js") == []


def test_passive_scanner_surfaces_vulnerable_library():
    from wyrm.security.audit import passive
    out = passive.check_response(
        "https://app.test/",
        {"headers": {"content-type": "text/html"}, "status": 200,
         "text": '<script src="/static/jquery-1.8.3.min.js"></script>'})
    hits = [f for f in out if "vulnerable JS library" in f["title"]]
    assert hits
    assert hits[0]["severity"] == "medium"
    assert "jQuery 1.8.3" in hits[0]["title"]
