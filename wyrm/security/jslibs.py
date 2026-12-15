#------------------------------------------------------------------------------
# Wyrm — wyrm/security/jslibs.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Detect known-vulnerable front-end JavaScript library versions in a response (retire.js-style).

We only flag when a version is positively tied to the library — a versioned filename/URL
(``jquery-3.4.1.min.js``, ``lodash@4.17.15``, ``bootstrap/4.3.1/``) or a library banner
(``/*! jQuery v3.4.1``, ``@license AngularJS v1.7.9``) — and that version is below a curated
"fixed in" threshold. That keeps false positives near zero on well-maintained sites.
"""
from __future__ import annotations

import re


def _ver(s: str) -> tuple:
    """'3.4.1' -> (3, 4, 1); missing parts are 0. Non-numeric parts stop the parse."""
    out = []
    for part in s.split(".")[:4]:
        m = re.match(r"\d+", part)
        if not m:
            break
        out.append(int(m.group(0)))
    while len(out) < 3:
        out.append(0)
    return tuple(out)


# Each entry: display name, a regex capturing the version right after the library token (group 1),
# the first FIXED version (anything strictly below is flagged), and a short advisory.
# The regexes require a separator + an optional 'v' + a dotted number, so the version must be bound to
# the library name (not just any number on the page).
_LIBS = [
    ("jQuery",
     re.compile(r"(?i)\bjquery(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "3.5.0", "jQuery < 3.5.0 has XSS via htmlPrefilter (CVE-2020-11022 / CVE-2020-11023); "
              "< 3.4.0 also has prototype pollution in $.extend (CVE-2019-11358)."),
    ("jQuery UI",
     re.compile(r"(?i)\bjquery[.\-]ui[-@/ ]v?(\d+\.\d+\.\d+)"),
     "1.13.0", "jQuery UI < 1.13.0 has XSS in several widgets (CVE-2021-41182/41183/41184)."),
    ("AngularJS",
     re.compile(r"(?i)\bangular(?:js)?[-@/ ]v?(1\.\d+\.\d+)"),
     "1.8.0", "AngularJS 1.x (< 1.8.0) has multiple sandbox-escape / XSS issues and is end-of-life."),
    ("Bootstrap",
     re.compile(r"(?i)\bbootstrap(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "4.3.1", "Bootstrap < 4.3.1 (and 3.x < 3.4.1) has XSS in data-* attributes (CVE-2019-8331)."),
    ("Lodash",
     re.compile(r"(?i)\blodash(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "4.17.21", "Lodash < 4.17.21 is affected by prototype pollution (CVE-2019-10744 / CVE-2020-8203)."),
    ("Moment.js",
     re.compile(r"(?i)\bmoment(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "2.29.4", "Moment.js < 2.29.4 has ReDoS and path-traversal issues (CVE-2022-31129 / CVE-2022-24785)."),
    ("Handlebars",
     re.compile(r"(?i)\bhandlebars(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "4.7.7", "Handlebars < 4.7.7 is affected by prototype pollution leading to RCE (CVE-2019-20920)."),
    ("DOMPurify",
     re.compile(r"(?i)\bdompurify(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "2.4.0", "DOMPurify < 2.4.0 has known mutation-XSS sanitizer bypasses."),
    ("Axios",
     re.compile(r"(?i)\baxios(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "1.6.0", "Axios < 1.6.0 leaks credentials / is open to SSRF by following cross-host redirects "
              "(CVE-2023-45857); older 0.x also has SSRF and ReDoS (CVE-2020-28168 / CVE-2021-3749)."),
    ("Underscore.js",
     re.compile(r"(?i)\bunderscore(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "1.12.1", "Underscore < 1.12.1 allows arbitrary code execution via its template function (CVE-2021-23358)."),
    ("Highlight.js",
     re.compile(r"(?i)\bhighlight\.?js[-@/ ]v?(\d+\.\d+\.\d+)"),
     "10.4.1", "Highlight.js < 10.4.1 is affected by prototype pollution (CVE-2020-26237)."),
    ("Marked",
     re.compile(r"(?i)\bmarked(?:\.min)?[-@/ ]v?(\d+\.\d+\.\d+)"),
     "4.0.10", "Marked < 4.0.10 has regular-expression denial of service (CVE-2022-21680 / CVE-2022-21681)."),
]

# Banners sometimes write "jQuery v3.4.1" with a space and capital name — also catch that generic form.
_BANNER = {
    "jQuery": re.compile(r"jQuery\s+v?(\d+\.\d+\.\d+)"),
    "AngularJS": re.compile(r"AngularJS\s+v?(1\.\d+\.\d+)"),
    "Bootstrap": re.compile(r"Bootstrap\s+v?(\d+\.\d+\.\d+)"),
    "Lodash": re.compile(r"[Ll]odash[^\n]{0,40}?\bv?(\d+\.\d+\.\d+)"),
    "Handlebars": re.compile(r"Handlebars\s+v?(\d+\.\d+\.\d+)"),
}


def scan(text: str) -> list[dict]:
    """Return a list of {library, version, fixed, note} for each vulnerable library found. One entry per
    library (the lowest/worst version seen wins)."""
    if not text:
        return []
    fixed_map = {name: (fixed, note) for name, _rx, fixed, note in _LIBS}
    found: dict[str, tuple] = {}   # library -> version tuple (keep the lowest)

    def consider(name: str, vstr: str):
        v = _ver(vstr)
        fixed, _note = fixed_map[name]
        if v < _ver(fixed) and (name not in found or v < found[name][0]):
            found[name] = (v, vstr)

    for name, rx, _fixed, _note in _LIBS:
        for m in rx.finditer(text):
            consider(name, m.group(1))
    for name, rx in _BANNER.items():
        for m in rx.finditer(text):
            consider(name, m.group(1))

    out = []
    for name, (_v, vstr) in found.items():
        fixed, note = fixed_map[name]
        out.append({"library": name, "version": vstr, "fixed": fixed, "note": note})
    out.sort(key=lambda d: d["library"])
    return out
