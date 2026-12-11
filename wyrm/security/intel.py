#------------------------------------------------------------------------------
# Wyrm — wyrm/security/intel.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Threat intel + recon from public, passive sources.

CVEs:  OSV.dev (exact package+version for JS libraries) and NVD (keyword search for servers/CMS).
Recon: crt.sh certificate transparency (subdomains), Wayback Machine CDX (historic URLs),
       robots.txt / sitemap.xml / security.txt of the target.
"""
from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET

import requests

from . import safexml

UA = {"User-Agent": "Wyrm/0.2 (security testing browser)"}
TIMEOUT = 20


# ------------------------------------------------------------------ CVEs
def cves_osv(package: str, version: str, ecosystem: str = "npm") -> list[dict]:
    """Known vulnerabilities for an exact package+version from OSV.dev. OSV covers many ecosystems (npm, PyPI,
    Go, Maven, RubyGems, Packagist, crates.io, NuGet…) with no rate limit, so it's preferred over NVD when the
    component maps to a package. Defaults to npm for backward compatibility."""
    r = requests.post("https://api.osv.dev/v1/query",
                      json={"package": {"name": package, "ecosystem": ecosystem}, "version": version},
                      headers=UA, timeout=TIMEOUT)
    r.raise_for_status()
    out = []
    for v in r.json().get("vulns", []):
        aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
        sev = (v.get("database_specific") or {}).get("severity", "")
        # a numeric CVSS base score, when OSV carries one, so ranking can sort by it alongside NVD results
        score = None
        for s in v.get("severity", []) or []:
            if str(s.get("type", "")).startswith("CVSS") and s.get("score"):
                m = re.search(r"(\d+(?:\.\d+)?)\s*$", str(s["score"]))  # may be a vector or a bare number
                if m:
                    try:
                        score = float(m.group(1))
                    except ValueError:
                        pass
        out.append({"id": aliases[0] if aliases else v["id"], "ghsa": v["id"],
                    "summary": v.get("summary") or v.get("details", "")[:200],
                    "severity": sev.lower(), "score": score,
                    "url": f"https://osv.dev/vulnerability/{v['id']}"})
    return out


CPE_PRODUCT = {"apache": "http_server", "httpd": "http_server", "microsoft-iis": "internet_information_services",
               "iis": "internet_information_services", "php": "php", "openssl": "openssl", "nginx": "nginx",
               "wordpress": "wordpress", "drupal": "drupal", "joomla!": "joomla\\!", "express": "express",
               "tomcat": "tomcat", "apache-coyote": "tomcat", "lighttpd": "lighttpd", "openresty": "openresty"}


def cves_nvd(product: str, version: str) -> list[dict]:
    # CPE "virtual match" understands version ranges, unlike keyword search
    cpe_product = CPE_PRODUCT.get(product.lower(), re.sub(r"[^a-z0-9_]", "_", product.lower()))
    r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                     params={"virtualMatchString": f"cpe:2.3:a:*:{cpe_product}:{version}", "resultsPerPage": 50},
                     headers=UA, timeout=TIMEOUT)
    if r.status_code in (403, 429):
        raise RuntimeError("NVD rate limit hit; wait 30 seconds and retry")
    r.raise_for_status()
    out = []
    for item in r.json().get("vulnerabilities", []):
        c = item["cve"]
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        score, sev = None, ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m = (c.get("metrics") or {}).get(key)
            if m:
                score = m[0]["cvssData"].get("baseScore")
                sev = (m[0]["cvssData"].get("baseSeverity") or m[0].get("baseSeverity") or "").lower()
                break
        out.append({"id": c["id"], "summary": desc[:300], "severity": sev, "score": score,
                    "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}"})
    out.sort(key=lambda x: -(x.get("score") or 0))
    return out


def lookup_cves(tech: dict) -> list[dict]:
    if not tech.get("version"):
        raise RuntimeError("Version unknown; can't match CVEs reliably")
    if tech.get("npm"):
        return cves_osv(tech["npm"], tech["version"])
    return cves_nvd(tech["name"], tech["version"])


# Detected-component name (lowercase, as techdetect/analyzer emit it) -> (OSV ecosystem, package name).
# OSV has no rate limit and covers many ecosystems, so mapping a component here means its library CVEs come
# from OSV instead of a throttled NVD keyword/CPE query — and it extends coverage past JavaScript (npm) to
# Python, Ruby, PHP, Java, Go, Rust… Anything not mapped falls back to NVD's CPE version-range match.
OSV_PACKAGES = {
    # JavaScript / npm
    "jquery": ("npm", "jquery"), "jquery-ui": ("npm", "jquery-ui"),
    "react": ("npm", "react"), "angularjs": ("npm", "angular"), "angular": ("npm", "@angular/core"),
    "vue.js": ("npm", "vue"), "vue": ("npm", "vue"), "lodash": ("npm", "lodash"),
    "moment.js": ("npm", "moment"), "moment": ("npm", "moment"), "bootstrap": ("npm", "bootstrap"),
    "dompurify": ("npm", "dompurify"), "handlebars": ("npm", "handlebars"),
    "underscore.js": ("npm", "underscore"), "underscore": ("npm", "underscore"),
    "next.js": ("npm", "next"), "nuxt.js": ("npm", "nuxt"), "express": ("npm", "express"),
    "axios": ("npm", "axios"), "d3": ("npm", "d3"), "three.js": ("npm", "three"),
    "socket.io": ("npm", "socket.io"), "ckeditor": ("npm", "ckeditor4"), "tinymce": ("npm", "tinymce"),
    # Python / PyPI
    "django": ("PyPI", "django"), "flask": ("PyPI", "flask"), "tornado": ("PyPI", "tornado"),
    "fastapi": ("PyPI", "fastapi"), "werkzeug": ("PyPI", "werkzeug"),
    # Ruby / RubyGems
    "ruby on rails": ("RubyGems", "rails"), "rails": ("RubyGems", "rails"),
    # PHP / Packagist
    "laravel": ("Packagist", "laravel/framework"), "symfony": ("Packagist", "symfony/symfony"),
    "drupal": ("Packagist", "drupal/core"),
    # Java / Maven
    "spring": ("Maven", "org.springframework:spring-core"),
    "spring framework": ("Maven", "org.springframework:spring-core"),
}


def enrich_stack(techs: list[dict], throttle: bool = True, nvd_cap: int = 8) -> dict:
    """Automatically find known CVEs for every detected technology that has a version, across the whole stack.

    Each component is matched against OSV.dev when it maps to a package ecosystem (no rate limit, many languages),
    otherwise against NVD's CPE version-range match (servers, CMS). The combined CVE set is de-duplicated and
    ranked by real-world risk — CISA KEV first, then EPSS probability, then CVSS — reusing secsearch._enrich.

    Returns {"components": [{name, version, source, cves:[ids], error?}],
             "cves": [ranked cve dicts, each with "affects": [component strings]],
             "errors": [str]}. Partial results survive a single source failing. Pure lookups — nothing is sent
    to the target (the versions were already detected); safe to run automatically."""
    from . import secsearch
    components: list[dict] = []
    by_id: dict[str, dict] = {}
    errors: list[str] = []
    nvd_used = 0
    for t in techs:
        name, ver = (t.get("name") or "").strip(), (t.get("version") or "").strip()
        if not name or not ver:
            continue
        eco_pkg = OSV_PACKAGES.get(name.lower())
        if not eco_pkg and t.get("npm"):
            eco_pkg = ("npm", t["npm"])
        try:
            if eco_pkg:
                cves = cves_osv(eco_pkg[1], ver, eco_pkg[0])
                source = eco_pkg[0]
            else:
                if nvd_used >= nvd_cap:         # keyless NVD is slow (5 req/30s); don't stall on a huge stack
                    components.append({"name": name, "version": ver, "cves": [], "skipped": True})
                    continue
                if throttle and nvd_used:
                    time.sleep(6.5)             # stay under NVD's keyless rate limit between queries
                cves = cves_nvd(name, ver)
                source = "NVD"
                nvd_used += 1
        except Exception as e:  # noqa: BLE001
            components.append({"name": name, "version": ver, "cves": [], "error": str(e)})
            errors.append(f"{name} {ver}: {e}")
            continue
        who = f"{name} {ver}"
        components.append({"name": name, "version": ver, "source": source, "cves": [c["id"] for c in cves]})
        for c in cves:
            cid = c.get("id")
            if not cid:
                continue
            if cid in by_id:
                if who not in by_id[cid]["affects"]:
                    by_id[cid]["affects"].append(who)
            else:
                c = dict(c)
                c.setdefault("score", None)
                c["affects"] = [who]
                by_id[cid] = c
    ranked = list(by_id.values())
    if ranked:
        secsearch._enrich(ranked, errors)       # adds kev/epss, sorts KEV -> EPSS -> CVSS in place
    return {"components": components, "cves": ranked, "errors": errors}


# ------------------------------------------------------------------ recon
def _get_json(url, params=None, timeout=45, tries=3):
    """GET JSON with retries on the transient errors these public services throw (crt.sh loves a 502)."""
    last = "request failed"
    for i in range(tries):
        try:
            r = requests.get(url, params=params, headers=UA, timeout=timeout)
            if r.status_code in (429, 500, 502, 503, 504):
                last = f"{r.status_code} {r.reason}"
                time.sleep(1.5 * (i + 1))
                continue
            r.raise_for_status()
            return r.json()
        except requests.RequestException as e:
            last = str(e)
            time.sleep(1.0 * (i + 1))
    raise RuntimeError(last)


def _add_hosts(names: set, values, domain: str):
    for n in values:
        n = n.strip().lower().lstrip("*.")
        if n.endswith(domain) and " " not in n:
            names.add(n)


def subdomains_crtsh(domain: str) -> list[str]:
    """Subdomains from certificate transparency. Tries crt.sh (best coverage) with retries, then falls back to
    certspotter (keyless) — so a crt.sh 502/overload doesn't fail the whole lookup."""
    names: set[str] = set()
    crt_err = None
    try:  # 1) crt.sh
        for row in _get_json("https://crt.sh/", {"q": f"%.{domain}", "output": "json"}, timeout=45, tries=3):
            _add_hosts(names, row.get("name_value", "").splitlines(), domain)
    except Exception as e:  # noqa: BLE001
        crt_err = e
    if not names:  # 2) fallback: Cert Spotter (free, keyless; recent certs)
        try:
            data = _get_json("https://api.certspotter.com/v1/issuances",
                             {"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                             timeout=30, tries=2)
            for row in data:
                _add_hosts(names, row.get("dns_names", []), domain)
        except Exception as e2:  # noqa: BLE001
            if not names:
                hint = " crt.sh returns 502 when overloaded — try again in a minute." if crt_err else ""
                raise RuntimeError(f"certificate-transparency sources are temporarily unavailable "
                                   f"(crt.sh: {crt_err}; certspotter: {e2}).{hint}")
    return sorted(names, key=lambda n: (n.count("."), n))


def wayback_urls(domain: str, limit: int = 2000) -> list[dict]:
    r = requests.get("https://web.archive.org/cdx/search/cdx",
                     params={"url": f"{domain}/*", "output": "json", "fl": "original,statuscode,mimetype,timestamp",
                             "collapse": "urlkey", "limit": limit}, headers=UA, timeout=60)
    r.raise_for_status()
    rows = r.json()
    return [dict(zip(rows[0], row)) for row in rows[1:]] if rows else []


INTERESTING_URL = re.compile(r"\.(bak|old|sql|zip|tar|gz|env|log|conf|config|ini|ya?ml|json|xml|txt|php|aspx?|jsp)(\?|$)|"
                             r"admin|debug|backup|internal|api|token|redirect=|url=|next=|callback=", re.I)


def well_known(base: str) -> dict:
    """robots.txt, sitemap.xml, security.txt for an origin like https://example.com."""
    base = base.rstrip("/")
    out = {}
    for name, path in (("robots.txt", "/robots.txt"), ("security.txt", "/.well-known/security.txt"),
                       ("sitemap.xml", "/sitemap.xml")):
        try:
            r = requests.get(base + path, headers=UA, timeout=TIMEOUT)
            ok = r.ok and "<html" not in r.text[:500].lower()
            out[name] = {"status": r.status_code, "text": r.text[:200000] if ok else "", "found": ok}
        except requests.RequestException as e:
            out[name] = {"status": None, "text": "", "found": False, "error": str(e)}
    robots = out["robots.txt"]["text"]
    out["disallowed"] = [base + p.split(":", 1)[1].strip() for p in robots.splitlines()
                         if p.lower().startswith("disallow:") and p.split(":", 1)[1].strip() not in ("", "/")]
    sm = out["sitemap.xml"]["text"]
    urls = []
    if sm:
        try:
            urls = [e.text.strip() for e in safexml.fromstring(sm.encode()).iter()
                    if e.tag.endswith("loc") and e.text][:1000]
        except (ET.ParseError, safexml.XMLSecurityError):
            pass
    out["sitemap_urls"] = urls
    return out
