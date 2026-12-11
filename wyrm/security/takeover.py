#------------------------------------------------------------------------------
# Wyrm — wyrm/security/takeover.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Developer: Kim (subdomain takeover detection)
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Subdomain-takeover check for AUTHORIZED, in-scope hosts (fingerprint-based, like subjack / can-i-take-over-xyz).

A subdomain whose DNS CNAME points at a third-party service (GitHub Pages, Heroku, S3, …) that no longer has the
site claimed can be "taken over": anyone who registers that name on the service then controls the subdomain. For
each host this:
  1. follows the CNAME chain (DNS-over-HTTPS);
  2. if the final target belongs to a known service, fetches http(s)://host and looks for that service's
     "unclaimed" fingerprint in the response;
  3. reports **likely takeover** only when the CNAME service AND the unclaimed fingerprint both match, and
     **dangling CNAME — check manually** when a CNAME target doesn't resolve at all.

It makes one ordinary web request per host, so the caller scope-gates it. Fingerprints follow the public
can-i-take-over-xyz project; a positive result is a lead to verify by hand, never proof.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from . import doh

META = {"key": "takeover", "name": "Subdomain takeover",
        "desc": "Find dangling CNAMEs pointing at unclaimed third-party services",
        "active": True, "takes": "hosts"}

_TIMEOUT = 8
_MAX_HOSTS = 200
_WORKERS = 8

# service: (CNAME substrings that indicate it, response fingerprint that indicates the name is UNCLAIMED)
_SERVICES = {
    "GitHub Pages": ((".github.io",), ("There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/) you must provide an index.html file")),
    "Heroku": (("herokuapp.com", "herokussl.com", "herokudns.com"), ("No such app", "herokucdn.com/error-pages/no-such-app.html")),
    "AWS S3": (("s3.amazonaws.com", "s3-website", ".s3.", "amazonaws.com"), ("NoSuchBucket", "The specified bucket does not exist")),
    "Microsoft Azure": (("cloudapp.net", "cloudapp.azure.com", "azurewebsites.net", "trafficmanager.net", "blob.core.windows.net", "azureedge.net", "azure-api.net"), ("404 Web Site not found", "The resource you are looking for has been removed")),
    "Fastly": (("fastly.net",), ("Fastly error: unknown domain",)),
    "Shopify": (("myshopify.com",), ("Sorry, this shop is currently unavailable", "Only one step left!")),
    "Zendesk": (("zendesk.com",), ("Help Center Closed",)),
    "Ghost": (("ghost.io",), ("The thing you were looking for is no longer here",)),
    "Surge.sh": (("surge.sh",), ("project not found",)),
    "Bitbucket": (("bitbucket.io",), ("Repository not found",)),
    "Pantheon": (("pantheonsite.io",), ("The gods are wise", "404 error unknown site")),
    "Tumblr": (("domains.tumblr.com",), ("Whatever you were looking for doesn't currently exist at this address",)),
    "Unbounce": (("unbouncepages.com",), ("The requested URL was not found on this server",)),
    "Webflow": (("proxy-ssl.webflow.com", "proxy.webflow.com", "website-files.com"), ("The page you are looking for doesn't exist or has been moved",)),
    "Netlify": (("netlify.app", "netlify.com"), ("Not Found - Request ID",)),
    "Readme.io": (("readme.io",), ("Project doesnt exist... yet!",)),
    "Wordpress": (("wordpress.com",), ("Do you want to register",)),
    "Cargo": (("cargocollective.com",), ("404 Not Found",)),
    "Teamwork": (("teamwork.com",), ("Oops - We didn't find your site.",)),
    "Helpjuice": (("helpjuice.com",), ("We could not find what you're looking for.",)),
    "Helpscout": (("helpscoutdocs.com",), ("No settings were found for this company:",)),
    "Intercom": (("custom.intercom.help",), ("This page is reserved for artistic dogs.", "Uh oh. That page doesn't exist.")),
    "Strikingly": (("s.strikinglydns.com", "strikinglydns.com"), ("But if you're looking to build your own website",)),
    "Tilda": (("tilda.ws",), ("Please renew your subscription",)),
    "Wix": (("wixdns.net",), ("Error ConnectYourDomain occurred",)),
}


def _normalize_hosts(target: str) -> list[str]:
    import re
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Enter one or more hostnames (one per line, or comma/space separated).")
    out, seen = [], set()
    for tok in re.split(r"[\s,]+", raw):
        tok = tok.strip().strip("'\"")
        if not tok:
            continue
        if "://" in tok:
            from urllib.parse import urlsplit
            tok = urlsplit(tok).hostname or ""
        tok = tok.split("/")[0].split(":")[0].strip("[]").rstrip(".").lower()
        if tok and "." in tok and tok not in seen:
            seen.add(tok)
            out.append(tok)
    if not out:
        raise ValueError("No valid hostnames found.")
    if len(out) > _MAX_HOSTS:
        raise ValueError(f"Too many hosts ({len(out)}); this check handles up to {_MAX_HOSTS} at a time.")
    return out


def _service_for(chain: list[str]) -> tuple[str, tuple] | None:
    for target in chain:
        for name, (needles, fps) in _SERVICES.items():
            if any(n in target for n in needles):
                return name, fps
    return None


def _resolves(name: str, proxies, verify) -> bool:
    return bool(doh.query(name, "A", proxies, verify) or doh.query(name, "AAAA", proxies, verify)
                or doh.query(name, "CNAME", proxies, verify))


def _fetch(host: str, proxies, verify) -> str:
    import requests
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}/", timeout=_TIMEOUT, proxies=proxies, verify=verify,
                             headers={"User-Agent": "Wyrm (takeover check)"}, allow_redirects=True)
            return r.text[:200000]
        except requests.RequestException:
            continue
    return ""


def _check_host(host: str, proxies, verify) -> dict | None:
    chain = doh.cname_chain(host, proxies, verify)
    if not chain:
        return None
    svc = _service_for(chain)
    final = chain[-1]
    if svc is None:
        # a CNAME to something that no longer resolves is a dangling pointer worth a manual look
        if not _resolves(final, proxies, verify):
            return {"title": f"Dangling CNAME on {host}", "severity": "medium",
                    "detail": f"{host} is a CNAME to {final}, which doesn't resolve. If that target can be "
                              "registered by someone else, the subdomain could be taken over. Verify by hand.",
                    "evidence": " → ".join([host] + chain), "url": f"http://{host}/"}
        return None
    name, fps = svc
    body = _fetch(host, proxies, verify)
    unclaimed = any(fp in body for fp in fps)
    target_dead = not _resolves(final, proxies, verify)
    if unclaimed or target_dead:
        why = ("the service's 'unclaimed' page was served" if unclaimed
               else "the CNAME target no longer resolves")
        return {"title": f"Likely subdomain takeover: {host} ({name})", "severity": "high",
                "detail": f"{host} points at {name} via {final}, and {why}. If the name is unclaimed on {name}, "
                          f"an attacker could claim it and serve content as {host}. Verify and reclaim or remove "
                          "the DNS record.", "evidence": " → ".join([host] + chain), "url": f"http://{host}/"}
    return {"title": f"{host} → {name} (claimed)", "severity": "info",
            "detail": f"{host} points at {name}, but the service served a normal page, so it appears claimed.",
            "evidence": " → ".join([host] + chain), "url": f"http://{host}/"}


def run(target, proxies=None, verify=True, should_stop=None, progress=None) -> dict:
    hosts = _normalize_hosts(target)
    findings: list = []
    done = 0

    def task(h):
        if should_stop and should_stop():
            return None
        return _check_host(h, proxies, verify)

    with ThreadPoolExecutor(max_workers=min(_WORKERS, len(hosts))) as ex:
        for res in ex.map(task, hosts):
            done += 1
            if progress:
                progress(int(done * 100 / len(hosts)))
            if res is not None:
                findings.append(res)
    findings.sort(key=lambda f: ("critical", "high", "medium", "low", "info").index(f["severity"]))
    takeovers = sum(1 for f in findings if f["severity"] == "high")
    dangling = sum(1 for f in findings if f["severity"] == "medium")
    summary = (f"Checked {len(hosts)} host(s): {takeovers} likely takeover(s), {dangling} dangling CNAME(s).")
    return {"target": f"{len(hosts)} host(s)", "findings": findings, "summary": summary}
