#------------------------------------------------------------------------------
# Wyrm — wyrm/security/cors.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""CORS misconfiguration prober — classify how a target's Access-Control-Allow-Origin responds to forged Origins.

A server that reflects an attacker's ``Origin`` into ``Access-Control-Allow-Origin`` (ACAO) — especially with
``Access-Control-Allow-Credentials: true`` (ACAC) — lets any website read authenticated responses on behalf of a
logged-in victim. This builds a small set of forged Origins (arbitrary site, ``null``, your-domain-as-a-prefix,
an arbitrary subdomain, and an http downgrade), and classifies the ACAO/ACAC the server returns for each.

Pure logic here (origin generation + classification); the panel sends the requests, scope-gated and
non-destructive — it only sets an ``Origin`` header and reads the CORS response headers, never changing data.
"""
from __future__ import annotations

from urllib.parse import urlparse

__all__ = ["ATTACKER", "probe_origins", "classify", "classify_preflight", "verdict", "RANK", "send", "preflight"]

# A fixed, obviously-attacker marker domain used in the forged origins (never a real site).
ATTACKER = "wyrm-cors-probe.example"

# severity key -> (rank, human label). Higher rank = worse; used to pick the worst probe and to colour the UI.
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "safe": 0}


def _registrable(host: str) -> str:
    """Naive registrable domain (last two labels). Good enough to build a sibling-subdomain probe."""
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def probe_origins(url: str) -> list[dict]:
    """Build the forged Origins to try against ``url``. Each is {origin, label, note}. An empty host yields []."""
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return []
    reg = _registrable(host)
    out = [
        {"origin": f"https://{ATTACKER}", "label": "Arbitrary origin",
         "note": "An unrelated attacker site. If it is reflected, any website can read responses."},
        {"origin": "null", "label": "Null origin",
         "note": "The Origin a sandboxed iframe or a redirect sends — trivially forged by an attacker page."},
        {"origin": f"https://{host}.{ATTACKER}", "label": "Your domain as a prefix",
         "note": "Bypasses a naive startsWith()/contains() check that only looks for your domain at the start."},
        {"origin": f"https://wyrmcorsprobe.{reg}", "label": "Arbitrary subdomain",
         "note": "A made-up subdomain of your registrable domain — reflected means every subdomain is trusted "
                 "(dangerous if any subdomain can be taken over)."},
    ]
    if url.lower().startswith("https://"):
        out.append({"origin": f"http://{host}", "label": "Insecure (http) origin",
                    "note": "The same site over plain http. Reflected means an http origin can read https responses."})
    return out


def _acac(headers: dict) -> bool:
    for k, v in headers.items():
        if str(k).lower() == "access-control-allow-credentials":
            return str(v).strip().lower() == "true"
    return False


def _acao(headers: dict) -> str:
    for k, v in headers.items():
        if str(k).lower() == "access-control-allow-origin":
            return str(v).strip()
    return ""


def classify(sent_origin: str, headers: dict) -> dict:
    """Classify one probe from the response headers. Returns {severity, title, detail, acao, acac, reflected}."""
    headers = headers or {}
    acao = _acao(headers)
    acac = _acac(headers)
    base = {"acao": acao, "acac": acac, "reflected": False}
    if not acao:
        return {**base, "severity": "safe", "title": "No CORS grant",
                "detail": "No Access-Control-Allow-Origin was returned for this origin — not shared cross-origin."}
    if acao == "*":
        if acac:
            return {**base, "severity": "medium", "title": "Wildcard ACAO with credentials",
                    "detail": "ACAO '*' together with Allow-Credentials: true is a misconfiguration. Browsers reject "
                              "the pair, but it signals the credentialed CORS logic is wrong — verify manually."}
        return {**base, "severity": "low", "title": "Wildcard ACAO",
                "detail": "ACAO '*' shares responses with any origin, but without credentials. Fine for truly "
                          "public data; a problem if the endpoint returns anything user-specific."}
    reflected = acao == sent_origin or (sent_origin == "null" and acao == "null")
    if reflected and sent_origin == "null":
        if acac:
            return {**base, "reflected": True, "severity": "high", "title": "Trusts the null origin with credentials",
                    "detail": "ACAO: null with Allow-Credentials: true. A sandboxed iframe (Origin: null) can read "
                              "authenticated responses — exploitable from an attacker page."}
        return {**base, "reflected": True, "severity": "low", "title": "Trusts the null origin",
                "detail": "ACAO: null without credentials — limited impact, but 'null' should not be trusted."}
    if reflected:
        if acac:
            return {**base, "reflected": True, "severity": "critical",
                    "title": "Reflects the request Origin with credentials",
                    "detail": "The server echoes the forged Origin into ACAO and sets Allow-Credentials: true. Any "
                              "website can read this user's authenticated responses — full CORS account takeover of "
                              "the data this endpoint returns."}
        return {**base, "reflected": True, "severity": "medium",
                "title": "Reflects an arbitrary Origin (no credentials)",
                "detail": "The server echoes the forged Origin into ACAO but does not allow credentials. Exposes "
                          "any non-authenticated response cross-origin; still a misconfiguration to fix."}
    # ACAO is some fixed value that is not what we sent — the server pinned a specific allow-list for this probe.
    return {**base, "severity": "safe", "title": "Pinned to a fixed origin",
            "detail": f"ACAO is a fixed value ({acao}), not the forged Origin — this probe is not reflected."}


def _hdr(headers: dict, name: str) -> str:
    for k, v in headers.items():
        if str(k).lower() == name:
            return str(v).strip()
    return ""


def classify_preflight(sent_origin: str, headers: dict, req_method: str = "PUT",
                       req_header: str = "x-wyrm-probe") -> dict:
    """Classify a preflight (OPTIONS) response. A credentialed cross-origin *write* that the preflight approves is
    worse than a simple GET read, so this also inspects Access-Control-Allow-Methods / -Headers. Returns the same
    shape as classify() plus acam/acah, with a ``preflight`` flag so the UI can label it."""
    headers = headers or {}
    acao = _acao(headers)
    acac = _acac(headers)
    acam = _hdr(headers, "access-control-allow-methods")
    acah = _hdr(headers, "access-control-allow-headers")
    base = {"acao": acao, "acac": acac, "acam": acam, "acah": acah, "reflected": False, "preflight": True}
    if not acao:
        return {**base, "severity": "safe", "title": "No preflight CORS grant",
                "detail": "The server did not approve a cross-origin preflight for this origin."}
    methods = [m.strip().upper() for m in acam.split(",") if m.strip()]
    method_ok = acam.strip() == "*" or req_method.upper() in methods
    if acao == "*":
        return {**base, "severity": "low", "title": "Wildcard preflight",
                "detail": "ACAO '*' on the preflight — credentials are not allowed, so only public cross-origin "
                          "calls are possible."}
    reflected = acao == sent_origin
    base["reflected"] = reflected
    if reflected and acac and method_ok:
        return {**base, "severity": "critical", "title": f"Preflight approves a credentialed cross-origin {req_method}",
                "detail": f"The server approves a credentialed cross-origin {req_method} from the forged origin "
                          f"(Allow-Methods: {acam or '—'}). Any website can make state-changing requests as the "
                          "logged-in victim."}
    if reflected and acac:
        return {**base, "severity": "high", "title": "Preflight reflects the origin with credentials",
                "detail": f"ACAO reflects the forged origin with credentials on the preflight, though {req_method} "
                          f"isn't in Allow-Methods ({acam or '—'}). Simpler methods may still be exploitable."}
    if reflected:
        return {**base, "severity": "medium", "title": "Preflight reflects an arbitrary origin (no credentials)",
                "detail": "The preflight reflects the forged origin but without credentials."}
    return {**base, "severity": "safe", "title": "Preflight pinned to a fixed origin",
            "detail": f"ACAO is a fixed value ({acao}) on the preflight — the forged origin is not reflected."}


def verdict(results: list[dict]) -> dict:
    """The worst probe across all results (each item is {origin, label, result}). Safe when none are vulnerable."""
    worst = None
    for item in results:
        r = item.get("result") or {}
        if worst is None or RANK.get(r.get("severity", "safe"), 0) > RANK.get(worst["result"].get("severity", "safe"), 0):
            worst = item
    if worst is None:
        return {"vulnerable": False, "severity": "safe", "worst": None}
    sev = worst["result"].get("severity", "safe")
    return {"vulnerable": RANK.get(sev, 0) >= RANK["medium"], "severity": sev, "worst": worst}


def send(url: str, origin: str, proxies=None, verify: bool = True, timeout: float = 15) -> dict:
    """GET ``url`` with the forged ``Origin`` header (no redirects); return {status, headers}. Headers carry the
    CORS response (ACAO/ACAC) we classify."""
    import requests  # local import keeps the pure-logic functions importable without the dependency

    r = requests.get(url, headers={"Origin": origin}, timeout=timeout, verify=verify, proxies=proxies,
                     allow_redirects=False)
    return {"status": r.status_code, "headers": dict(r.headers)}


def preflight(url: str, origin: str, req_method: str = "PUT", req_header: str = "x-wyrm-probe",
              proxies=None, verify: bool = True, timeout: float = 15) -> dict:
    """Send a CORS preflight (OPTIONS) with the forged ``origin`` and a requested method/header; return
    {status, headers}. The headers carry the preflight CORS grant (ACAO/ACAC/ACAM/ACAH) we classify."""
    import requests

    r = requests.options(url, headers={"Origin": origin, "Access-Control-Request-Method": req_method,
                                       "Access-Control-Request-Headers": req_header},
                         timeout=timeout, verify=verify, proxies=proxies, allow_redirects=False)
    return {"status": r.status_code, "headers": dict(r.headers)}
