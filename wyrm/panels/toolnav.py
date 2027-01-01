#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/toolnav.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Security panel navigation model: how tools are grouped, described and found.

The panel has many tools, some nested (Tools → Repeater, Scanner → nuclei). The nav keeps every group short
(≤ 4 items), lets people pin the tools they use, collapse groups they don't, and search across all tools,
nested ones included. This module has no Qt so it can be unit tested."""
from __future__ import annotations

# Nav groups, top to bottom, following a testing workflow: protect → map → watch traffic → scan → test → report.
GROUPS: list[tuple[str, list[str]]] = [
    ("PROTECTION", ["Shields"]),
    ("RECON", ["Overview", "Site map", "Recon"]),
    ("NETWORK", ["Traffic", "Proxy", "WebSocket", "API & WebSocket"]),
    ("SCANNING", ["Scanner", "Audit", "DOM Analysis", "OOB Interactions"]),
    ("MANUAL", ["Tools", "Intruder", "Workflows", "Session / auth"]),
    ("FINDINGS", ["Findings"]),
    ("ADD-ONS", ["Add-ons"]),   # add-on-provided tabs are appended to this group at runtime
]

# Two workspaces. Red (offense) is the full toolset above. Blue (defense) is the defender's own role of work:
# the Defense tab (hardening report + asset watch), plus the passive assessment and findings it builds on.
GROUPS_BLUE: list[tuple[str, list[str]]] = [
    ("DEFENSE", ["Defense"]),
    ("ASSESS", ["Overview", "Site map"]),
    ("PROTECTION", ["Shields"]),
    ("FINDINGS", ["Findings"]),
]


def groups_for_mode(mode: str) -> list[tuple[str, list[str]]]:
    """Fresh (copied) nav groups for the chosen workspace: 'blue' = defense, anything else = red/offense."""
    base = GROUPS_BLUE if mode == "blue" else GROUPS
    return [(t, list(items)) for t, items in base]


PINNED = "PINNED"

# name -> (one-line description shown on hover, extra search keywords)
TOOL_INFO: dict[str, tuple[str, str]] = {
    "Shields": ("What was blocked on this page, and all protection settings",
                "block ads trackers privacy https fingerprint protection"),
    "Overview": ("Passive security grade of the open page: headers, cookies, TLS",
                 "grade headers csp hsts cookies analyze page"),
    "Defense": ("Blue-team workspace: hardening report + asset exposure watch (defend your own systems)",
                "defense blue team harden remediation fix asset monitor kev exposure defend"),
    "Site map": ("Hosts and paths seen while browsing, page links, robots.txt and sitemap.xml",
                 "tree paths crawl robots sitemap links"),
    "Recon": ("Subdomains (crt.sh), archived URLs (Wayback), well-known files, ProjectDiscovery Chaos",
              "subdomain crt wayback chaos osint bug bounty security.txt"),
    "Traffic": ("Every request the browser makes, filterable, with per-site focus",
                "requests http history log network"),
    "Proxy": ("Full HTTPS history with bodies, and response interception (hold, edit, forward)",
              "mitm intercept history burp forward http2"),
    "WebSocket": ("Live WebSocket frames, with frame editing (hold, edit, forward or drop)",
                  "ws socket frames intercept"),
    "API & WebSocket": ("Live fetch/XHR calls (with bodies) and WebSocket frames captured from pages",
                        "api xhr fetch json graphql capture"),
    "Scanner": ("Technologies, JS recon, port scan, CORS and clickjacking tests, ProjectDiscovery tools",
                "tech wappalyzer js secrets port nmap cors clickjacking nuclei httpx"),
    "Audit": ("Active vulnerability scan of a request or a whole site (SQLi, XSS, SSRF…)",
              "active scan sqli nosql ldap xpath xss csrf ssrf ssti xxe crlf methods trace injection vulnerability site"),
    "DOM Analysis": ("Passive DOM-XSS source and sink scan of the open page",
                     "dom xss sink source javascript"),
    "OOB Interactions": ("Callback listener with unique payload URLs for blind bugs",
                         "oob out-of-band collaborator interactsh dns blind callback"),
    "Tools": ("Repeater, Decoder, JWT, Hash, Match & Replace, Comparer, Sequencer, GraphQL, API Authz, Smuggle, Cache Poison, Cache Deception, Host Header, CORS, Deserialize, File → RCE, SSTI, XXE, NoSQL, Open Redirect, CSRF, CVE Exploits, Password Spray, AI Triage",
              "repeater decoder jwt hash utilities graphql api authz bola mass assignment smuggle desync "
              "cache poisoning unkeyed header cache deception host header injection reset link"),
    "Intruder": ("Scope-gated, rate-limited payload testing of one request",
                 "fuzz brute payload wordlist attack"),
    "Workflows": ("Automation pipelines that run on live proxy traffic",
                  "automation pipeline macro rules"),
    "Session / auth": ("Login macro with automatic re-login when the session expires",
                       "session login auth cookie token macro"),
    "Findings": ("Engagement findings and report export",
                 "report issues vulnerabilities export"),
    "Add-ons": ("Install, enable or disable and inspect Wyrm add-ons",
                "extensions plugins addons"),
}

# Tools nested inside a tab: tab -> {sub-tool name: (description, keywords)}
SUBTOOLS: dict[str, dict[str, tuple[str, str]]] = {
    "Tools": {
        "Decoder": ("Encode and decode Base64, URL, hex, HTML and more", "encode decode base64 url hex html"),
        "JWT": ("Decode a JSON Web Token and check its signature setup", "jwt token json web token"),
        "Hash": ("Hash text with MD5, SHA-1, SHA-256 and more", "hash md5 sha digest"),
        "Repeater": ("Edit and resend one HTTP request", "resend request http edit send curl"),
        "Match & Replace": ("Rewrite requests and responses on the fly", "rewrite rules replace header"),
        "Comparer": ("Diff two requests or responses", "diff compare"),
        "Sequencer": ("Measure how random session tokens are", "random entropy token"),
        "GraphQL": ("Assess a GraphQL endpoint — introspection, field suggestions, batching amplification, CSRF, "
                    "query-depth / complexity DoS",
                    "graphql introspection schema clairvoyance batching alias amplification csrf api depth "
                    "complexity cost dos denial of service"),
        "API Authz": ("Test API authorization from an imported spec — BOLA/IDOR id swaps, multi-session replay, "
                      "mass assignment",
                      "api authz authorization bola idor broken object level mass assignment openapi swagger "
                      "postman graphql spec import privilege escalation owasp api1 api3 replay session multi-session"),
        "Smuggle": ("Confirm a suspected HTTP request-smuggling desync with a non-destructive CL.TE/TE.CL timing probe",
                    "smuggle smuggling desync request http cl.te te.cl transfer-encoding content-length "
                    "timing confirm kettle front-end back-end proxy"),
        "Cache Poison": ("Prove web cache poisoning — unkeyed header reflected and served from a cache-busted key",
                         "cache poisoning poison unkeyed header x-forwarded-host x-forwarded-scheme reflect "
                         "cacheable cdn varnish cache-buster canary served victim proof confirm portswigger"),
        "Cache Deception": ("Prove web cache deception — a private authenticated page cached under a crafted path",
                            "cache deception private authenticated page cached crafted path extension css js "
                            "static omer gil account session marker leak cacheable cdn proof confirm"),
        "Host Header": ("Prove a spoofed Host reaches a sensitive sink — redirect, Set-Cookie or reset-link",
                        "host header injection x-forwarded-host spoof redirect location set-cookie password reset "
                        "poisoning open redirect absolute link sink reflect proof"),
        "CORS": ("Probe CORS trust — forged Origins (arbitrary/null/prefix/subdomain/http) vs ACAO + credentials",
                 "cors cross-origin resource sharing access-control-allow-origin acao allow-credentials acac "
                 "origin reflection null wildcard misconfiguration arbitrary origin account takeover preflight"),
        "Deserialize": ("Prove insecure deserialization → RCE with a benign OOB callback (no destructive command)",
                        "deserialization insecure deserialize rce gadget ysoserial phpggc pickle java php dotnet "
                        "node-serialize ruby marshal unserialize readObject oob callback proof scope-gated"),
        "File → RCE": ("Chain a file-read/write primitive to RCE — read secrets that unlock it, or a benign write proof",
                       "file read write lfi path traversal rce chain etc passwd ssh key secret_key app_key env "
                       "aws credentials wp-config tomcat upload webshell oob callback escalation proof scope-gated"),
        "SSTI": ("Confirm server-side template injection with an arithmetic differential, fingerprint the engine, "
                 "then a benign OOB RCE gadget",
                 "ssti server-side template injection jinja2 twig freemarker velocity smarty mako erb ejs "
                 "thymeleaf razor nunjucks handlebars arithmetic 7*7 differential evaluate reflect engine "
                 "fingerprint rce gadget oob callback proof scope-gated portswigger"),
        "XXE": ("Prove XML external-entity injection — blind OOB callback, in-band file read, or exfil DTD",
                "xxe xml external entity injection doctype dtd entity system file:// etc passwd win.ini "
                "oob callback blind parameter entity exfiltration xinclude svg file disclosure ssrf "
                "billion laughs scope-gated proof confirm portswigger owasp"),
        "NoSQL": ("Prove NoSQL/MongoDB injection — operator injection, auth bypass, $regex blind extraction",
                  "nosql nosqli mongodb mongo injection operator $ne $gt $regex $where json authentication "
                  "bypass login no password blind extraction regex anchor boolean oracle owasp scope-gated "
                  "proof confirm portswigger"),
        "Open Redirect": ("Confirm an unvalidated redirect — fire bypass payloads with a canary host and resolve "
                          "where each response would send a victim",
                          "open redirect unvalidated redirect url next return redirect_uri bypass canary "
                          "scheme-relative backslash userinfo location header meta refresh javascript location "
                          "oauth token theft phishing ssrf proof confirm portswigger"),
        "CSRF": ("Confirm a cross-site request forgery — weigh the defenses, then build the auto-submitting "
                 "form / credentialed-fetch PoC",
                 "csrf cross-site request forgery xsrf anti-csrf token samesite cookie guard header "
                 "x-requested-with auto-submit form fetch credentials include poc proof state-changing "
                 "post put patch delete forge attacker page portswigger"),
        "CVE Exploits": ("Rank a CVE by KEV/EPSS and pin the concrete public exploits — Exploit-DB refs + top GitHub PoCs",
                         "cve exploit matching kev epss cvss cisa known exploited exploit-db poc proof-of-concept "
                         "github nomi-sec maturity weaponized ranked pinned public exploit lookup"),
        "Password Spray": ("Lockout-aware password spray — one password across all accounts per round, halts on lockout",
                           "password spray spraying credential stuffing login brute force lockout policy "
                           "account takeover authorized scope-gated low-and-slow baseline classify"),
        "Exploit": ("Prove impact on an in-scope target — blind SQLi extraction and SSRF reach (authorized only)",
                    "exploit sqli ssrf proof blind extraction impact red team"),
        "AI Triage": ("AI-assisted review of a request with any AI model (scope-gated, you approve)",
                      "ai llm triage openai gpt gemini claude ollama local model"),
    },
}


# Sub-tools grouped for the Tools tab's vertical sidebar (caption -> ordered tool names), top to bottom.
# This is the single source of truth for how the sidebar is organised; tools.py builds the rows from it.
SUBTOOL_GROUPS: dict[str, list[tuple[str, list[str]]]] = {
    "Tools": [
        ("UTILITIES", ["Decoder", "JWT", "Hash", "Comparer", "Sequencer", "Match & Replace"]),
        ("HTTP", ["Repeater", "Smuggle", "Host Header"]),
        ("CACHE", ["Cache Poison", "Cache Deception"]),
        ("ACCESS", ["API Authz", "CORS", "CSRF", "Password Spray"]),
        ("INJECTION", ["GraphQL", "Deserialize", "File → RCE", "SSTI", "XXE", "NoSQL", "Open Redirect"]),
        ("EXPLOIT", ["CVE Exploits", "Exploit", "AI Triage"]),
    ],
}


def subtool_groups(tab: str, available: list[str]) -> list[tuple[str, list[str]]]:
    """Grouped sidebar sections for `tab`, filtered to the tools that actually exist, in group order.
    Any available tool not listed in a group is appended to a trailing 'MORE' section, so a newly added
    tool is never silently hidden from the sidebar even if SUBTOOL_GROUPS wasn't updated for it."""
    avail = list(available)
    seen: set[str] = set()
    out: list[tuple[str, list[str]]] = []
    for caption, names in SUBTOOL_GROUPS.get(tab, []):
        rows = [n for n in names if n in avail]
        seen.update(rows)
        if rows:
            out.append((caption, rows))
    leftover = [n for n in avail if n not in seen]
    if leftover:
        out.append(("MORE", leftover))
    return out


def entry(label: str, tab: str, sub: str = "", desc: str = "", keys: str = "") -> dict:
    return {"label": label, "tab": tab, "sub": sub, "desc": desc,
            "hay": " ".join((label, tab, desc, keys)).lower()}


def base_entries(tab_names) -> list[dict]:
    """One entry per tab plus one per nested sub-tool (only for tabs that exist)."""
    names = list(tab_names)
    out = []
    for n in names:
        desc, keys = TOOL_INFO.get(n, ("", ""))
        out.append(entry(n, n, "", desc, keys))
    for tab, subs in SUBTOOLS.items():
        if tab in names:
            for s, (desc, keys) in subs.items():
                out.append(entry(s, tab, s, desc, keys))
    return out


def search(entries: list[dict], query: str, limit: int = 30) -> list[dict]:
    """Entries whose text contains every word of `query`, best first: label prefix, then label word, then
    anywhere in the description or keywords. Ties keep their original order."""
    words = query.lower().split()
    if not words:
        return []
    ranked = []
    for i, e in enumerate(entries):
        if not all(w in e["hay"] for w in words):
            continue
        lab = e["label"].lower()
        if lab.startswith(words[0]):
            score = 0
        elif any(part.startswith(words[0]) for part in lab.replace("/", " ").split()):
            score = 1
        elif all(w in lab for w in words):
            score = 2
        else:
            score = 3
        ranked.append((score, i, e))
    ranked.sort(key=lambda t: (t[0], t[1]))
    return [e for _s, _i, e in ranked[:limit]]


def sections(groups, pinned, collapsed=()) -> list[tuple[str, list[str], bool]]:
    """What the nav shows, in order: (caption, item names, collapsed?). Pinned tools move into a PINNED group
    at the top (only when there are any); empty groups are dropped."""
    names = {n for _t, items in groups for n in items}
    pins = [n for n in pinned if n in names]
    out = [(PINNED, pins, PINNED in collapsed)] if pins else []
    for title, items in groups:
        rest = [n for n in items if n not in pins]
        if rest:
            out.append((title, rest, title in collapsed))
    return out
