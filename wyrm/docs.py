#------------------------------------------------------------------------------
# Wyrm — wyrm/docs.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Per-tool user documentation shown at wyrm://docs (one section per Security-panel tool)."""
from __future__ import annotations

# Shared wording
_PROXY = ("The intercepting proxy: open <b>Proxy</b> and click <b>Turn on intercepting proxy</b> "
          "(it installs a local certificate and restarts Wyrm).")
_SCOPE = ("An engagement with a scope: choose <b>New engagement…</b> from the dropdown left of the address bar "
          "and enter the domains you are authorized to test.")
_AUTH = "Only test systems you own or have explicit written permission to test."

# key = tool name exactly as in toolnav.TOOL_INFO, or a sub-tool name exactly as in toolnav.SUBTOOLS["Tools"]
DOCS: dict[str, dict] = {
    # ------------------------------------------------------------------ PROTECTION
    "Shields": {
        "slug": "shields",
        "summary": "Shows what Wyrm blocked on the current page and holds every privacy and protection setting: "
                   "ad, tracker and malware blocking, fingerprinting resistance, HTTPS-Only and encrypted DNS.",
        "needs": "",
        "steps": [
            "Open the Security panel with the shield button (<kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>S</kbd>) "
            "and pick <b>Shields</b>.",
            "The top of the page shows the current site, a count of what was blocked by type, and the list of "
            "blocked requests. Double-click a row to copy its URL.",
            "If a site breaks, untick <b>Shields up for this site</b> to turn protection off for that site only.",
            "Under <b>Protection</b>, switch individual protections on or off: <b>Block ads</b>, <b>Resist "
            "fingerprinting</b>, <b>Block trackers</b>, <b>Block malware &amp; phishing</b>, <b>Smart link "
            "check</b>, <b>Block ad pop-ups</b>, <b>Strip tracking parameters</b> and <b>Remove YouTube ads</b>.",
            "Under <b>Encryption</b>, tick <b>HTTPS-Only mode</b> to upgrade every connection to HTTPS.",
            "For <b>Encrypted DNS (DNS-over-HTTPS)</b>, choose a mode (<i>On (fallback to system DNS)</i>, "
            "<i>Strict (encrypted only)</i> or <i>Off</i>) and a provider.",
            "Click <b>Update lists</b> to download the latest filter lists.",
        ],
        "tips": [
            "To study a site's ads for malvertising, turn off <b>Shields up for this site</b> rather than "
            "unticking <b>Block ads</b> globally.",
            "<b>Resist fingerprinting</b> and <b>Remove YouTube ads</b> apply to new tabs.",
            "In a Tor window this page also shows the Tor circuit, with <b>New identity</b> and "
            "<b>Disconnect Tor</b> buttons.",
        ],
        "safety": "",
    },
    # ------------------------------------------------------------------ RECON
    "Overview": {
        "slug": "overview",
        "summary": "A passive security grade for the open page: security headers, CSP, cookies, TLS, detected "
                   "technologies (with known CVEs), and secrets or endpoints found in its JavaScript.",
        "needs": "",
        "steps": [
            "Open an http(s) page, then open <b>Overview</b> in the Security panel.",
            "Click <b>Analyze this page</b>. The grade appears at the top with a one-line summary.",
            "Expand a category in the results to see each check; select a check to read its detail and evidence.",
            "Use <b>Add to findings</b> to save the selected check to the current engagement, "
            "<b>Look up CVEs</b> to search known CVEs for one detected component version, or <b>Copy</b> to copy it.",
            "Click <b>Scan stack for CVEs</b> to check every detected component at once — matched against OSV "
            "(npm, PyPI, Go, Maven, RubyGems, Packagist…) and NVD (servers/CMS), then ranked by real-world risk: "
            "CISA KEV (exploited in the wild) first, then EPSS exploit probability, then CVSS. A <b>🔥 Trending — "
            "exploited right now</b> panel is pulled to the top: the CVEs that are on CISA KEV or carry a high EPSS "
            "score, each with why it's trending (confirmed exploited, used in ransomware, newly weaponised, or high "
            "exploit probability). It's computed live from those feeds, not a static list that goes stale.",
            "Click <b>Standards</b> for an <b>OWASP Top 10 coverage</b> matrix of this target — per category: "
            "tested &amp; passed, failed (with the findings), not tested yet, or <b>manual review</b> (the categories "
            "Wyrm can't test from outside, like Insecure Design — never silently marked safe). It combines this "
            "page's passive analysis, the active Audit and the stack CVE scan, and <b>Not tested is not the same as "
            "safe</b>. The edition ships in the app (reproducible); <b>Check for newer edition</b> pings OWASP to "
            "tell you when a newer Top 10 is out.",
            "Click <b>Client-side scan</b> to read the <i>live</i> page's DOM for client-side attack surface — "
            "DOM-XSS <b>source→sink</b> flows (e.g. <code>location.hash → innerHTML</code>), <b>postMessage</b> "
            "handlers with no origin check, client-side path-traversal (CSPT) candidates, and prototype-pollution "
            "probe URLs. Results join the tree under <b>Client-side (DOM)</b> and save like any other finding. "
            "It's read-only — nothing is sent to the server; a source and a sink together is a lead, confirm it.",
            "Follow the <b>Suggested next steps</b> buttons to jump to the tool that can dig deeper.",
        ],
        "tips": [
            "Leave <b>Auto-analyze in-scope pages</b> ticked to grade every in-scope page automatically while "
            "you browse an engagement.",
            "Double-click a result to open it.",
        ],
        "safety": "",
    },
    "Site map": {
        "slug": "site-map",
        "summary": "A tree of every host and path seen while you browse, plus page links and what the site "
                   "publishes about itself in robots.txt and sitemap.xml.",
        "needs": "<b>Discover current site</b> only runs on hosts in your engagement scope.",
        "steps": [
            "Browse the target normally; hosts and paths are added to <b>Site map</b> as you go.",
            "Type in <b>Filter host / path…</b> to narrow the tree, or tick <b>In-scope only</b>.",
            "Click <b>Discover current site</b> to fetch robots.txt and sitemap.xml for the open site.",
            "Double-click an entry to open it in the browser.",
            "Click <b>Export…</b> to save the map, <b>Refresh</b> to redraw it, or <b>Clear</b> to empty it "
            "(the Traffic history is kept).",
        ],
        "tips": [
            "The counter at the bottom shows how many paths came from robots/sitemap and how many from page links.",
        ],
        "safety": "<b>Discover current site</b> sends two normal requests to the target and is scope-gated.",
    },
    "Recon": {
        "slug": "recon",
        "summary": "Passive reconnaissance for a domain: subdomains from certificate transparency logs (crt.sh), "
                   "archived URLs from the Wayback Machine, well-known files, and ProjectDiscovery Chaos "
                   "bug-bounty data.",
        "needs": "",
        "steps": [
            "Type a domain in the <b>Domain</b> box, or open the site and click <b>Use current</b>.",
            "Click a source: <b>Subdomains (crt.sh)</b>, <b>Wayback URLs</b>, "
            "<b>robots / sitemap / security.txt</b> or <b>ProjectDiscovery Chaos</b>.",
            "For Chaos, type a program name (e.g. <code>tesla</code>) or a domain, search, then double-click a "
            "program (or right-click → <b>Load subdomains</b>) to load its published subdomains.",
            "Narrow the results with <b>Filter results…</b>; tick <b>Interesting only</b> to keep URLs with "
            "parameters, backups, configs or APIs.",
            "Click <b>Copy all</b> to copy the visible results.",
        ],
        "tips": [
            "Right-click a result for <b>Open in new tab</b>, <b>Scan this host</b>, <b>Copy</b>, "
            "<b>Copy all shown</b> or <b>Add … to engagement scope</b>.",
            "Right-click a Chaos program → <b>Open program page (scope &amp; rules)</b> to read its rules first.",
        ],
        "safety": "These sources are third-party databases; no traffic goes to the target except the well-known "
                  "file lookup. Check a program's scope before testing any subdomain you find.",
    },
    # ------------------------------------------------------------------ NETWORK
    "Traffic": {
        "slug": "traffic",
        "summary": "A live log of every request the browser makes, with filters, per-site focus and quick "
                   "hand-off to Repeater, Intruder and Comparer.",
        "needs": "",
        "steps": [
            "Open <b>Traffic</b> and browse; each request appears as a row.",
            "Pick a site in the <b>Site</b> box, or click <b>Focus current site</b> to show only the open site.",
            "Type in <b>Filter URL / method…</b>, and tick <b>In-scope only</b> or <b>Hide static</b> to cut noise.",
            "Right-click a row → <b>Send to Repeater</b>, <b>Send to Intruder</b> or <b>Send to Comparer</b>. "
            "For <b>fetch / XHR</b> API calls the full request <b>body</b> (e.g. a POST's JSON) rides along "
            "automatically — no proxy needed — so you can replay it straight away.",
            "Click <b>Intercept…</b> to hold page requests: with <b>Intercept is ON</b> ticked, edit a held "
            "request and click <b>Forward</b> or <b>Drop</b> (or <b>Forward all</b>).",
            "Click <b>Clear</b> to empty the log.",
        ],
        "tips": [
            "<kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>I</kbd> opens Intercept; in it <kbd>Ctrl</kbd>+<kbd>F</kbd> "
            "forwards and <kbd>Ctrl</kbd>+<kbd>D</kbd> drops.",
            "Right-click → <b>Copy as code</b> gives the request as cURL, Python, fetch or PowerShell; "
            "<b>Copy URL</b> and <b>Open in new tab</b> are there too.",
            "Intercept here holds page loads only (links, typed URLs, forms). To hold XHR/API calls too, use "
            "<b>Intercept requests</b> in <b>Proxy</b>.",
            "Request bodies come from the in-page <b>fetch/XHR capture</b> (on by default — toggle it in <b>API &amp; "
            "WebSocket</b>). A <b>full-page form submit</b> (a navigation) isn't a fetch/XHR call, so its body only "
            "shows with the intercepting <b>Proxy</b> on.",
        ],
        "safety": "Edited or forwarded requests go to the real site. " + _AUTH,
    },
    "Proxy": {
        "slug": "proxy",
        "summary": "Wyrm's intercepting HTTPS proxy: full request/response history with bodies, full-text search, "
                   "and holding requests or responses so you can edit, forward or drop them.",
        "needs": _PROXY,
        "steps": [
            "Open <b>Proxy</b> and click <b>Turn on intercepting proxy</b>. Wyrm restarts with the proxy running.",
            "Browse the target; every request and response is captured. Search with "
            "<b>Search URL, method, status, headers, body…</b>.",
            "Tick <b>Intercept requests</b> to pause each request (XHR and API calls too). Edit it in the raw "
            "<b>Request</b> editor — method and URL on the first line, highlighted headers below, Burp-style — then "
            "click <b>Forward</b>, <b>Drop</b> or <b>Send to Repeater</b>.",
            "Tick <b>Intercept responses</b> to pause responses. Edit the response and click "
            "<b>Forward (edited)</b>, or <b>Forward unchanged</b>.",
            "Right-click a flow → <b>Send to Repeater</b>, <b>Send to Intruder</b>, <b>Scan this request</b> or "
            "<b>Send to Session macro</b>.",
            "Click <b>Export HAR</b> to save the history for other tools, or <b>Clear</b> to empty it.",
        ],
        "tips": [
            "<b>HTTP/2 (h2)</b> negotiates and intercepts HTTP/2 as well as HTTP/1.1 (experimental).",
            "Chaining to Burp or ZAP? Tick <b>Accept upstream TLS errors for this engagement</b> so their "
            "re-signed certificates are accepted.",
            "Right-click → <b>Copy as code</b> or <b>Copy URL</b> to reuse a request elsewhere.",
            "Click <b>Turn off proxy</b> when you are done.",
        ],
        "safety": "Forwarded and edited requests reach the real server. " + _AUTH,
    },
    "WebSocket": {
        "slug": "websocket",
        "summary": "A live view of every WebSocket frame, even over wss:// TLS, with frame interception: hold a "
                   "text frame, edit its payload, then forward or drop it.",
        "needs": _PROXY,
        "steps": [
            "Turn on the intercepting proxy in <b>Proxy</b>, then open <b>WebSocket</b>.",
            "Use the site; frames from every WebSocket connection appear in the list. Select one to read it.",
            "Type in <b>Filter…</b> to find specific frames.",
            "Tick <b>Intercept frames</b> to pause the next text frame.",
            "Edit the payload and click <b>Forward (edited)</b>, or click <b>Forward unchanged</b> or <b>Drop</b>.",
            "Click <b>Clear</b> to empty the list.",
        ],
        "tips": [
            "For a read-only view without the proxy, use <b>API &amp; WebSocket</b> instead.",
        ],
        "safety": "Edited frames are sent to the real server. " + _AUTH,
    },
    "API & WebSocket": {
        "slug": "api-websocket",
        "summary": "Read-only capture of fetch/XHR calls (with request and response bodies) and WebSocket "
                   "messages from the pages you browse, with no proxy needed. On by default — it also supplies the "
                   "request bodies that <b>Traffic</b> sends to Repeater.",
        "needs": "",
        "steps": [
            "Capture is <b>on by default</b>; browse and API calls appear here (untick <b>Capture API &amp; "
            "WebSocket traffic</b> to stop it).",
            "Use the site; API calls and WebSocket frames appear as rows. Select one to see its bodies.",
            "Type in <b>Filter by URL…</b> to narrow the list.",
            "Right-click an API call → <b>Send to Repeater</b> to replay or modify it.",
            "Click <b>Clear</b> to empty the list.",
        ],
        "tips": [
            "Right-click → <b>Copy as code</b> or <b>Copy URL</b>.",
            "Top-level pages and static files are not captured. Use <b>Proxy</b> for those.",
            "Rows are reported by a hook inside the page, so a hostile page can shape them. Proxy rows are the "
            "trusted source.",
        ],
        "safety": "",
    },
    # ------------------------------------------------------------------ SCANNING
    "Scanner": {
        "slug": "scanner",
        "summary": "Technology detection, JavaScript recon, a port scan, CORS and clickjacking tests, Wyrm's "
                   "built-in advanced tools (TLS audit, email spoofing posture, subdomain takeover, content "
                   "discovery), and the ProjectDiscovery tools installed on your computer.",
        "needs": "Port scan, CORS test and the active Wyrm tools (TLS audit, subdomain takeover, content "
                 "discovery) need the host in your engagement scope; the email posture check is passive. The "
                 "ProjectDiscovery tools (subfinder, httpx, katana, nuclei, naabu, dnsx…) ship inside Wyrm; every "
                 "tool is listed in the Tools picker, and any that isn't available on this machine is shown marked "
                 "<i>(not installed)</i> — select or run it and Wyrm explains how to enable it. Wyrm's own tools "
                 "need nothing installed.",
        "steps": [
            "Type a domain, URL, host:port, IP or CIDR range in <b>Target</b>, or click <b>Use current</b>. "
            "Paste it any way you like — <i>https://www.example.com/login</i> works: each tool gets the form it "
            "needs (subfinder and alterx search <i>example.com</i>, httpx and katana get the full URL).",
            "Click a check: <b>Technologies</b>, <b>JS recon</b>, <b>Port scan</b>, <b>CORS test</b>, "
            "<b>Clickjacking test</b> or <b>Framing proof-of-concept</b>.",
            "If nmap is installed, <b>Use nmap</b> is ticked; tick <b>Service versions (-sV)</b> to identify "
            "the software on each open port (slower).",
            "Pick a tool from the single <b>Tools</b> list and click <b>Run</b> (one scan at a time; "
            "<b>Stop</b> cancels it). The list is grouped: Wyrm's built-in tools (nothing to install) — "
            "<b>TLS / SSL audit</b> (weak protocols and ciphers, certificate and HSTS problems), <b>Email "
            "spoofing posture</b> (SPF / DMARC / DKIM, passive DNS only), <b>Subdomain takeover</b> (dangling "
            "CNAMEs to unclaimed services — paste several hosts) and <b>Content discovery</b> (common hidden "
            "paths: admin, backups, config, API) — followed by any <b>ProjectDiscovery</b> tools installed on "
            "your computer. The text under the list says what the chosen tool does and whether it touches the "
            "target.",
            "Select a result to read its detail; click <b>Add to findings</b> to record it.",
        ],
        "tips": [
            "Double-click a result to copy it.",
            "Without nmap, the port scan uses Wyrm's built-in scanner on the top 100 TCP ports.",
            "The ProjectDiscovery tools update themselves: new tool versions are checked daily and nuclei "
            "templates (new CVE and exposure checks) every 6 hours, while Wyrm is open. Every download is "
            "SHA-256 verified. <b>Freeze updates</b> (Settings → General) pauses this for a demo or engagement.",
            "<b>Framing proof-of-concept</b> opens a local page that frames the target, handy as report evidence.",
            "<b>Content discovery</b> is throttled and capped by design (no unthrottled brute-force): it only "
            "requests ordinary resource names and calibrates the site's not-found page first to cut noise.",
        ],
        "safety": "Port scans, CORS tests, content discovery and most ProjectDiscovery tools send traffic to the "
                  "target. " + _AUTH,
    },
    "Audit": {
        "slug": "audit",
        "summary": "An active vulnerability scanner. It fuzzes a request's parameters, path, cookies and headers "
                   "for XSS, SQL injection, command injection, SSRF, SSTI, path traversal, XXE, open redirect, "
                   "CRLF and more, plus passive checks.",
        "needs": _SCOPE + " For <b>Scan in-scope traffic</b>, the intercepting proxy must have captured traffic.",
        "steps": [
            "Send a request here: in <b>Proxy</b> right-click → <b>Scan this request</b>, or click "
            "<b>Active scan</b> in Repeater.",
            "Choose an intensity: <b>Thorough</b>, <b>Fast</b> (skips the slow time-based probe) or "
            "<b>Passive only</b> (no payloads sent).",
            "Click <b>Run scan</b>. Issues stream in with severity, parameter and confidence; click <b>Stop</b> "
            "to end early.",
            "To test a whole app, click <b>Scan in-scope traffic</b> (everything the proxy has seen), or "
            "<b>Crawl + scan</b> to spider the in-scope site first.",
            "Select an issue to read its evidence, then click <b>Add to findings</b>, or <b>Add all</b>.",
        ],
        "tips": [
            "Browse the app through the proxy before <b>Scan in-scope traffic</b> so it has requests to test.",
            "Confirm blind issues with <b>OOB Interactions</b>.",
            "Results are listed most-severe first, with a severity summary when the scan ends.",
            "The panel's intro lists every check it runs, generated from the scanner itself, so it is always "
            "current. Besides injection it covers GraphQL (introspection, batching, field suggestions, CSRF), JWT "
            "(alg:none, weak secrets), CORS, web cache poisoning and deception, host-header injection, IP-based "
            "access-control bypass, the Next.js middleware bypass (CVE-2025-29927) and exposed sensitive files.",
            "Passive checks also run as you browse: security headers and CSP (including bypassable allow-lists), "
            "cookies, SRI, secrets, known-vulnerable JavaScript libraries, MCP and AI/LLM endpoints, and a "
            "fingerprint of modern JavaScript stacks (Next.js, Nuxt, SvelteKit, Remix…) that decides which "
            "framework checks apply.",
        ],
        "safety": "Sends many attack payloads, and only to hosts in your engagement scope. Scans can change data "
                  "on the target, so prefer test environments. " + _AUTH,
    },
    "DOM Analysis": {
        "slug": "dom-analysis",
        "summary": "A passive scan of the scripts the open page already loaded. It finds DOM-XSS sources "
                   "(attacker-controllable inputs) and sinks (APIs that turn strings into code), and flags "
                   "scripts that contain both.",
        "needs": "",
        "steps": [
            "Open the page you want to check, then open <b>DOM Analysis</b>.",
            "Click <b>Analyze current page</b>.",
            "Review the source and sink counts and the flagged scripts; select an item to see where it occurs.",
            "Click <b>Add to findings</b> to record it, or <b>Copy</b> to copy it.",
        ],
        "tips": [
            "A source and a sink in one script is a lead, not proof. Confirm the flow by hand, e.g. in Repeater.",
        ],
        "safety": "",
    },
    "OOB Interactions": {
        "slug": "oob-interactions",
        "summary": "A Collaborator-style callback listener with unique payload URLs, for confirming blind "
                   "bugs (blind SSRF, blind XSS, SSTI, XXE, command injection).",
        "needs": "The target must be able to reach your computer at the <b>Reachable address</b>.",
        "steps": [
            "Open <b>OOB Interactions</b> and choose or type a <b>Reachable address</b> the target can connect to.",
            "Click <b>Start listener</b>. A unique <b>Payload URL</b> is generated.",
            "Click <b>Copy</b> and inject the URL into the target (a parameter, header, or file upload).",
            "Watch the list for incoming callbacks; a hit proves the target made the request.",
            "Click <b>New URL</b> for a fresh payload per test, so you can tell hits apart.",
        ],
        "tips": [
            "Use one URL per injection point so each callback maps to one parameter.",
        ],
        "safety": _AUTH,
    },
    # ------------------------------------------------------------------ MANUAL
    "Defense": {
        "slug": "defense",
        "summary": "The <b>Blue-team workspace</b> — the defender's side of Wyrm. Switch to it with the <b>team pill</b> "
                   "in the tab strip (BLUE TEAM / RED TEAM). Two roles: a <b>Hardening report</b> that turns the "
                   "passive analysis and stack CVEs of your own site into a prioritised 'what to fix' list (things "
                   "being exploited right now first), and an <b>Asset watch</b> that checks your domains against the "
                   "live trending-exploit feeds (CISA KEV / high EPSS).",
        "needs": "Systems you operate. Point the Defense tools at your own assets — they assess and advise, they "
                 "don't attack.",
        "steps": [
            "Click the <b>team pill</b> in the tab strip to switch to <b>BLUE TEAM</b> and enter the Defense "
            "workspace (clicking it again switches back to <b>RED TEAM</b> and the offensive tools).",
            "<b>Hardening report:</b> open your site, then click <b>Assess current page</b>. Read <b>Fix first</b> "
            "(exploited-now and critical/high) then <b>Then harden</b> — each item has a concrete fix.",
            "<b>Asset watch:</b> add the domains you operate and click <b>Scan all</b>. Wyrm flags any whose "
            "components are on CISA KEV or carry a high EPSS score — your stack being attacked in the wild.",
            "Re-run regularly: the trending feeds update continuously, so an asset that was clean can light up when "
            "a new CVE in its stack is weaponised.",
        ],
        "tips": [
            "The hardening report is built from the <i>same</i> passive data as Overview, read defensively — "
            "nothing is attacked.",
            "Prioritise the red <b>exploited now</b> items: those are on CISA KEV or high EPSS, i.e. real attacks "
            "are happening against that component now.",
        ],
        "safety": "Defensive and non-intrusive — it assesses your own assets and advises; it sends ordinary "
                  "requests, runs no exploits.",
    },
    "Tools": {
        "slug": "tools",
        "summary": "A toolbox of manual testing utilities. Pick one with the chips at the top: Repeater, Decoder, "
                   "JWT, Hash, Comparer, Sequencer, Match &amp; Replace, Exploit and AI Triage.",
        "needs": "",
        "steps": [
            "Open <b>Tools</b> in the Security panel.",
            "Click a chip at the top to switch tool. Wyrm reopens the one you used last.",
            "Each sub-tool is described in its own section below.",
        ],
        "tips": [
            "Search for a sub-tool by name in the Security panel search to jump straight to it.",
        ],
        "safety": "",
    },
    "Repeater": {
        "slug": "repeater",
        "parent": "Tools",
        "summary": "Edit one HTTP request and send it again and again, reading each response. Every request "
                   "gets its own tab.",
        "needs": "",
        "steps": [
            "Send a request here from <b>Traffic</b>, <b>Proxy</b> or <b>API &amp; WebSocket</b> "
            "(right-click → <b>Send to Repeater</b>), or click <b>+</b> for a new tab.",
            "Or copy a raw HTTP request, or a <code>curl</code> command (e.g. DevTools → <i>Copy as cURL</i>), and "
            "click <b>Paste raw</b>: Wyrm detects which it is and fills the tab.",
            "Or click <b>Import API</b> to load an <b>OpenAPI/Swagger</b>, <b>Postman</b> collection or <b>GraphQL</b> "
            "introspection description (paste or from a file): Wyrm turns every operation into a ready request — "
            "pick one to open it in a new Repeater tab.",
            "Edit the <b>Request</b> raw, Burp-style: the first line is the method and URL "
            "(<code>POST https://target/api</code>), with the headers below it (one <code>Header: value</code> "
            "per line); the <b>Request body</b> is the pane underneath. The request line, header names and the "
            "body (JSON, XML, form fields) are colour-highlighted, and long lines wrap so payloads stay readable.",
            "Click <b>Send</b>. The <b>Response</b> shows the raw reply; click <b>Preview</b> to render HTML "
            "with JavaScript off.",
            "Tick <b>Follow redirects</b> if you want redirects followed.",
            "Click <b>Active scan</b> to send the request to Audit.",
            "Click <b>Race ×20</b> to fire 20 copies of the request at once and test for a race condition "
            "(TOCTOU) — e.g. a single-use coupon that can be redeemed twice. In-scope targets only.",
        ],
        "tips": [
            "<b>Beautify JSON</b> pretty-prints a JSON body.",
            "<b>Copy as</b> copies the request as cURL, Python (requests), JavaScript (fetch), Node.js (axios), "
            "Go (net/http), Rust (reqwest), PHP (cURL), HTTPie, PowerShell or raw HTTP. The same <b>Copy as code</b> "
            "menu is on the right-click menu in Traffic, Proxy and API &amp; WebSocket.",
            "Sending to a host outside the engagement scope asks for confirmation once per host.",
        ],
        "safety": "Each send hits the real server. " + _AUTH,
    },
    "Decoder": {
        "slug": "decoder",
        "parent": "Tools",
        "summary": "Encode and decode text: Base64, Base32, Base58, Ascii85/Base85, URL, HTML entities, hex, "
                   "Unicode escapes, Punycode, ROT13, JWT, gzip, JSON and Unix timestamps, and more.",
        "needs": "",
        "steps": [
            "Open <b>Tools</b> → <b>Decoder</b> and paste text into <b>Paste text to encode / decode</b>.",
            "Pick a transform from the list (e.g. <i>Base64 decode</i>, <i>URL encode</i>, "
            "<i>HTML entity decode</i>) and click <b>Apply</b>.",
            "Or click <b>Smart decode</b> to peel off layers automatically: it recognises JWTs, URL encoding, "
            "Base64 (including gzip-compressed Base64), HTML entities and hex, and pretty-prints JSON at the end.",
            "Click <b>↑ Use output</b> to move the result back into the input and chain another step.",
        ],
        "tips": [
            "<i>Double URL encode</i> and <i>JS string.fromCharCode</i> help build filter-bypass payloads.",
            "<i>Punycode/IDN decode (xn--)</i> unmasks look-alike phishing domains; <i>URL parse (components)</i> "
            "splits a URL into scheme, host, path and each query parameter; <i>Unix time → UTC</i> reads epoch "
            "seconds, milliseconds or microseconds.",
            "<i>JSON pretty-print</i> and <i>JSON minify</i> tidy API bodies; <i>JWT forge alg:none</i> builds an "
            "unsigned token to test whether a server accepts it.",
            "Select text on any web page, right-click → <b>Decode selection (Decoder)</b> or "
            "<b>Hash / identify selection (Hash)</b>.",
        ],
        "safety": "",
    },
    "JWT": {
        "slug": "jwt",
        "parent": "Tools",
        "summary": "Decode a JSON Web Token to read its header and payload, with notes on weak settings, plus "
                   "secret <b>cracking</b> and token <b>forging</b> for authorized testing.",
        "needs": "",
        "steps": [
            "Open <b>Tools</b> → <b>JWT</b>.",
            "Paste a token into <b>Paste a JWT (eyJ…)</b>. It decodes as you type.",
            "Read <b>NOTES</b> (e.g. <code>alg</code> problems or expiry), then the <b>HEADER</b> and "
            "<b>PAYLOAD</b>.",
            "Click <b>Crack HS secret</b> to brute an HS256/384/512 secret against a built-in list of common and "
            "framework-default secrets (add your own in <b>Extra secrets</b>). A cracked secret means anyone can "
            "forge tokens — report it.",
            "Click <b>Forge alg:none</b> to build an unsigned token (copied to the clipboard) and send it from "
            "Repeater to test whether the server accepts it.",
        ],
        "tips": [
            "The decode view does not verify the signature, only checks it is present. Never trust claims that have "
            "not been verified.",
            "A cracked HMAC secret lets you re-sign arbitrary claims (role=admin, a different user id) — that is the "
            "proof to put in the report.",
            "A server that accepts an <i>alg:none</i> token, or a token re-signed with a cracked secret, is "
            "critically broken.",
        ],
        "safety": "",
    },
    "Hash": {
        "slug": "hash",
        "parent": "Tools",
        "summary": "Identify what kind of hash a string is, or hash text with MD5, SHA-1, SHA-256 and more, with "
                   "optional HMAC.",
        "needs": "",
        "steps": [
            "Open <b>Tools</b> → <b>Hash</b>.",
            "Paste into <b>Paste a hash to identify, or text to hash</b>. The result updates as you type.",
            "<b>IDENTIFY</b> lists likely hash types; <b>HASH OF THIS TEXT</b> lists digests of your input.",
            "Type an <b>HMAC key</b> to add HMAC rows.",
        ],
        "tips": [
            "A <b>WEAK</b> warning means the hash matches a common password from Wyrm's built-in lists.",
            "Identification recognises real-world formats such as bcrypt, Argon2, SHA-256/512 crypt, phpass, "
            "Django/Werkzeug, Cisco IOS type 8/9, apr1, scrypt, LDAP and MySQL hashes.",
        ],
        "safety": "",
    },
    "Match & Replace": {
        "slug": "match-replace",
        "parent": "Tools",
        "summary": "Rules that rewrite request headers on the fly for in-scope hosts, e.g. a custom User-Agent, "
                   "an auth header, or X-Forwarded-For tests.",
        "needs": "An active engagement. Rules apply to no hosts until one is selected. " + _SCOPE,
        "steps": [
            "Open <b>Tools</b> → <b>Match &amp; Replace</b> and click <b>Add rule</b>.",
            "Double-click the cells to edit <b>Name</b>, <b>Host</b> (a glob such as <code>*</code>), "
            "<b>Header</b>, <b>Match (regex)</b> and <b>Value</b>.",
            "Tick <b>On</b> to enable a rule, untick to pause it.",
            "Select a rule and click <b>Remove</b> to delete it.",
            "Use <b>Export…</b> and <b>Import…</b> to share rule sets.",
        ],
        "tips": [
            "For body find/replace or forcing a status code, use <b>Workflows</b>.",
        ],
        "safety": "Rewritten requests go to the real server, and only for hosts in the engagement scope.",
    },
    "Comparer": {
        "slug": "comparer",
        "parent": "Tools",
        "summary": "Diff two requests or responses to spot what changed, e.g. between a valid and an invalid "
                   "login.",
        "needs": "",
        "steps": [
            "Open <b>Tools</b> → <b>Comparer</b>, or right-click a row in <b>Traffic</b> → "
            "<b>Send to Comparer</b>.",
            "Paste or send the two texts into the <b>A</b> and <b>B</b> boxes.",
            "Click <b>Compare</b>. A similarity percentage and lengths appear at the top.",
            "Switch <b>View</b> between <i>Side by side (lines)</i> and <i>Inline (words)</i>.",
        ],
        "tips": [
            "Deleted text is shown in red and added text in green.",
        ],
        "safety": "",
    },
    "Sequencer": {
        "slug": "sequencer",
        "parent": "Tools",
        "summary": "Measure how random session, CSRF or password-reset tokens are. Predictable tokens can be "
                   "guessed.",
        "needs": "A sample of tokens collected from the target (the more, the better).",
        "steps": [
            "Collect tokens, for example by logging in several times and copying the session cookie.",
            "Open <b>Tools</b> → <b>Sequencer</b> and paste them, one token per line.",
            "Click <b>Analyze randomness</b>.",
            "Read the verdict, the entropy in bits and the quality percentage, plus duplicates, length and "
            "character set.",
        ],
        "tips": [
            "Duplicates or low per-character entropy at fixed positions point to a weak generator.",
        ],
        "safety": "",
    },
    "Exploit": {
        "slug": "exploit",
        "parent": "Tools",
        "summary": "Turn a <i>detected</i> vulnerability into <i>proof</i> — the step that separates a scanner result "
                   "from a finding a client will act on. Two proofs today: <b>blind SQL injection data extraction</b> "
                   "(recovers a read-only value — DB version, user or name — one character at a time) and <b>SSRF "
                   "internal-reach proof</b> (points a confirmed SSRF at an out-of-band canary and cloud-metadata / "
                   "localhost and reports what answered). Non-destructive by design: it proves impact, it never "
                   "alters data or dumps at scale.",
        "needs": "A host <b>in the current engagement's scope</b> and an explicit authorization tick. Exploitation "
                 "sends real attack traffic — only run it against systems you are authorized to test.",
        "steps": [
            "Open <b>Tools</b> → <b>Exploit</b>. Read the notice and tick <b>I am authorized to test this target "
            "in the current engagement</b> — the Run button stays disabled until the target is in scope and the box "
            "is ticked.",
            "Pick a proof: <b>SQLi — blind data extraction</b> or <b>SSRF — prove internal reach</b>.",
            "Enter the request and mark the injection/target point with <b>§</b> (in the URL, a header or the body) — "
            "or click <b>Use current page</b>.",
            "For SQLi: choose the <b>DBMS</b> and what to <b>Extract</b> (banner/user/db), keep or edit the injection "
            "template, and set the <b>TRUE when response</b> rule (contains text, status, or slower-than for "
            "time-based). Click <b>Run proof</b>.",
            "For SSRF: optionally paste an <b>OOB canary URL</b> from the OOB Interactions tab, then <b>Run proof</b>. "
            "Check the OOB tab for a canary hit.",
            "When impact is proven, click <b>Add to findings</b> to save it with its evidence.",
        ],
        "tips": [
            "SQLi calibrates first: if the oracle can't tell <code>1=1</code> from <code>1=2</code> it stops and "
            "tells you — fix the § point, the template, or the TRUE-when rule.",
            "For time-based blind SQLi, use a sleeping template like "
            "<code>' AND IF({cond},SLEEP(2),0)-- -</code> and the <b>slower than (ms)</b> rule.",
        ],
        "safety": "Runs only on hosts in the active engagement's scope, keeps proofs read-only and non-destructive, "
                  "and records what was sent. Unauthorized access to a computer system is a crime — only test what "
                  "you are permitted to.",
    },
    "AI Triage": {
        "slug": "ai-triage",
        "parent": "Tools",
        "summary": "AI-assisted review of a request/response, API schema or source code. It suggests likely issues "
                   "and benign verification steps, and sends no requests to the target.",
        "needs": "An AI model set up in <b>Settings → General → AI model</b>: any provider works (Anthropic, "
                 "OpenAI, Google Gemini, OpenRouter, Groq, Mistral, DeepSeek, xAI, a local Ollama or LM Studio "
                 "model, or any OpenAI-compatible endpoint). An engagement scope is recommended so the analysis "
                 "stays on authorized targets.",
        "steps": [
            "In <b>Settings → General → AI model</b>, choose a <b>Provider</b>, enter your <b>API key</b> (not "
            "needed for local models) and a <b>Model</b> id, then click <b>Test connection</b>. For a self-hosted "
            "or other server choose <b>Custom (OpenAI-compatible)</b> and set its <b>Base URL</b>.",
            "Open <b>Tools</b> → <b>AI Triage</b>.",
            "Paste content into the box, or click <b>Load last Repeater request</b>.",
            "Click <b>Analyze (non-destructive)</b>.",
            "Read the result, then verify anything it suggests yourself, e.g. in Repeater.",
        ],
        "tips": [
            "If it fails, check the key and model with <b>Test connection</b> in Settings.",
            "Use <b>Extra headers</b> and <b>Extra parameters</b> (JSON) for anything a provider needs, e.g. "
            "<code>{\"temperature\": 0.2}</code> or a gateway's own header.",
            "Each provider keeps its own key, so you can switch between models without retyping keys.",
        ],
        "safety": "The pasted content is sent to the AI provider you configured. Remove secrets and personal "
                  "data you are not allowed to share.",
    },
    "Intruder": {
        "slug": "intruder",
        "summary": "Responsible payload testing of one request. Mark positions with §…§, give it a list of "
                   "payloads, and compare the responses. It is rate-limited and has a hard request budget.",
        "needs": _SCOPE,
        "steps": [
            "Send a request here (right-click in <b>Traffic</b> or <b>Proxy</b> → <b>Send to Intruder</b>), or "
            "type it yourself in the raw <b>Request</b> editor — the first line is the method and URL "
            "(<code>POST https://target/api</code>) with the headers below it, Burp-style; the body is the pane "
            "underneath.",
            "Wrap each position to fuzz in <b>§</b> marks, e.g. <code>https://target/search?q=§FUZZ§</code> — the "
            "easiest way is to <b>select the text and click Add §</b> above the request (no need to type the symbol); "
            "<b>Clear §</b> removes them all. Each mark is highlighted in amber so you can see your positions at a glance.",
            "Enter payloads one per line, or use <b>Load from file…</b>, or <b>Payloads</b> for a built-in set "
            "or <b>Numbers…</b>. Choosing a set <b>replaces</b> the current list (one payload type at a time); tick "
            "<b>Add to current list</b> in that menu first if you want to combine sets instead.",
            "Set the <b>Rate</b> (req/s) and <b>Max requests</b>.",
            "Click <b>Start attack</b> (<b>Stop</b> to end). Filter results with <b>Filter results: status / "
            "payload / location…</b> and look for odd statuses or lengths.",
            "Click any result row to see the exact <b>request that was sent and the response it returned</b> "
            "(status, headers and body) in the panes below — no need to open Repeater just to inspect it.",
        ],
        "tips": [
            "Right-click a result → <b>Send to Repeater</b>, <b>Add as finding…</b> or <b>Copy payload</b>. "
            "<b>Add as finding…</b> saves the full proof-of-concept request and response as the finding's "
            "evidence, so they appear in the exported report.",
            "<b>Payloads</b> groups the built-in payload sets: <i>Injection</i> (incl. XPath, GraphQL and prototype "
            "pollution), <i>AI / LLM (OWASP LLM Top 10)</i> (prompt injection, system-prompt leak, agent tool-call "
            "injection), <i>Files &amp; paths</i> (incl. a modern API &amp; cloud paths list), <i>Redirects &amp; "
            "SSRF</i> (cloud-metadata endpoints and filter bypasses), <i>Fuzzing</i>, <i>Auth</i> and "
            "<i>Evasion / WAF bypass</i>.",
        ],
        "safety": "In-scope targets only, with a capped rate and request budget. There is no brute-force or "
                  "credential-stuffing mode. " + _AUTH,
    },
    "Workflows": {
        "slug": "workflows",
        "summary": "Automation pipelines that rewrite live traffic through the proxy, HTTPS included: set or "
                   "remove headers, find/replace in bodies, or force a status code.",
        "needs": _PROXY,
        "steps": [
            "Open <b>Workflows</b> and click <b>New workflow</b>.",
            "Under <b>Selected workflow</b>, give it a <b>Name</b> and a <b>Scope</b> (text the URL must "
            "contain; blank = all traffic).",
            "Build a step: choose <i>req</i> or <i>resp</i>, a step type (<i>set-header</i>, "
            "<i>remove-header</i>, <i>replace</i>, <i>set-status</i>), then fill in the fields.",
            "Click <b>Add step</b>. Repeat as needed; select a step and click <b>Remove step</b> to drop it.",
            "Tick <b>On</b> next to the workflow in the list to run it. The <b>Hits</b> column counts matches.",
        ],
        "tips": [
            "<i>replace</i> takes a regex in <b>find (regex)</b> and works on the body or a header.",
            "Click <b>Delete</b> to remove the selected workflow.",
        ],
        "safety": "Rewritten requests reach the real server. Keep the <b>Scope</b> narrow so you do not alter "
                  "traffic to sites you are not testing.",
    },
    "Session / auth": {
        "slug": "session-auth",
        "summary": "A login macro that re-runs when a response looks logged out and injects the fresh session "
                   "cookies, so long scans and Intruder runs keep working.",
        "needs": _PROXY,
        "steps": [
            "Open <b>Session / auth</b>. In <b>Login macro</b>, set the method, the login URL, the headers and "
            "the body (the login form's fields, exactly as your browser sends them).",
            "Or right-click a login request in <b>Proxy</b> → <b>Send to Session macro</b> to fill it in.",
            "In <b>When to re-login &amp; where to apply</b>, set <b>Apply to hosts containing</b>, the "
            "<b>Logged-out statuses</b> (default 401, 403) and optionally <b>or body matches</b> a regex.",
            "Tick <b>Enable session handling</b> and click <b>Save</b>.",
            "Click <b>Run macro now</b> to test the login. The status line shows the result.",
        ],
        "tips": [
            "<b>Clear cookies</b> forgets the captured session so the next request triggers a fresh login.",
            "Use a dedicated test account. The password is stored in the macro.",
        ],
        "safety": "The macro logs in to the real target automatically. Use only on in-scope apps you are "
                  "authorized to test.",
    },
    # ------------------------------------------------------------------ FINDINGS
    "Findings": {
        "slug": "findings",
        "summary": "The issues recorded in the current engagement, with AI explanations and a client-ready report "
                   "export as PDF, HTML, Markdown, JSON, CSV or SARIF.",
        "needs": "An engagement. Findings belong to the engagement selected left of the address bar.",
        "steps": [
            "Record issues with <b>Add to findings</b> in Overview, Scanner, Audit or DOM Analysis, or "
            "<b>Add as finding…</b> in Intruder.",
            "Or click <b>Add finding</b> here (or press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>F</kbd>) to add "
            "one for the current page.",
            "Select a finding and click <b>Edit</b> (or double-click it) to update it, or <b>Delete</b> to "
            "remove it.",
            "Select a finding and click <b>Explain with AI</b> for a write-up: what it is (with CWE), why it "
            "fired, how to verify it safely, and how to fix it. Uses the model set in Settings → General → AI model.",
            "Click <b>Export report…</b> and choose the format: <b>PDF report</b> (a one-click, client-ready "
            "deliverable), <b>HTML report</b>, <b>Markdown</b>, <b>JSON</b>, <b>CSV</b> or <b>SARIF</b> (for "
            "GitHub code scanning and CI).",
        ],
        "tips": [
            "The PDF, HTML and Markdown reports lead with a confidential cover (engagement, assessment window, "
            "classification), an executive summary with a risk statement and severity counts, scope, methodology "
            "and a severity-rating key, then the findings.",
            "An HTML report opens in a new tab after export so you can check it; a PDF is written straight to the "
            "file you chose.",
            "Scanner findings include remediation guidance and references (OWASP, PortSwigger) in the PDF, HTML, "
            "Markdown and JSON reports.",
            "<b>Explain with AI</b> refuses findings whose host is outside the engagement scope, so out-of-scope "
            "data is never sent to the AI provider.",
        ],
        "safety": "",
    },
    # ------------------------------------------------------------------ ADD-ONS
    "Add-ons": {
        "slug": "add-ons",
        "summary": "Install, enable and inspect Python add-ons that extend Wyrm: rewrite traffic, add their own "
                   "tab, or file findings.",
        "needs": "",
        "steps": [
            "Open <b>Add-ons</b> and click <b>Open add-ons folder</b>, then put the add-on's folder inside it. "
            "Or click <b>Install from folder…</b>.",
            "Click <b>Refresh</b> so the add-on appears in the list.",
            "Tick <b>On</b> next to it and confirm the trust prompt.",
            "Restart Wyrm. Add-ons load at startup.",
            "Check <b>Status</b> and the <b>Logs</b> (<b>Refresh logs</b>) if an add-on does not work.",
        ],
        "tips": [
            "See <code>ADDONS.md</code> for the manifest format and the <code>ctx</code> API to write your own.",
        ],
        "safety": "Add-ons are trusted code with no sandbox. Read an add-on's code before enabling it.",
    },
}
