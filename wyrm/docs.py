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
                   "JWT, Hash, Comparer, Sequencer, GraphQL, API Authz, Smuggle, Cache Poison, Cache Deception, "
                   "Host Header, CORS, Deserialize, File → RCE, SSTI, XXE, NoSQL, Open Redirect, CSRF, CVE Exploits, Password Spray, Match &amp; Replace, Exploit and AI Triage.",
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
    "GraphQL": {
        "slug": "graphql",
        "parent": "Tools",
        "summary": "Assess a GraphQL endpoint: dump the schema via <b>introspection</b>, recover field names from "
                   "error <b>suggestions</b> when introspection is off, prove <b>batching / alias amplification</b> "
                   "(a rate-limit bypass), test for <b>CSRF</b> (operations accepted over GET), and check for a "
                   "missing <b>query-depth / complexity limit</b> (a denial-of-service vector).",
        "needs": "The GraphQL endpoint URL (often <code>/graphql</code>), in the engagement scope.",
        "steps": [
            "Open <b>Tools</b> → <b>GraphQL</b> and enter the <b>Endpoint</b> URL (e.g. "
            "<code>https://target/graphql</code>).",
            "Click <b>Introspect schema</b> to dump and summarise the types, queries and mutations — if it is "
            "enabled, the whole attack surface is exposed and should be turned off in production.",
            "If introspection is disabled, click <b>Suggest fields</b>: Wyrm asks for a non-existent field and "
            "recovers real names from the server's <i>“Did you mean …”</i> hints (field-suggestion / clairvoyance).",
            "Put an operation in the <b>Operation</b> box — a full query like <code>{ me { id } }</code> or a bare "
            "field like <code>login(code:\"0000\")</code> — set <b>×</b> and click <b>Amplify</b> to run it many "
            "times in one request (JSON-array batch, or aliases for a bare field).",
            "Click <b>CSRF test</b> to send the operation over GET; if it executes, state-changing mutations over "
            "GET are CSRF-exploitable.",
            "Click <b>Analyze cost</b> to measure the operation's nesting depth, selection count and alias fan-out "
            "statically (no request), then <b>Depth probe</b> to send one deeply-nested query on a self-referential "
            "field and confirm whether the server enforces a query-depth / complexity limit.",
        ],
        "tips": [
            "Alias/array amplification runs N operations in a single HTTP request, so it slips past per-request "
            "rate limits — useful to demonstrate OTP/login brute-force exposure.",
            "Run <b>Introspect schema</b> before <b>Depth probe</b>: the probe reads the schema to find a "
            "self-referential cycle (e.g. <code>user → friends → user</code>) to nest. With introspection off, nest a "
            "recovered cyclic field by hand in the operation box and use <b>Analyze cost</b>.",
            "Import a captured GraphQL request into <b>Repeater</b> (Paste raw) to iterate on a specific query.",
        ],
        "safety": "In-scope targets only. Every request is sent with your confirmation when the host is outside the "
                  "engagement scope.",
    },
    "API Authz": {
        "slug": "api-authz",
        "parent": "Tools",
        "summary": "Test the two most common API authorization flaws straight from the app's own API description "
                   "(OWASP <b>API1 BOLA/IDOR</b> and <b>API3 mass assignment</b>). Import an "
                   "<b>OpenAPI/Swagger</b>, <b>Postman</b> collection or <b>GraphQL</b> schema, pick a request, and "
                   "Wyrm swaps its object identifiers to neighbours (BOLA), replays it as another user "
                   "(multi-session BOLA proof), or injects privileged fields into the write body (mass assignment) "
                   "and reports what the server did.",
        "needs": "An API description to import (paste or file), a reachable base URL for the API, and the host in "
                 "the engagement scope. Sending the variants is real traffic against the target.",
        "steps": [
            "Open <b>Tools</b> → <b>API Authz</b>. Paste an API spec or click <b>Load file…</b>; set a <b>Base URL</b> "
            "if the spec doesn't name a server, then click <b>Parse</b>.",
            "Pick a <b>Request</b> from the dropdown — the panel shows its detected object IDs and whether it has a "
            "JSON body to mass-assign into.",
            "Click <b>Scan BOLA</b>: Wyrm sends the original (authorized) request plus one variant per neighbouring "
            "identifier and tabulates status/size. A swapped ID that returns a <b>2xx of comparable size</b> is "
            "flagged as likely BOLA — confirm the data belongs to another user.",
            "Click <b>Mass-assign</b> on a write request (POST/PUT/PATCH): Wyrm adds privileged fields the client "
            "was never given (<code>role</code>, <code>is_admin</code>, <code>verified</code>, <code>balance</code>…) "
            "and flags any that come back in the response.",
            "For the strongest BOLA proof, paste another user's <code>Authorization</code>/<code>Cookie</code> into "
            "<b>Session B headers</b> and click <b>Replay as B</b>: Wyrm replays the <i>same</i> object request as its "
            "owner and as Session B — if B gets the same object, access control is broken (no size-guessing needed).",
        ],
        "tips": [
            "The id-sweep flags a swapped id that returns a <i>distinct</i> object; a same-size 200 is shown as "
            "<i>inspect</i> (size alone can't prove it's someone else's) — <b>Replay as B</b> settles it.",
            "BOLA is about <i>whose</i> object you can reach, so run it while authenticated as a low-privilege user "
            "and swap to another user's IDs — a 200 with real data is the finding.",
            "A reflected mass-assigned field is only an indicator; confirm the privilege actually changed (re-read "
            "the object, or check the effect) before reporting it.",
            "Send a promising variant to <b>Repeater</b> to iterate, or <b>Add to findings</b> from there with the "
            "request/response as evidence.",
        ],
        "safety": "In-scope targets only. Every request is sent with your confirmation when the host is outside the "
                  "engagement scope. BOLA variants read other objects — stay within your authorization.",
    },
    "Smuggle": {
        "slug": "smuggle",
        "parent": "Tools",
        "summary": "Confirm an HTTP <b>request-smuggling (desync)</b> that a scan flagged as <i>suspected</i>, with a "
                   "<b>non-destructive timing probe</b> (Kettle's technique). Wyrm sends a well-formed control "
                   "request and a <b>CL.TE</b> or <b>TE.CL</b> timeout probe whose framing makes the front-end and "
                   "back-end disagree on where the body ends; a large delay on the probe but not the control is the "
                   "desync signal. It never smuggles a request into another user's connection.",
        "needs": "A target URL in the engagement scope. The probe uses a raw socket (it bypasses the configured HTTP "
                 "proxy), so the host must be directly reachable.",
        "steps": [
            "Open <b>Tools</b> → <b>Smuggle</b> and enter the <b>Target</b> URL (e.g. "
            "<code>https://app.target/login</code>).",
            "Pick a <b>Technique</b> — <b>CL.TE</b> (front-end Content-Length, back-end Transfer-Encoding) or "
            "<b>TE.CL</b> (the reverse) — and a <b>TE header</b> obfuscation to try.",
            "Click <b>Confirm desync</b>. Wyrm sends the control then the probe over a raw socket and compares the "
            "timings. A probe that hangs (or passes the timeout) while the control answers fast is the desync signal.",
            "Timing is noisy — re-run when the network is quiet, and try both techniques and several TE obfuscations "
            "before concluding.",
        ],
        "tips": [
            "The scanner's <b>HTTP request smuggling</b> tool flags <i>suspected</i> targets; use this to reproduce "
            "the timing deterministically for the report.",
            "A confirmed timing signal is evidence of a desync, not a full exploit — do not build a victim-poisoning "
            "payload without explicit, written authorization for that step.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The probe only delays its "
                  "own connection (a timeout), never another user's — Wyrm deliberately does not build a "
                  "connection-poisoning request. Unauthorized testing is a crime.",
    },
    "Cache Poison": {
        "slug": "cache-poison",
        "parent": "Tools",
        "summary": "Prove a <b>web cache poisoning</b> that a scan flagged as <i>suspected</i>, with the standard "
                   "<b>cache-buster</b> methodology. Wyrm appends a unique <code>?cb=&lt;token&gt;</code> so it only "
                   "ever poisons <i>its own</i> isolated cache key — never the live page real visitors share — then "
                   "sends an <b>unkeyed request header</b> (e.g. <code>X-Forwarded-Host</code>) carrying a canary and "
                   "re-fetches the <i>same</i> busted URL <b>without</b> the header. If the canary comes back in the "
                   "second response, a shared cache stored and served the poisoned copy: confirmed.",
        "needs": "A target URL in the engagement scope that sits behind a cache/CDN. The probe sends two direct GET "
                 "requests (it bypasses the configured HTTP proxy) so the host must be reachable.",
        "steps": [
            "Open <b>Tools</b> → <b>Cache Poison</b> and enter the <b>Target</b> URL (e.g. "
            "<code>https://app.target/</code>).",
            "Pick an <b>Unkeyed header</b> to try — <code>X-Forwarded-Host</code>, <code>X-Forwarded-Scheme</code>, "
            "<code>X-Original-URL</code> and others are common cache-poisoning vectors.",
            "Click <b>Prove poisoning</b>. Wyrm poisons the cache-busted key with the header, then re-fetches it "
            "without the header. A canary served back on the second request confirms poisoning.",
            "If the header is reflected but the follow-up came back clean, the response may not be cacheable or the "
            "cache keys on that header — try another unkeyed header, or re-run (caches are probabilistic).",
        ],
        "tips": [
            "The scanner's <b>web cache poisoning</b> check flags <i>suspected</i> targets; use this to deterministically "
            "reproduce the served-from-cache proof for the report.",
            "Because every probe is cache-busted, the technique does not poison the entry real users share — report the "
            "cache-busted proof, don't poison the live key.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. Probes only ever land on a "
                  "unique cache-busted key, never the shared live cache entry. Unauthorized testing is a crime.",
    },
    "Cache Deception": {
        "slug": "cache-deception",
        "parent": "Tools",
        "summary": "Prove a <b>web cache deception</b> (Omer Gil's technique) that a scan flagged as <i>suspected</i> "
                   "— a private, authenticated page that a shared cache stores under an attacker-chosen path. You play "
                   "both roles: Wyrm fetches the sensitive page <b>with</b> your session, grafts a bogus static-looking "
                   "suffix (e.g. <code>/account/&lt;token&gt;.css</code>) carrying a unique token so it only caches "
                   "<i>its own</i> key, then re-fetches that crafted URL <b>without</b> your session. If your marker "
                   "comes back on the unauthenticated request, a shared cache leaked one user's private data.",
        "needs": "A sensitive authenticated URL in scope, your <b>session headers</b> (Cookie / Authorization), and a "
                 "<b>marker</b> — a string only a logged-in user sees (your email, username, account id). The probe "
                 "sends direct requests (bypassing the HTTP proxy), so the host must be reachable.",
        "steps": [
            "Open <b>Tools</b> → <b>Cache Deception</b> and enter the <b>Sensitive URL</b> (e.g. "
            "<code>https://app.target/account</code>).",
            "Enter a <b>Marker</b> that only appears when you're logged in, and paste your <b>Session headers</b> "
            "(Cookie / Authorization) so the baseline fetch is authenticated.",
            "Click <b>Prove deception</b>. Wyrm fetches the page authenticated, then each crafted suffix style with "
            "and without your session, and reports per style whether the origin served the private page, whether it's "
            "cacheable, and whether the marker leaked to the session-less request.",
            "A <b>YES — confirmed</b> row is a served-from-cache proof. A <i>cacheable; retry</i> row met the "
            "preconditions but didn't leak this run — re-run (caches are probabilistic) or rely on another style.",
        ],
        "tips": [
            "If the marker isn't found in the authenticated page, Wyrm warns you — fix the session headers or the "
            "marker string before trusting any verdict.",
            "Every probe uses a unique token in the fake filename, so a real victim's path is never filled — report "
            "the token-keyed proof, not a live path.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The probe only caches its "
                  "own token-keyed URLs and leaks only your own session's data back to you. Unauthorized testing is a "
                  "crime.",
    },
    "Host Header": {
        "slug": "host-header",
        "parent": "Tools",
        "summary": "Prove a <b>host-header injection</b> reaches a security-sensitive sink. Wyrm sends the request "
                   "with each host header (<code>Host</code>, <code>X-Forwarded-Host</code>, <code>X-Host</code>, "
                   "<code>X-Forwarded-Server</code>, <code>Forwarded</code>) set to a unique canary domain and reports "
                   "<b>where</b> the canary comes back — a <b>Location</b> redirect, a <b>Set-Cookie</b>, another "
                   "response header, or an <b>absolute link in the body</b> (the password-reset-link poisoning "
                   "primitive) — ranked by severity. It only ever reflects a canary host.",
        "needs": "A target URL in the engagement scope (a password-reset, login or redirect endpoint is the highest "
                 "signal). Optionally paste a session Cookie to reach an authenticated endpoint. The probe sends "
                 "direct requests (bypassing the HTTP proxy), so the host must be reachable.",
        "steps": [
            "Open <b>Tools</b> → <b>Host Header</b> and enter the <b>Target</b> URL (e.g. "
            "<code>https://app.target/password-reset</code>).",
            "Optionally add a session <b>Cookie</b> under extra headers to reach an authenticated endpoint.",
            "Click <b>Probe host headers</b>. Wyrm sends the request once per host header with a canary domain and "
            "lists each reflection and its sink, ranked — a redirect or Set-Cookie is directly exploitable; an "
            "absolute body link is reset-link poisoning.",
            "Confirm the sink is reachable by a victim (e.g. the reset email actually uses the reflected host) "
            "before reporting — the probe proves the reflection, not the end-to-end delivery.",
            "Click <b>Add to findings</b> to save the worst reflection (with the sink evidence) into the "
            "engagement report.",
        ],
        "tips": [
            "Password-reset endpoints are the classic target: if the reset URL in the response is built from "
            "<code>X-Forwarded-Host</code>, an attacker can make the victim's reset link point at their own server.",
            "A host reflected only in the body as plain text is weaker than one inside an absolute <code>//host/…</code> "
            "link — Wyrm separates the two so you don't over-report.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The probe only reflects a "
                  "canary host — it never fires a real password-reset email or poisons a shared cache. Unauthorized "
                  "testing is a crime.",
    },
    "CORS": {
        "slug": "cors",
        "parent": "Tools",
        "summary": "Probe how an endpoint's <b>CORS</b> policy responds to forged <code>Origin</code> headers. Wyrm "
                   "requests the URL once per origin — an <b>arbitrary site</b>, <code>null</code>, your "
                   "<b>domain as a prefix</b> (naive startsWith bypass), an <b>arbitrary subdomain</b>, and an "
                   "<b>http downgrade</b> — and classifies the <code>Access-Control-Allow-Origin</code> (ACAO) and "
                   "<code>Access-Control-Allow-Credentials</code> (ACAC) it returns. A reflected origin <b>with "
                   "credentials</b> is critical: any website can read this user's authenticated responses.",
        "needs": "A target URL in the engagement scope — an endpoint that returns user-specific data (an account or "
                 "API route) is the highest signal. Optionally paste a session Cookie to reach an authenticated "
                 "response. The probe sends direct requests and reads only the CORS response headers.",
        "steps": [
            "Open <b>Tools</b> → <b>CORS</b> and enter the <b>Target</b> URL (e.g. "
            "<code>https://api.target/account</code>).",
            "Optionally add a session <b>Cookie</b> under extra headers so the response is authenticated (that's when "
            "credentialed CORS actually matters).",
            "Click <b>Probe CORS</b>. Wyrm sends the request once per forged origin and labels each result "
            "(critical / high / medium / low / safe) with the ACAO and whether credentials are allowed.",
            "For a reflected-with-credentials result, confirm it by reading an authenticated response from an "
            "attacker origin before reporting.",
            "Click <b>Add to findings</b> to save the worst result (with the per-origin ACAO/credentials evidence) "
            "straight into the engagement report.",
        ],
        "tips": [
            "The dangerous combination is <b>reflected Origin + <code>Allow-Credentials: true</code></b> — that's a "
            "cross-origin account-data read. A reflected origin without credentials, or a bare <code>*</code>, is "
            "lower severity (public data only).",
            "<code>null</code> is worth trusting to no one: an attacker page can send <code>Origin: null</code> from "
            "a sandboxed iframe, so ACAO: null with credentials is directly exploitable.",
            "Alongside the simple (GET) checks, the last row is a <b>preflight (OPTIONS)</b> probe with the arbitrary "
            "origin — a credentialed cross-origin <i>write</i> (PUT) approved there is more serious than a read, so "
            "it's rated accordingly.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The probe only sets an "
                  "Origin header and reads CORS response headers — it never changes data. Unauthorized testing is a "
                  "crime.",
    },
    "Deserialize": {
        "slug": "deserialize",
        "parent": "Tools",
        "summary": "Turn an <b>insecure-deserialization</b> sink into a <b>proof of remote code execution</b> — "
                   "non-destructively. Paste a captured serialized value (a cookie, hidden field or header) and Wyrm "
                   "identifies the platform (Java <code>rO0AB…</code>, PHP <code>O:…</code>, Python pickle, .NET, Ruby "
                   "Marshal, Node <code>_$$ND_FUNC$$_</code>). It then builds a gadget whose <b>only action is a single "
                   "callback to your OOB listener</b> — a hit there confirms the blob was deserialized and code ran, "
                   "without the payload reading, writing or harming anything. Wyrm crafts the gadget itself for "
                   "<b>Python pickle</b> and <b>Node node-serialize</b>; for Java / PHP / .NET it hands you the exact "
                   "<b>ysoserial / phpggc / ysoserial.net</b> command (with the benign callback already filled in) to "
                   "generate the blob, which you paste back and send.",
        "needs": "A target URL <b>in the engagement scope</b>, the <b>OOB Interactions</b> listener running (it "
                 "supplies the callback URL and records the hit), and a known injection point for the serialized value "
                 "(a cookie, query param, or request body).",
        "steps": [
            "Open <b>OOB Interactions</b> and <b>Start</b> the listener (set a reachable address for internet targets).",
            "Open <b>Tools</b> → <b>Deserialize</b>. Paste a captured serialized value and click <b>Detect format</b>, "
            "or pick the format from the dropdown.",
            "Enter the <b>Target</b> URL and choose how to <b>inject</b> the value (Cookie, Query param, or body) and "
            "its name.",
            "Click <b>Build proof payload</b>. For pickle / node Wyrm fills the payload box; for java / php / .NET it "
            "shows the generator command — run it and paste the resulting blob into the payload box.",
            "Click <b>Send &amp; watch OOB</b>. Wyrm injects the gadget and watches the listener — a callback with the "
            "token confirms RCE.",
        ],
        "tips": [
            "The gadget family must match a library the target actually loads (e.g. CommonsCollections for Java). No "
            "callback doesn't clear the target — try another family or injection point.",
            "The Python-pickle gadget targets a POSIX host (os.system). The callback command is a plain HTTP GET, so "
            "the target must be able to reach your OOB listener.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The payload's only action is "
                  "an OOB HTTP callback — it never runs a destructive command, and Wyrm never deserializes or executes "
                  "anything locally. Unauthorized testing is a crime.",
    },
    "File → RCE": {
        "slug": "file-rce",
        "parent": "Tools",
        "summary": "Chain a <b>file-read</b> or <b>file-write</b> primitive to <b>remote code execution</b>. "
                   "<b>Read chain:</b> Wyrm finds a working path-traversal on a file parameter (proving it by reading "
                   "<code>/etc/passwd</code>), then reads a curated set of <b>RCE-enabling files</b> through that same "
                   "traversal — SSH keys, framework secrets (Laravel <code>APP_KEY</code>, Django/Flask "
                   "<code>SECRET_KEY</code>, Rails <code>secret_key_base</code>), cloud credentials, "
                   "<code>wp-config.php</code>, Tomcat users — and lists the concrete escalation each leak unlocks, "
                   "confirmed by file content (never a status-code guess). <b>Write proof:</b> builds a "
                   "<b>benign</b> file whose only action is a callback to your OOB listener — a hit confirms an upload "
                   "directory executes code, without the file being a working webshell.",
        "needs": "A target <b>in the engagement scope</b>. For the read chain: the URL and the name of the parameter "
                 "that names a file. For the write proof: the <b>OOB Interactions</b> listener running, and an "
                 "arbitrary-write / upload primitive to place the file where the server executes it.",
        "steps": [
            "Open <b>Tools</b> → <b>File → RCE</b>.",
            "<b>Read chain:</b> enter the <b>Target</b> URL and the file <b>Param</b> (e.g. <code>file</code>), set "
            "the traversal <b>Depth</b>, and click <b>Scan RCE-enabling files</b>. Wyrm finds the working traversal "
            "then reports which secrets leaked and the RCE lead each one gives.",
            "<b>Write proof:</b> start the OOB listener, pick the <b>Language</b>, click <b>Build proof file</b>, "
            "upload the shown file via your write primitive, request it, then click <b>Watch OOB</b>.",
        ],
        "tips": [
            "The read chain reuses one working traversal for every file, so it's a handful of requests, not a brute "
            "force. If nothing leaks but the read is real, try a deeper traversal or app-specific config paths.",
            "A leaked framework secret is the highest-value lead: it typically chains straight to a forged-session "
            "or deserialization RCE (see the <b>Deserialize</b> tool).",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The read chain only reads "
                  "files (it changes nothing); the write proof's only action is an OOB callback — it runs no command. "
                  "Unauthorized testing is a crime.",
    },
    "SSTI": {
        "slug": "ssti",
        "parent": "Tools",
        "summary": "Promote a <b>suspected</b> server-side template injection to a <b>confirmed</b> one — "
                   "non-destructively. Wyrm sends one arithmetic probe per template syntax "
                   "(<code>{{a*b}}</code>, <code>${a*b}</code>, <code>#{a*b}</code>, <code>&lt;%= a*b %&gt;</code>, "
                   "<code>@(a*b)</code>) with <b>fresh random operands</b>: when the <i>product</i> comes back but the "
                   "literal expression does not, the server evaluated it — that is template injection, not plain "
                   "reflection, and the random operands keep the product from colliding with numbers already on the "
                   "page. A follow-up probe <b>fingerprints the engine</b> (e.g. <code>{{7*'7'}}</code> → "
                   "<code>7777777</code> on Jinja2 vs <code>49</code> on Twig). Then, opt-in, Wyrm builds that "
                   "engine's <b>RCE gadget</b> (Jinja2, Twig, Nunjucks, Freemarker, Velocity, Smarty, Mako, ERB, EJS, "
                   "Thymeleaf, Razor) whose <b>only action is a single OOB callback</b> — a hit confirms remote code "
                   "execution without reading, writing or harming anything.",
        "needs": "A target URL <b>in the engagement scope</b> and a reflected parameter to inject. For the RCE step, "
                 "the <b>OOB Interactions</b> listener running (it supplies the callback URL and records the hit).",
        "steps": [
            "Open <b>Tools</b> → <b>SSTI</b>. Enter the <b>Target</b> URL, choose how to <b>inject</b> (query param, "
            "body field/raw, cookie or header) and the parameter <b>Name</b>.",
            "Click <b>Confirm SSTI (arithmetic)</b>. Wyrm sends a probe per syntax and marks which evaluated — any "
            "<i>evaluated → SSTI</i> row is a confirmed finding; it also lists the candidate engines.",
            "Click <b>Fingerprint engine</b> to send the follow-up probe that pins the exact engine, which sets the "
            "<b>Engine</b> selector.",
            "For a proof of impact, start the OOB listener, click <b>Build RCE gadget</b> (it fills the gadget box), "
            "then <b>Send &amp; watch OOB</b> — a callback with the token confirms RCE.",
        ],
        "tips": [
            "The arithmetic eval alone is a solid, reportable SSTI — the RCE gadget is an optional escalation that must "
            "match the exact engine and may be blocked by a sandbox.",
            "If nothing evaluates, the parameter is reflected but not rendered through a template; try another "
            "injection point. Random operands mean you can re-run the confirm step to rule out a coincidence.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The confirm and fingerprint "
                  "probes are harmless arithmetic; the RCE gadget's only action is an OOB HTTP callback — it runs no "
                  "destructive command. Unauthorized testing is a crime.",
    },
    "XXE": {
        "slug": "xxe",
        "parent": "Tools",
        "summary": "Promote a <b>suspected</b> XML external-entity bug to a <b>confirmed</b> one — non-destructively. "
                   "Paste the captured XML request body; Wyrm grafts a <code>&lt;!DOCTYPE&gt;</code> that defines an "
                   "external entity and references it in the first text node. <b>Confirm blind (OOB)</b> points that "
                   "entity at the OOB listener — a single callback proves the parser resolved an external entity (XXE) "
                   "even when nothing is reflected. <b>Confirm file read</b> reads a local system file "
                   "(<code>/etc/passwd</code>, <code>win.ini</code>) and checks its <b>signature</b> came back — "
                   "arbitrary file disclosure — with a curated escalation set (SSH keys, app secrets, cloud creds) "
                   "mapping each leak to the access it unlocks. When the file isn't reflected, <b>Build exfil DTD</b> "
                   "emits the parameter-entity DTD plus the request payload to exfiltrate it out-of-band, and "
                   "<b>XInclude / SVG variants</b> cover the no-DOCTYPE and SVG-upload cases.",
        "needs": "A target URL <b>in the engagement scope</b> and a captured XML request body. For the blind proof "
                 "(and the exfil DTD's callback URL), the <b>OOB Interactions</b> listener running.",
        "steps": [
            "Open <b>Tools</b> → <b>XXE</b>. Enter the <b>Target</b> URL and <b>Method</b>, and paste the captured "
            "<b>XML request body</b>.",
            "For a blind proof, start the OOB listener and click <b>Confirm blind (OOB)</b> — a callback confirms XXE.",
            "For in-band disclosure, pick a <b>File</b> and click <b>Confirm file read</b> — a matched signature "
            "confirms arbitrary file read and shows the escalation it unlocks.",
            "If the file isn't reflected, click <b>Build exfil DTD</b> for the out-of-band exfiltration chain, or "
            "<b>XInclude / SVG variants</b> when you can't control the DOCTYPE.",
        ],
        "tips": [
            "A single OOB callback is a solid, reportable XXE on its own — file read and out-of-band exfil are "
            "escalations for proof of impact.",
            "If the body already carries a <code>DOCTYPE</code> or has no text element to hold the reference, Wyrm "
            "can't graft a classic entity — use the <b>XInclude</b> variant instead.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The blind proof's entity "
                  "only fetches your OOB listener (one HTTP GET); the file read returns a file's contents to you and "
                  "changes nothing on the target. Unauthorized testing is a crime.",
    },
    "NoSQL": {
        "slug": "nosql",
        "parent": "Tools",
        "summary": "Promote a <b>suspected</b> NoSQL (MongoDB-style) injection to a <b>confirmed</b> one, "
                   "non-destructively. Paste the captured JSON body; Wyrm swaps a string field for a query "
                   "<b>operator object</b> (<code>{\"$ne\":null}</code>, <code>{\"$gt\":\"\"}</code>, "
                   "<code>{\"$regex\":\".*\"}</code>) and compares the response to the original — a changed result "
                   "means the value reaches the query as <i>structure</i>, not data. <b>Auth bypass</b> builds the "
                   "canonical no-password login bodies (password <code>$ne null</code> / <code>$gt \"\"</code> / "
                   "<code>$regex</code> wildcard, and both-fields-as-operators to log in as the first user). "
                   "<b>Extract field</b> recovers a hidden value character by character with anchored "
                   "<code>$regex</code> probes — <code>{\"$regex\":\"^a\"}</code> succeeds iff the secret starts "
                   "with <code>a</code> — the same boolean oracle as blind SQLi.",
        "needs": "A target URL <b>in the engagement scope</b> and a captured JSON request body. A "
                 "<b>success marker</b> (a string shown only on success) sharpens the oracle; without one Wyrm "
                 "falls back to a status/length differential.",
        "steps": [
            "Open <b>Tools</b> → <b>NoSQL</b>. Enter the <b>Target</b> URL and <b>Method</b>, and paste the "
            "<b>JSON request body</b> (the <b>Field</b> list fills from it).",
            "Click <b>Test operators</b> to confirm injection on the chosen field — a <i>changed → injectable</i> "
            "row is the confirmation.",
            "For a login, set <b>User/Pass field</b> and click <b>Auth bypass</b> — a <i>logged in</i> row is a "
            "no-password authentication bypass, shown with the exact request.",
            "To read a hidden value, pick the <b>Field</b> and <b>Charset</b> and click <b>Extract field (blind)</b> "
            "— it walks the value with $regex anchors (many requests).",
        ],
        "tips": [
            "Set a <b>Success marker</b> whenever you can — a status/length differential is noisier and can miss a "
            "subtle bypass.",
            "If operators produce no change, the field is probably cast to a string before the query (the correct "
            "fix) — try a different field, or a <code>$where</code> string payload for JS-evaluated queries.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The probes only send "
                  "operator objects in the fields you choose and read the responses — nothing is written or "
                  "deleted. Extraction sends many requests; mind the target's rate limits. Unauthorized testing "
                  "is a crime.",
    },
    "Open Redirect": {
        "slug": "open-redirect",
        "parent": "Tools",
        "summary": "Turn a <b>suspected</b> unvalidated redirect into a <b>reproducible proof</b>. Wyrm fires a "
                   "curated set of <b>bypass payloads</b> at the redirect parameter — scheme-relative "
                   "(<code>//canary</code>), backslash (<code>/\\canary</code>), single-slash "
                   "(<code>https:/canary</code>), userinfo (<code>target@canary</code>), triple-slash, fragment and "
                   "question-mark confusion — each carrying a unique <b>canary host</b>. It follows the response "
                   "without redirecting and decides <b>the browser's own way</b> where each would send a victim "
                   "(folding backslashes to slashes, honouring userinfo and the single-slash quirk). A destination "
                   "of the canary host is a confirmed open redirect — checked across the <b>Location</b> header, a "
                   "<b>Refresh</b> header, and <code>&lt;meta refresh&gt;</code> / JavaScript <code>location</code> "
                   "sinks in the body. It also calls out the escalation (OAuth/SSO token theft on a "
                   "<code>redirect_uri</code>, phishing, SSRF).",
        "needs": "A target URL <b>in the engagement scope</b> and the name of the redirect parameter (Wyrm "
                 "suggests the common ones).",
        "steps": [
            "Open <b>Tools</b> → <b>Open Redirect</b>. Enter the <b>Target</b> URL.",
            "Pick or type the <b>Redirect param</b> (e.g. <code>next</code>, <code>redirect_uri</code>, "
            "<code>returnUrl</code>).",
            "Leave <b>also check meta/JS body sinks</b> ticked to catch client-side redirects, then click "
            "<b>Test open redirect</b>.",
            "Read the table: a row that resolves <b>→ canary host</b> is a confirmed open redirect (with the sink "
            "that carried it); <i>off-site</i> rows left the host but not to the canary; <i>stayed on host</i> rows "
            "were validated.",
        ],
        "tips": [
            "Each payload beats a different filter — if <code>https://canary</code> is blocked, "
            "<code>//canary</code> or <code>/\\canary</code> often slips through a naive check.",
            "On an OAuth/SSO <code>redirect_uri</code> this is high severity: the victim's auth code/token bounces "
            "to your host. Report with the exact request and the resolved destination.",
        ],
        "safety": "In-scope targets only, with your confirmation for an out-of-scope host. The test only issues GETs "
                  "with a canary redirect target and reads where the response points — it never follows the redirect "
                  "or sends a victim anywhere. Unauthorized testing is a crime.",
    },
    "CSRF": {
        "slug": "csrf",
        "parent": "Tools",
        "summary": "Turn a <b>suspected</b> cross-site request forgery into a <b>reproducible one-click PoC</b>. "
                   "Paste the captured state-changing request and Wyrm <b>weighs every defense</b> that would stop "
                   "a cross-origin forgery — an anti-CSRF <b>token</b> field, a <b>guard header</b> a plain form "
                   "can't set (<code>X-Requested-With</code>, <code>X-CSRF-Token</code>, <code>Authorization</code>), "
                   "a <b>content-type</b> no HTML form can produce (JSON), and a <code>SameSite</code> session "
                   "cookie — and reports honestly whether the request is forgeable. When nothing blocks it, Wyrm "
                   "builds the exact attacker page: an <b>auto-submitting HTML form</b> for form-producible bodies, "
                   "or a credentialed <code>fetch</code> for JSON / <code>PUT</code>/<code>PATCH</code>/"
                   "<code>DELETE</code>. Open the PoC while logged in to the target and the action fires.",
        "needs": "A captured state-changing request: its method, URL, content-type and body. Optionally the "
                 "request headers (to spot a guard header) and the session cookie's <code>SameSite</code> attribute.",
        "steps": [
            "Open <b>Tools</b> → <b>CSRF</b>. Choose the <b>Method</b> and enter the <b>Target</b> URL.",
            "Set the <b>Content-Type</b> and paste the <b>Request body</b> (urlencoded <code>a=1&amp;b=2</code> or a "
            "JSON object).",
            "Optionally paste the <b>Request headers</b> and pick the session cookie's <b>SameSite</b> value so "
            "Wyrm can account for those defenses.",
            "Click <b>Assess &amp; build PoC</b>. Read the verdict — <i>forgeable</i> lists why; a protected "
            "request lists the defense that stops it. The <b>Proof-of-concept page</b> fills with the attacker HTML.",
            "Use <b>Copy PoC</b> / <b>Save PoC…</b> to take the page away, or <b>Add to findings</b> to file it with "
            "the PoC as evidence.",
        ],
        "tips": [
            "A JSON endpoint is only <i>conditionally</i> forgeable — the credentialed-fetch PoC fires only if the "
            "target's CORS policy allows your origin. If the same route also accepts urlencoded, switch the "
            "content-type and retry for a CORS-independent form PoC.",
            "A <code>SameSite=Lax</code> or <code>Strict</code> cookie defeats a classic cross-site forgery — "
            "set it so Wyrm doesn't over-claim. A reflected token field is reported as protected unless you can "
            "show the server doesn't validate it.",
        ],
        "safety": "Wyrm sends <b>nothing</b> from this tool — it only reasons about the request you paste and "
                  "generates a PoC page. Open that PoC only against a target you're authorized to test; it fires a "
                  "real state-changing action with the victim's session. Unauthorized testing is a crime.",
    },
    "CVE Exploits": {
        "slug": "cve-exploits",
        "parent": "Tools",
        "summary": "Enter a CVE and Wyrm ranks it by real-world risk — <b>CISA KEV</b> (confirmed exploited in the "
                   "wild) → <b>EPSS</b> (30-day exploit probability) → CVSS — and <b>pins the concrete public "
                   "exploits</b>: vetted <b>Exploit-DB</b> references first, then the most-starred <b>GitHub PoC</b> "
                   "repositories, each with an exploit-<b>maturity</b> label (weaponized / public-exploit / poc / "
                   "none). It queries public catalogues only; it sends nothing to any target and never runs an "
                   "exploit — it hands you a ranked list to review.",
        "needs": "A CVE id (e.g. <code>CVE-2021-44228</code>). Network access to the public sources (NVD, CISA KEV, "
                 "FIRST EPSS, and the nomi-sec PoC-in-GitHub index).",
        "steps": [
            "Open <b>Tools</b> → <b>CVE Exploits</b> and enter a <b>CVE</b> id (the one a scan or the stack-CVE "
            "lookup flagged).",
            "Click <b>Find exploits</b>. Wyrm shows the maturity label, KEV/EPSS/CVSS, and a pinned list of real "
            "exploit references and PoC repos, best first.",
            "Open a reference to review it. <b>Read third-party exploit code before running it</b>, and only use it "
            "against targets you are authorized to test.",
        ],
        "tips": [
            "Maturity ranks the signal: <b>weaponized</b> (on KEV) is the strongest, then a vetted <b>public-exploit</b> "
            "reference, then community <b>poc</b> code — use it to prioritise which CVE to chase first.",
            "Pair it with the stack-CVE lookup in <b>Recon</b> / <b>Overview</b>: that finds the CVEs for a detected "
            "version; this pins the exploit for the one you pick.",
        ],
        "safety": "Read-only lookups of public catalogues — nothing is sent to a target and no exploit is run. Any "
                  "exploit you then use is your responsibility: review the code, and test only authorized systems. "
                  "Unauthorized testing is a crime.",
    },
    "Password Spray": {
        "slug": "password-spray",
        "parent": "Tools",
        "summary": "Test a few likely passwords across <i>many</i> accounts without tripping account lockout. Unlike "
                   "brute force (many passwords at one account), spraying tries <b>one password across every account "
                   "per round</b>, so no single account accumulates enough failures to lock. Wyrm schedules the run "
                   "under the target's stated lockout policy (attempts ÷ window), establishes a <b>known-failure "
                   "baseline</b> to judge each response, and <b>stops the instant a lockout signature appears</b>. "
                   "Active credential testing — authorized, in-scope logins only.",
        "needs": "A login URL <b>in the current engagement's scope</b>, an authorization tick, the username/password "
                 "field names, a short list of accounts and passwords, and the target's lockout policy (attempts and "
                 "window) so the schedule stays safe.",
        "steps": [
            "Open <b>Tools</b> → <b>Password Spray</b>. Enter the login URL, the form field names, and (if needed) "
            "extra body fields such as a CSRF token; pick <b>form</b> or <b>json</b> body.",
            "Paste the usernames and the small password set, set the lockout policy (e.g. 5 attempts / 900 s) and a "
            "per-request delay.",
            "Click <b>Preview plan</b> to see the attempt count, how many rounds fit per lockout window, the pauses, "
            "and whether the schedule is lockout-safe.",
            "Tick the authorization box and click <b>Start spray</b>. Wyrm sends a deliberate wrong password first "
            "(the baseline), then sprays round by round, pausing to stay under the window and halting on any lockout.",
            "Review any hit — classification is heuristic, so <b>confirm each credential manually</b> before relying "
            "on it.",
        ],
        "tips": [
            "Keep the password list short and plausible (season+year, company name) — spraying is about breadth across "
            "accounts, not depth per account.",
            "Set the lockout policy conservatively if you are unsure: a tighter policy means more pausing but a smaller "
            "chance of locking a real user out.",
            "If the preview says the policy is too tight for a safe margin, drop passwords or widen the window rather "
            "than risk a lockout.",
        ],
        "safety": "Active credential testing sends real login attempts. Run it only against a login that is in the "
                  "engagement scope and that you are authorized to test, and only with the authorization tick set. "
                  "Wyrm halts on the first lockout signature to avoid locking accounts, but you are responsible for "
                  "the policy you enter. Unauthorized credential testing is a crime.",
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
        "needs": "An AI model set up in <b>Settings → AI model</b>: any provider works (Anthropic, "
                 "OpenAI, Google Gemini, OpenRouter, Groq, Mistral, DeepSeek, xAI, a local Ollama or LM Studio "
                 "model, or any OpenAI-compatible endpoint). An engagement scope is recommended so the analysis "
                 "stays on authorized targets.",
        "steps": [
            "In <b>Settings → AI model</b>, choose a <b>Provider</b>, enter your <b>API key</b> (not "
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
            "fired, how to verify it safely, and how to fix it. Uses the model set in Settings → AI model.",
            "Click <b>Export report…</b> and choose the format: <b>PDF report</b> (a one-click, client-ready "
            "deliverable), <b>HTML report</b>, <b>Markdown</b>, <b>JSON</b>, <b>CSV</b> or <b>SARIF</b> (for "
            "GitHub code scanning and CI).",
        ],
        "tips": [
            "The PDF, HTML and Markdown reports lead with a confidential cover (engagement, assessment window, "
            "classification), an executive summary with a risk statement, severity counts and a priority-findings "
            "rollup (the critical/high items to fix first), scope, methodology and a severity-rating key, then the "
            "findings, and close with a retest checklist (one tick-box row per finding for tracking sign-off).",
            "When a finding's evidence is a captured HTTP exchange, the report formats it as a proof of concept and "
            "splits the request from the response so the reader can reproduce it.",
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
