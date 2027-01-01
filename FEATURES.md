<p align="center">
  <img src="wyrm/assets/icon.png" alt="Wyrm Browser" width="96" height="96">
</p>

<h1 align="center">Wyrm Browser — Features &amp; How to Use</h1>

<p align="center">
  A privacy &amp; security browser for cybersecurity professionals — and simple enough for everyone.<br>
  Built by <a href="https://bykh.org"><b>ByKh R&amp;D Group</b></a> and <b>HackPi — Ethical Hackers Group</b> ·
  <a href="https://bykh.org">bykh.org</a>
</p>

---

> **Maintainers:** this file is the canonical list of everything Wyrm does and how to use it.
> **Whenever a feature is added or changed, update this file in the same change** — add the feature to the right
> section and, if it has a keyboard shortcut, add it to [Keyboard shortcuts](#keyboard-shortcuts). Keep it in
> sync with what we show on [bykh.org](https://bykh.org).

## Contents

- [Browsing](#browsing)
- [Privacy &amp; safety (Shields)](#privacy--safety-shields)
- [Security testing — the 🛡 Security panel](#security-testing--the--security-panel)
  - [Tools](#tools)
  - [Proxy, WebSocket &amp; Workflows](#proxy-websocket--workflows)
  - [Audit — vulnerability scanner](#audit--vulnerability-scanner)
  - [AI &amp; automation](#ai--automation)
  - [Reporting](#reporting)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Address-bar bangs &amp; smart terms](#address-bar-bangs--smart-terms)
- [Use cases](#use-cases)
- [Authorization](#authorization)

---

## Browsing

- **Chromium engine**, tabs in a custom title bar, downloads, DevTools (`F12` / `Ctrl+Shift+I`), view-source (`Ctrl+U`).
- **Command palette** (`Ctrl+K`) — run any action or open any tool, including recent tabs and history, by typing.
- **Reader mode** (`Ctrl+Alt+R`) — a clean, distraction-free article view with adjustable text size.
- **Picture in picture** (`Ctrl+Alt+P`, ⋮ → Tools, or right-click a video or tab) — pop a video into a small
  floating, always-on-top window you can drag and resize while you browse or use other apps; play/pause, or send it
  back to its tab, where it continues from the same moment. Like Brave, the video plays in its own small player
  (same second, same sign-in) and the tab stays a normal page you can scroll and browse — YouTube and any video with
  a normal web address; other streaming players move into the window with the page locked behind the video. A
  toolbar button appears while a tab plays sound.
- **YouTube background play** — keeps playing when you switch tabs, minimise or switch apps (Settings → *Keep
  YouTube playing in the background*, on by default).
- **Tab memory on hover** — hover any tab to see its title and roughly how much memory it's using, like Brave.
  Tabs that share a renderer process split the figure and say so. Read only on hover, so it costs nothing while
  you browse.
- **Hardware (GPU) acceleration** — pages, scrolling and video render on the GPU for smoother performance
  (Settings → Performance, on by default). If your GPU driver is glitchy you can turn it off (software
  rendering); if pages still feel slow you can *Force GPU even if the driver is blocklisted*. Changes apply after a
  restart.
- **Video full screen** — video full-screen buttons fill the screen; `Esc` exits; Wyrm names the site that went
  full screen (anti-spoofing).
- **Your tabs come back** — Wyrm reopens the tabs you had open last time (pinned tabs and colours too), and they
  survive a crash. Prefer a clean start? Settings → General → **On startup** → *Start fresh with the home page*
  (previous tabs are then never kept). Tor and private windows are never saved.
- **Pinned &amp; colour-coded tabs** — right-click a tab → *Tab color*, pin or mute it; drag a tab out to a new window
  or onto another to merge; tab search (`Ctrl+Shift+A`); **Recently closed** tabs in History (`Ctrl+Shift+T`).
- **Vertical tabs** and a **Bookmarks bar** with folders (⋮ → Layout); bookmark a page with `Ctrl+D`.
- **Site certificate viewer** — click the lock in the address bar: issuer, validity dates, fingerprints.
- **Zoom indicator** next to the address bar (click to reset to 100%).
- **Page right-click actions** — *Scan this page (security)*, *Send page to Repeater*, *Copy as cURL*; on selected
  text, *Decode selection (Decoder)* and *Hash / identify selection (Hash)*.
- **Command-palette actions** include *Copy all tab URLs*, *Copy page as Markdown link* and *Add this site to
  engagement scope*. Open a local file by typing its plain path (e.g. `C:\folder\image.png`).
- **Force dark mode on websites**, per-site zoom memory, and a keyboard-shortcut cheat-sheet (`Ctrl+/`).
- **Smart address bar** — URLs, plain searches, bangs, and identifiers (type a `CVE-…`, `CWE-…` or `T####` to jump
  straight to the right place). See [Address-bar bangs](#address-bar-bangs--smart-terms).
- **History** (⋮ → History, `Ctrl+H` / `⌘Y`) — visited pages by day, search, remove; address-bar autocomplete.
- **Clear browsing data** (`Ctrl+Shift+Delete`) — history, address-bar history, cookies, cached files.
- **Settings** (⋮ → Settings, `Ctrl+,`) — a Brave-style layout: a left sidebar of focused categories (General,
  Appearance, Search, Performance, Downloads, AI model, AI agents, Privacy & Security, Location, Network) so each
  page is short instead of one long scroll. Advanced sub-options (AI *Advanced*, *Shields*, *Proxy server details*)
  sit in groups that **expand on hover or click** (click pins them open). A **search box** finds any setting and
  reveals it even inside a collapsed group.
- **Themes** — **Venom** (Wyrm's signature emerald-on-near-black look, the default), Light, Dark, Follow-system, and
  **Hacker** (pro dark); each honours the Blue/Red team mode accent (Venom's emerald shifts to coral-red in Red team).
  IBM Carbon colours, IBM Plex type and focus rings, with slightly rounded corners on one consistent scale (3px
  controls, 6px tabs, panels and address bar, 8px large surfaces; rounded menus, tooltips, dialogs and pop-ups on macOS and
  Windows).
- **Customize the start page** — rotating cybersecurity wallpapers, a live-weather wallpaper (natural, softly lit
  clouds that drift slowly; rain, snow, fog, storms, and a bright sunny sky that follows the time of day), animated
  wallpapers (**Wyrm**, our own hexagon grid and WYRM wordmark, in a dark or a clean white **Wyrm light** version
  with the page text switched to dark so it stays readable; hacker scenes — **Terminal**, **Circuit board**,
  **Particle network**, **Matrix** and **CRT glitch**, which follow your team colour — plus **Aurora** and
  **Starfield**), gradients, colour themes, your own image, or none; your own **shortcuts** (with site logos) and **Most visited**
  tiles (a site appears once you've opened it on 3 different days in the last 90 days; several pages in one
  sitting don't count as more visits).
- **Start-page weather &amp; location** — a compact two-line card (icon and temperature; ➤ city · conditions,
  then *Feels like* · today's *L ━●━ H* bar showing where now sits in the day's range; frosted glass over a
  wallpaper), located automatically, no typing: your device's location service (like
  Apple Weather; macOS asks once), else nearby Wi-Fi networks (BeaconDB; hardware addresses only, `_nomap` and
  randomised networks skipped), else a cross-checked IP lookup, with the temperature **measured** at the nearest official weather
  station (airport METAR within 25 km) when a recent reading exists, else a forecast estimate — the actual air
  temperature, not "feels like". Hover it to see where and when it was measured; refreshed every 15 minutes, on
  wake, and re-located as you move. A city marked **≈** is an IP guess (often the provider's hub city). Click the
  city to pick how you're located: **Device location** (most accurate — follows your device in real time, upgrading
  automatically the moment you turn it on), **Internet location** (approximate, from your connection, no permission
  needed), or **a specific city** you type. On macOS, if the device option is off or denied the card offers a
  one-click **Open Location Settings**. Show/hide weather and location in Customize → Start page.
- **Updates** — routine updates download in the background and install on restart (your tabs reopen); the
  **Update** button (top-right) appears soon after a newer release is published — Wyrm checks at startup, every
  30 minutes, and when you switch back to it (at most every 10 minutes). Like Brave, the button is **colour-coded
  by urgency** — green when the update is fresh, amber after 2 days, red after a week. On Windows, clicking
  *Restart to update* shows a brief **"Updating Wyrm Browser…" progress window** while the installer runs, so the
  minute or two it takes to swap files isn't a blank screen — Wyrm reopens automatically when it's done. If an
  update waits **2 days**, Wyrm asks once: *Install and Relaunch*, *Install on Quit* or *Don't Install*. **What's
  new** shows once after each update with only that update's changes. Checks read a small release file from
  GitHub's download servers, so they aren't blocked by API rate limits on shared networks; a failed check gives a
  plain reason. Every update is checked against its published SHA-256 before installing; if a newer build is
  released mid-update, Wyrm re-reads the release and fetches that build instead of failing. Downloads are
  **resumable** (an interrupted download continues where it left off instead of restarting) and an already-verified
  installer is **reused** rather than fetched twice, so updates are faster and lighter on flaky networks. On
  Windows, installers are cached in a **dedicated per-user folder** rather than the system temp directory, and the
  **mark-of-the-web is cleared only after** the SHA-256 and signature checks pass — both reduce false **Defender /
  SmartScreen** warnings during a silent update (the durable fix, Authenticode signing, is scaffolded). **Freeze
  updates** (Settings → General, or `WYRM_NO_UPDATE=1`) for demos and engagements.
- **Built-in guides** — *How to use Wyrm* (⋮ → *Help — how to use Wyrm*, `F1`, or the start-page link): everyday
  browsing, privacy, the start page, themes, every keyboard shortcut and troubleshooting. *How to use the security
  tools* (⋮ → *Security tools guide*, `wyrm://docs`, or **? How to use** on any tool): the Security panel,
  engagements &amp; findings, and every tool step by step. Each links to the other.
- **Roadmap in-app** (⋮ → *Roadmap — what's shipped &amp; coming*, `wyrm://roadmap`) — the development roadmap
  rendered inside the browser: a tally of **shipped / in review / planned** work, then every item grouped by track
  with a status badge, read from the roadmap bundled with your build.
- **Editions — Standard vs Enterprise** (⋮ → *Editions — Standard vs Enterprise*, `wyrm://editions`) — an honest,
  side-by-side comparison of the open **Standard** edition (the complete toolkit, engagements and reports, no account)
  and the planned **Enterprise** direction (team collaboration, governance, SSO, support). It's positioning only —
  nothing is locked, and items not built yet are clearly marked **Planned**. Your edition also shows in **About Wyrm**.
- **Languages — English &amp; Khmer (ខ្មែរ, beta)** (⋮ → *Language*, or right on the **first-run welcome** screen) —
  Wyrm's interface can switch between **English** and **Khmer**. Pick a language from the menu — or straight away when
  you first open Wyrm; it **applies live** (the menu rebuilds and the page re-renders on the spot — no restart).
  Khmer is in **beta**, so wording is still being refined. Translations load from bundled locale files, so more
  languages can be added without a rebuild — want to help translate? Visit [bykh.org](https://bykh.org).
- **Latest cybersecurity news** on the start page (The Hacker News, BleepingComputer, Krebs, SecurityWeek,
  Dark Reading, The Record), refreshed every 30 minutes while online.
- **Red team / Blue team modes** — swap an offensive (red) vs defensive (blue) accent and start-page emphasis.

## Privacy &amp; safety (Shields)

- Block **ads, trackers, malware, phishing, pop-ups**, remove **YouTube ads**, strip tracking parameters — all
  toggleable, per-site or globally (turn Shields off for one site to analyze its ads for malvertising).
- **Anti-fingerprinting** — canvas/WebGL/audio noise + attribute normalization.
- **HTTPS-Only** mode and **encrypted DNS (DNS-over-HTTPS)**.
- **Smart Link Check** — dangerous/suspicious links are paused with the reasons shown.
- **Private windows** (`Ctrl+Shift+N` / `⇧⌘N`) — an in-memory profile; history, cookies and site data are deleted
  when the window closes.
- **Tor windows** (⋮ → New Tor window, `Ctrl+Alt+N`) — routes through the Tor network, nothing saved to disk; Tor is
  downloaded from torproject.org and checksum-verified on first use.
- Live **CISA KEV** feed (latest exploited-in-the-wild CVEs) on every new tab.
- **Hardened against hostile targets** — Wyrm parses attacker-controlled feeds, sitemaps and API responses with a
  DTD-rejecting XML parser, so a malicious site can't hit the app with a billion-laughs / XXE payload; `wyrm://`
  internal pages escape all reflected input and gate privileged actions by initiator.

## Security testing — the 🛡 Security panel

Open it with `Ctrl+Shift+S`. Tabs: **Engagements · Shields · Overview · Traffic · Site map · Recon · Scanner ·
Intruder · Tools · Proxy · WebSocket · Workflows · Session / auth · API &amp; WebSocket · OOB · Findings**.

### 🔴 Red / 🔵 Blue workspaces

The **team pill** in the tab strip (RED TEAM / BLUE TEAM) gives each team **its own set of tools**, so you're
not hunting through the other side's kit — switching the team reshapes the Security panel:

- **🔴 Red (offense)** — the full attack surface: Recon, Scanner, Audit, Exploit, Intruder, Repeater,
  smuggling, client-side — *break in and prove it*.
- **🔵 Blue (defense)** — a focused defender's workspace built from the same data, read the other way:
  - **Hardening report** — assess your own site and get a prioritised *what to fix* list (headers, CSP, TLS,
    cookies, OWASP gaps and stack CVEs), with the issues **being exploited right now** (CISA KEV / high EPSS) at
    the top and a concrete fix for each.
  - **Asset watch** — a saved list of your domains; Wyrm checks each one's components against the live
    trending-exploit feeds and flags any that land on **CISA KEV** or spike on **EPSS** — *your stack is being
    attacked in the wild*.
  - Plus the passive **Overview**, **Shields** and **Findings** it builds on.

  The accent colour follows the workspace, and Wyrm remembers which one you were in. **Red is the default** —
  click the pill to switch to Blue.

The panel's title bar has **detach** (pop into its own window), **float**, and **⛶ full screen** (fill the whole
screen for a big working view — press `Esc` or the button again to restore its previous place and size).
`Shift+F11` toggles the Security panel full screen from anywhere (opening it first if it's closed).

- **Engagements** — per-target scope with isolated sessions and an authorization gate; IN/OUT-of-scope badge.
  Creating, switching or leaving an engagement **keeps your open tabs** (no reload); new tabs use the active
  engagement's isolated session. *Add this site to engagement scope* adds the current host — or, with no engagement
  yet, opens New engagement with it filled in. **Scope wildcards** keep the list short: one `*.example.com` entry
  puts the domain **and** every subdomain in scope (no need to list each host); plus CIDR ranges, middle wildcards
  (`api-*.example.com`) and `!host` exclusions.
- **Overview** — passive security grade (headers, CSP, TLS, cookies, tech + CVE lookup, JS secrets/endpoints,
  **auth-flow review** — OAuth2/OIDC implicit flow, tokens in the URL, missing `state`/PKCE, loose `redirect_uri`,
  and unsigned SAML assertions, read straight from the authorize/callback URL). **Client-side scan** is the one
  scan a proxy can't do — Wyrm *is* the browser, so it reads the live DOM for **DOM-XSS source→sink flows**,
  **unchecked `postMessage` handlers**, **client-side path-traversal (CSPT)** candidates and **prototype-pollution**
  probe URLs; findings drop into the tree and save to the engagement like any other. Read-only — nothing is sent.
  **Standards coverage** — an **OWASP Top 10 (2021)** matrix for the target: per category, tested & passed, failed
  (with findings), not-tested, or **manual review** (categories Wyrm can't test from outside — Insecure Design,
  Logging/Monitoring — called out honestly, never marked safe). It combines the passive analysis, the active Audit
  and the stack CVE scan, and reminds you *not tested ≠ safe*. The edition ships in the app so reports are
  reproducible; a **Check for newer edition** button pings OWASP to tell you when a newer Top 10 is published.
  **Scan stack for CVEs** checks every detected component at once against OSV (npm, PyPI, Go, Maven, RubyGems,
  Packagist…) and NVD (servers/CMS), ranked by real-world risk — CISA KEV first, then EPSS exploit probability,
  then CVSS — so the components actually exploited in the wild surface at the top. A **🔥 Trending —
  exploited right now** panel is pulled above the list: the CVEs that are on CISA KEV or carry a high EPSS score,
  each labelled with *why* it's trending (confirmed exploited in the wild, used in ransomware, newly weaponised,
  or high exploit probability). It's computed live from those feeds — not a static list that goes stale.
- **Traffic** — every request, filterable, with per-site focus. Right-click → **Send to Repeater / Intruder /
  Comparer**, and for **fetch / XHR** API calls the full request **body** (a POST's JSON, say) comes along
  automatically — captured in-page, **no proxy needed** — so you can replay it like Burp. (A full-page form
  submit isn't fetch/XHR, so its body needs the intercepting Proxy.) You can also route the whole browser through
  an upstream proxy (Settings → Network) — **SOCKS5** or HTTP, to change the IP/country a site sees, or chain to
  **Burp/ZAP**. (Browser VPN/proxy *extensions* can't do this on Wyrm's engine — the `proxy` extension API isn't
  available — so Wyrm warns you when you add one and points you here.)
- **Colour-coded at a glance** — across Traffic, Proxy, API &amp; WebSocket and Site map the **HTTP method** is
  tinted by verb (GET green, POST blue, PUT orange, PATCH purple, DELETE red) and the **status code** by class
  (2xx green, 3xx blue, 4xx orange, 5xx red); the Findings list tints each **severity**. The colour stays put
  on the selected row. Request/response detail panes are **syntax-highlighted** (method/URL, status line tinted
  by class, header names, and a JSON/XML/form body).
- **Site map** — host/path tree built from observed traffic.
- **Recon** — subdomains (crt.sh with a Cert Spotter fallback), Wayback URLs, robots/sitemap/security.txt, and
  **ProjectDiscovery Chaos** (search public bug-bounty programs and load their published subdomains; no API key).
- **Scanner** — port scan (top 100 TCP; nmap if installed, else built-in), **CORS misconfiguration test** and
  **clickjacking test** with a framing proof-of-concept — active checks on in-scope hosts only. Plus Wyrm's own
  **built-in advanced tools** (nothing to install): **TLS/SSL audit** (weak protocols & ciphers, certificate
  expiry/chain/key/signature, HSTS), **Email spoofing posture** (SPF/DMARC/DKIM/MTA-STS, passive DNS-over-HTTPS),
  **Subdomain takeover** (dangling CNAMEs to unclaimed GitHub Pages/Heroku/S3/Azure/… — fingerprint-based),
  **Content discovery** (common hidden paths — admin, backups, config, VCS, API — scope-gated, throttled, capped,
  with soft-404 calibration), and **HTTP request smuggling** (a non-destructive CL.TE / TE.CL timing probe for
  front-end/back-end desync — flagged as *suspected*, confirm by hand). If installed, run
  **subfinder, dnsx, naabu, httpx, katana, nuclei, tlsx, asnmap, cdncheck, uncover, mapcidr, alterx** with live
  results. These ship inside Wyrm; every tool is listed, and any that isn't available on this machine is shown
  marked **(not installed)** — select or run it and Wyrm explains how to enable it, instead of hiding it silently.
  Type the target any way (`https://www.example.com/login`, a domain,
  host:port, IP, CIDR): each tool gets the form it needs — subfinder/alterx search the main domain (`www.` dropped).
  The tools **update themselves**: new versions checked **on every launch** and then daily while Wyrm stays open,
  and **nuclei templates every 6 hours** (new CVE and exposure checks); SHA-256 verified; read from GitHub's
  download servers so API rate limits don't block them; never downgrades; paused by **Freeze updates**. A **nuclei (trending — critical/high CVEs)** preset runs
  only the critical & high CVE templates — the actively-exploited class — so with the 6-hourly template refresh
  it always checks the newest weaponised CVEs without you picking templates.

### Tools

The Tools tab uses a **grouped vertical sidebar** (Burp-style): the tools are listed down the left under
category headings — **Utilities** (Decoder, JWT, Hash, Comparer, Sequencer, Match & Replace), **HTTP**
(Repeater, Smuggle, Host Header), **Cache** (Cache Poison, Cache Deception), **Access** (API Authz, CORS, CSRF,
Password Spray), **Injection** (GraphQL, Deserialize, File → RCE, SSTI, XXE, NoSQL, Open Redirect) and **Exploit** (CVE
Exploits, Exploit, AI Triage) — and the selected tool fills the rest of the panel. The sidebar scrolls, its
width is draggable (and remembered), and it opens on the tool you used last. A newly added tool always appears
(it lands under **More** if it isn't assigned a category yet), so nothing is ever hidden.

Right-click selected text on a page to send it to the Decoder or Hash tool.

- **Decoder** — Base64 (std + URL-safe), Base32, **Base58** (crypto/IPFS), **Ascii85/Base85** (PDF streams, git), URL, hex, HTML; **JWT decode**; gzip/deflate decompress;
  **JSON pretty-print &amp; minify**; **URL parse (components)**; **Unix time → UTC** (epoch seconds/ms/µs);
  **Punycode/IDN decode** (unmask `xn--` homograph/look-alike phishing domains); and
  **Smart decode**, which auto-detects and chains decoders (and pretty-prints trailing JSON).
- **JWT** — decode header/claims, flag `alg:none`/expiry/alg-confusion, **crack the HMAC secret** (HS256/384/512
  against a built-in list of common & framework-default secrets, plus your own **Extra secrets**), **forge an
  `alg:none` token** and (once cracked) **re-sign arbitrary claims**, and **forge an RS→HS alg-confusion token**
  (paste the server's public key — Wyrm re-signs HS256 with it as the HMAC secret, trying each common key
  encoding) — the proof that a weak secret, or a server that trusts the token's `alg`, means anyone can forge tokens.
- **Hash** — multi-algorithm hashing, HMAC, hash-format identification (incl. bcrypt, Argon2, SHA-256/512 crypt,
  phpass, Werkzeug/Django, Cisco IOS type 8/9, apr1, scrypt, LDAP, MySQL), and a weak-password hint.
- **Repeater** — per-tab sessions, **Burp-style raw request editor** (method and URL on the first line, headers
  below — no separate method/URL fields), with **syntax highlighting** for the request line, header names and the
  body (JSON keys/strings/numbers, XML tags, form fields) and **soft word-wrap** so long payloads stay readable.
  The same raw editor is used in **Intruder** (where it also highlights the `§…§` payload positions) and the
  **Proxy** intercept editor, so a request looks and edits the same everywhere.
  Raw/preview, **Copy as** cURL/Python/fetch/Node.js (axios)/Go (net/http)/Rust (reqwest)/PHP (cURL)/HTTPie/PowerShell/raw HTTP,
  **Paste raw** (auto-detects a pasted `curl` command and imports it), **Import API** (load an **OpenAPI/Swagger**,
  **Postman** collection or **GraphQL** introspection description — paste or file — and turn every operation into a
  ready-to-fire request, with query/body skeletons filled from the schema), **Race ×20** (fire 20 copies at once to
  test for a race condition / TOCTOU, e.g. redeeming a single-use coupon twice), and **Active scan** one request.
- **Match &amp; Replace** — live request/response rewriting with import/export rule sets.
- **Comparer** — side-by-side + inline diff.
- **Sequencer** — token entropy analysis.
- **GraphQL** — endpoint toolkit: **introspection** schema dump, **field-suggestion (clairvoyance)** recovery when
  introspection is off, **batching / alias amplification** (prove a single request runs N operations — a rate-limit
  bypass), a **CSRF** check (operation accepted over GET), and a **query-depth / complexity DoS** indicator —
  statically scores a query's depth / selections / alias fan-out, then sends one deeply-nested probe on a
  self-referential field to confirm whether the server enforces a depth limit. In-scope targets only.
- **API Authz** — test API authorization straight from an imported **OpenAPI/Swagger**, **Postman** or **GraphQL**
  spec (OWASP **API1 BOLA/IDOR** and **API3 mass assignment**). Pick a parsed request; **Scan BOLA** sends the
  authorized request plus neighbour-swapped object-ID variants and flags any that return a **distinct** object;
  **Replay as B** replays the same object request with another user's `Authorization`/`Cookie` — if that session
  gets the same object, BOLA is **confirmed** (no size-guessing); **Mass-assign** injects privileged fields
  (`role`, `is_admin`, `verified`, `balance`…) into a write body and flags any the server echoes back. In-scope
  targets only.
- **Smuggle** — confirm an HTTP **request-smuggling (desync)** a scan flagged as *suspected*, with a
  **non-destructive timing probe** (Kettle's technique). Sends a well-formed control request and a **CL.TE** or
  **TE.CL** timeout probe (choice of Transfer-Encoding obfuscations); a large delay on the probe but not the
  control is the desync signal. Deliberately never builds a victim-poisoning payload — it only delays its own
  connection. In-scope targets only.
- **Cache Poison** — prove a **web cache poisoning** a scan flagged as *suspected*, with the standard
  **cache-buster** methodology. Wyrm appends a unique `?cb=<token>` so it only ever poisons *its own* isolated
  cache key — never the live page real users share — then sends an **unkeyed request header**
  (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`…) carrying a canary and re-fetches the *same* busted
  URL **without** the header. If the canary comes back on the second request, a shared cache stored and served the
  poisoned response: **confirmed** (served-from-cache, not just reflected). In-scope targets only.
- **Cache Deception** — prove a **web cache deception** (Omer Gil's technique) a scan flagged as *suspected*: a
  private, authenticated page that a shared cache stores under an attacker-chosen path. You play both roles —
  Wyrm fetches the sensitive page **with** your session, grafts a bogus static-looking suffix carrying a unique
  token (`/account/<token>.css`, `;<token>.css`, `%2f<token>.css`…) so it only caches *its own* key, then
  re-fetches that crafted URL **without** your session. If your **marker** (an authenticated-only string) comes
  back unauthenticated, a shared cache leaked one user's private data: **confirmed**. Reports per suffix style
  whether the origin swallowed the suffix, whether the response is cacheable, and whether it leaked. In-scope
  targets only.
- **Host Header** — prove a **host-header injection** reaches a security-sensitive sink. Wyrm sends the request
  with each host header (`Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `Forwarded`) set to a unique
  canary domain and reports **where** it comes back — a `Location` redirect, a `Set-Cookie`, another header, or an
  absolute link in the body (**password-reset-link poisoning**) — ranked by severity. Non-destructive: it only
  reflects a canary host, never fires a real reset email or poisons a cache. **Add to findings** saves the worst
  reflection into the report. In-scope targets only.
- **CORS** — probe an endpoint's **cross-origin trust**. Wyrm requests the URL once per forged `Origin` — an
  **arbitrary site**, `null`, your **domain as a prefix** (naive `startsWith` bypass), an **arbitrary subdomain**,
  and an **http downgrade** — and classifies the `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials`
  it returns. A **reflected origin with credentials** is flagged **critical** (any site can read this user's
  authenticated responses); `null`-with-credentials is high; wildcard/no-credential cases are ranked lower. It also
  sends a **preflight (OPTIONS)** probe — a credentialed cross-origin **write** (PUT) approved there is rated above
  a read. Non-destructive: it only sets an `Origin` header and reads CORS response headers. **Add to findings**
  saves the worst result (with per-origin ACAO/credentials evidence) into the report. In-scope targets only.
- **Deserialize** — turn an **insecure-deserialization** sink into a **proof of remote code execution**, non-
  destructively. Paste a captured serialized value and Wyrm identifies the platform (Java `rO0AB…`, PHP `O:…`,
  Python pickle, .NET, Ruby Marshal, Node `_$$ND_FUNC$$_`), then builds a gadget whose **only action is a single
  callback to your OOB listener** — a hit confirms code ran, while the payload reads, writes and harms nothing.
  Wyrm crafts the gadget itself for **Python pickle** and **Node node-serialize**; for Java / PHP / .NET it hands
  you the exact **ysoserial / phpggc / ysoserial.net** command (benign callback pre-filled) to generate the blob.
  Scope-gated; in-scope targets only.
- **File → RCE** — chain a **file-read or file-write primitive to RCE**. *Read chain:* Wyrm finds a working
  path-traversal (proving it by reading `/etc/passwd`), then reads a curated set of **RCE-enabling files** through
  it — SSH keys, framework secrets (Laravel `APP_KEY`, Django/Flask `SECRET_KEY`, Rails `secret_key_base`), cloud
  credentials, `wp-config.php`, Tomcat users — and lists the concrete escalation each leak unlocks, confirmed by
  file content. *Write proof:* a **benign** file whose only action is an OOB callback, proving an upload directory
  executes code without being a working webshell. Read-only / callback-only; scope-gated, in-scope targets only.
- **SSTI** — promote a *suspected* **server-side template injection** to a confirmed one, non-destructively. Wyrm
  sends one **arithmetic** probe per template syntax (`{{a*b}}`, `${a*b}`, `#{a*b}`, `<%= a*b %>`, `@(a*b)`) with
  **fresh random operands**: when the *product* returns but the literal expression does not, the server evaluated it
  — template injection, not plain reflection, and random operands rule out a coincidental number already on the
  page. A follow-up probe **fingerprints the engine** (`{{7*'7'}}` → `7777777` on Jinja2 vs `49` on Twig, and the
  like). Then, opt-in, Wyrm builds that engine's **RCE gadget** (Jinja2, Twig, Nunjucks, Freemarker, Velocity,
  Smarty, Mako, ERB, EJS, Thymeleaf, Razor) whose only action is a single **OOB callback** — a hit proves remote
  code execution without reading, writing or harming anything. Scope-gated, in-scope targets only.
- **XXE** — promote a *suspected* **XML external-entity** bug to a confirmed one, non-destructively. Paste the
  captured XML request body; Wyrm grafts a `<!DOCTYPE>` that defines an external entity and references it in the
  first text node. **Confirm blind (OOB)** points the entity at your OOB listener — a single callback proves the
  parser resolved an external entity, even when nothing is reflected. **Confirm file read** reads a local system
  file (`/etc/passwd`, `win.ini`) and matches its **signature** in the response (arbitrary file disclosure), with a
  curated escalation set (SSH keys, `.env`/framework secrets, cloud creds, `wp-config.php`) mapping each leak to the
  access it unlocks. When the file isn't reflected, **Build exfil DTD** emits the parameter-entity DTD plus the
  request payload to exfiltrate it **out-of-band**, and **XInclude / SVG variants** cover the no-DOCTYPE and
  SVG-upload cases. Non-destructive (the blind entity only fetches your listener; the read changes nothing);
  scope-gated, in-scope targets only.
- **NoSQL** — promote a *suspected* **NoSQL (MongoDB-style) injection** to a confirmed one, non-destructively.
  Paste the captured JSON body; Wyrm swaps a string field for a query **operator object** (`{"$ne":null}`,
  `{"$gt":""}`, `{"$regex":".*"}`) and compares the response to the original — a changed result means the value
  reaches the query as *structure*, not data (**Test operators**). **Auth bypass** builds the canonical
  no-password login bodies (password `$ne null` / `$gt ""` / `$regex` wildcard, and both-fields-as-operators to
  log in as the first user) and flags any that log in. **Extract field** recovers a hidden value character by
  character with anchored `$regex` probes — `{"$regex":"^a"}` succeeds iff the secret starts with `a`, the same
  boolean oracle as blind SQLi — over a chosen charset. A **success marker** sharpens the oracle; otherwise it
  falls back to a status/length differential. Scope-gated, in-scope targets only.
- **Open Redirect** — turn a *suspected* unvalidated redirect into a **reproducible proof**. Wyrm fires a curated
  set of **bypass payloads** at the redirect parameter — scheme-relative (`//canary`), backslash (`/\canary`),
  single-slash (`https:/canary`), userinfo (`target@canary`), triple-slash, and fragment/question confusion — each
  carrying a unique **canary host**, then resolves **the browser's own way** where each response would send a victim
  (folding backslashes to slashes, honouring userinfo and the single-slash quirk). A destination of the canary host
  across the **Location**/**Refresh** header or a `<meta refresh>` / JavaScript `location` body sink is a confirmed
  open redirect; it also calls out the escalation (OAuth/SSO token theft on a `redirect_uri`, phishing, SSRF).
  Read-only (it never follows the redirect); scope-gated, in-scope targets only.
- **CSRF** — turn a *suspected* **cross-site request forgery** into a **reproducible one-click PoC**. Paste the
  captured state-changing request and Wyrm weighs every defense that would stop a cross-origin forgery — an
  anti-CSRF **token** field, a **guard header** a plain form can't set (`X-Requested-With`, `X-CSRF-Token`,
  `Authorization`), a **content-type** no HTML form can produce (JSON), and a `SameSite` session cookie — and
  reports honestly whether the request is forgeable. When nothing blocks it, Wyrm builds the exact attacker page:
  an **auto-submitting HTML form** for form-producible bodies, or a credentialed **`fetch`** for JSON /
  `PUT`/`PATCH`/`DELETE`. Copy it, save it as an `.html`, or file it as a finding with the PoC as evidence.
  Nothing is sent from the tool — it only reasons about the pasted request and generates the page.
- **CVE Exploits** — enter a CVE and Wyrm ranks it by real-world risk (**CISA KEV** → **EPSS** → CVSS) and **pins
  the concrete public exploits**: vetted **Exploit-DB** references first, then the most-starred **GitHub PoC**
  repos, each with an exploit-**maturity** label (weaponized / public-exploit / poc / none). Public-catalogue
  lookups only — nothing is sent to a target and no exploit is run; it hands you a ranked list to review before
  use, against authorized targets only.
- **Password Spray** — **lockout-aware** credential testing. Instead of brute-forcing one account (which locks it),
  it tries **one password across every account per round**, so no single account piles up failures. Wyrm schedules
  the run under the target's stated lockout policy (attempts ÷ window), shows a **Preview plan** (attempt count,
  rounds per window, pauses, lockout-safe verdict), establishes a **deliberate known-failure baseline** to classify
  each response (success / failure / lockout / unknown), pauses to stay under the window, and **halts the instant a
  lockout signature appears**. Runs **only on logins in the active engagement's scope**, behind an explicit
  authorization tick — active credential testing against authorized systems only.
- **Exploit** — scope-gated **proof-of-impact** exploitation: turn a *detected* vulnerability into *confirmed,
  evidenced* impact for the report. **Blind SQL injection data extraction** recovers a read-only value (DB
  version, current user, database name) one character at a time via a boolean/time oracle across five DBMS
  families (MySQL, PostgreSQL, MSSQL, Oracle, SQLite); **SSRF internal-reach proof** points a confirmed SSRF at an
  out-of-band canary and at cloud-metadata / localhost targets and reports which answered. Non-destructive by
  design — it proves impact, never alters data or dumps at scale. Runs **only on hosts in the active engagement's
  scope**, behind an explicit authorization tick and a legal notice, and calibrates its oracle (true vs false)
  before extracting. One-click **Add to findings** with the evidence.
- **Secrets** — detects API keys/tokens in traffic (AWS, GitHub, GitLab, Google, Slack, Stripe, npm, OpenAI,
  Anthropic, Hugging Face, Groq, xAI/Grok, Perplexity, Replicate, LangSmith, Postman, Databricks, DigitalOcean,
  PyPI, Shopify, Square, Telegram, Figma, Linear, Doppler, Grafana, Sentry DSNs, Discord, private keys,
  **crypto/web3 wallet keys** (Bitcoin WIF, BIP32 `xprv`, labelled Ethereum private keys), and more). Opt-in
  **liveness validation** then tells a *live* key from a revoked one with one read-only call to the key's own
  provider (GitHub, Stripe, OpenAI, Anthropic, Slack, Figma, Discord, Doppler, xAI… — the key never goes anywhere else).

### Proxy, WebSocket &amp; Workflows

- **Intercepting proxy** (Proxy tab) — a local Burp/Caido-style proxy that terminates HTTPS with a local CA.
  Full request/response history **with bodies** and full-text search; **Intercept requests** to pause, edit or drop
  *any* request (XHR and API calls too), in the same **raw request editor** as Repeater (method + URL on the first
  line, highlighted headers/body); **Intercept responses** to edit before the page sees them; right-click →
  Send to Repeater / Intruder / Session macro.
- **WebSocket** — every frame over **wss://** is decoded and shown live; edit a text frame's payload and forward,
  forward unchanged, or drop it.
- **Workflows** — Caido-style automation pipelines on live traffic (set/remove headers, regex find/replace in
  bodies, force a status), scoped to URLs you choose; each workflow shows how often it fired.
- **Session / auth** — a login macro that re-runs when a response looks logged-out (401/403 or a body pattern),
  grabs fresh session cookies and injects them into later in-scope requests, so long runs don't die.
- **Add-ons** — extend Wyrm with Python plugins (rewrite traffic, add tabs, file findings, add scan checks), like
  Burp BApps / Caido plugins. See [ADDONS.md](ADDONS.md) and `examples/addons/`.

### Audit — vulnerability scanner

Security panel → **Audit**. Right-click a Proxy flow or use Repeater's **Active scan** for one request,
**Scan in-scope traffic**, or **Crawl + scan** (follows links/forms and mines API endpoints from inline JS).
Scope-gated, concurrent and rate-limited; results stream into **Findings**. **Auth-aware** — probes and the
crawler carry the browser's in-scope session (cookies / `Authorization` / CSRF headers) so the scan reaches
logged-in pages, applied back only to the same host so a session is never sent cross-origin.

**Triaged results (signal over noise).** When a scan finishes, Wyrm consolidates the raw stream: duplicate and
site-wide issues (e.g. "missing security headers" on every page, or the same bug re-found) collapse into one row
with an "×N" count and the list of affected URLs, and everything is re-ranked by priority (severity first,
confidence second). Tentative-confidence findings are tagged **“review”** and muted so you verify them by hand
before trusting or reporting — the practical false-positive guardrail — and the status line reports how many
duplicates were merged and how many need review.

**Active checks** (fuzz each query/form/JSON/multipart field, URL path segment, cookie and header; GraphQL
`variables` are fuzzed but the query document isn't, and duplicate values are de-duplicated):
context-aware reflected XSS (HTML / attribute / JS-string / comment, firm only when the breaking chars survive
unescaped) · SQLi (error / blind-boolean / blind-time) · NoSQL / LDAP / XPath injection · SSTI · **LLM prompt
injection** (OWASP LLM01 — confirmed on LLM-backed endpoints by an injected compute-the-answer oracle, so a mere
reflection can't trigger it) · **insecure LLM output handling** (LLM02 — model-driven XSS) · **LLM system-prompt
disclosure** (LLM07) · path traversal ·
open redirect · CRLF / header injection · **SSRF (via OOB)** · OS command injection · XXE · CORS misconfiguration
&amp; **allow-list bypass** · host-header injection · **web cache poisoning** (unkeyed-header reflection into a
cacheable response) · GraphQL introspection · **GraphQL batching / alias amplification** (rate-limit bypass for
credential stuffing &amp; OTP brute force) · **GraphQL field-suggestion leakage** (schema "clairvoyance" even with
introspection off) · **MCP unauthenticated tool
enumeration** (OWASP LLM08 excessive agency) · **web cache deception** · dangerous HTTP methods · CSRF-enforcement ·
JWT `alg:none` · **JWT weak/known signing secret** (offline HS256/384/512 key check — reproduces the token
signature against framework-default/common secrets, no request to the target) · **GraphQL CSRF** (operations
executed over GET) · **cookie injection** (input reflected into `Set-Cookie`) · **IP-based access-control bypass**
(spoofed `X-Forwarded-For`/`X-Real-IP` flips a 401/403 to 200) · **JSONP / cross-site script inclusion** (callback
reflection → cross-origin data theft) · **induced verbose errors** (malformed input provokes a stack trace the
page doesn't normally show) · **Next.js middleware auth bypass (CVE-2025-29927)** — a spoofed
`x-middleware-subrequest` header makes Next.js skip middleware, flipping a middleware-gated 401/403/redirect to
200; only probed when the app fingerprints as Next.js and the request is actually gated · exposed sensitive files
(`.git`/`.env`/backups/API specs, plus IaC/cloud/CI leaks — Terraform state, `.aws/credentials`, `.npmrc`,
`.git-credentials`, `appsettings.json`).

**Passive checks** (run automatically as you browse, no extra requests):
security headers (CSP incl. report-only &amp; weak script-src — unsafe-inline/eval, wildcards, missing base-uri;
**bypassable allow-list** — JSONP/AngularJS gadget CDNs that defeat the policy, suppressed when `strict-dynamic`
is set; **missing `object-src 'none'`** — Google CSP-Evaluator-style analysis; HSTS incl. weak
max-age &amp; missing includeSubDomains; Referrer-Policy; Permissions-Policy; COOP) ·
cookie flags, `SameSite=None`-without-`Secure` &amp; `__Host-`/`__Secure-` prefix misuse · **session cookies scoped to
a broad parent domain** (`Domain=.example.com`) · dangerous CORS response
headers · **CORS allowed-origin without `Vary: Origin`** (cache-poisoning risk) · third-party scripts/styles without Subresource Integrity (SRI) · directory listing ·
mixed content · insecure WebSocket (`ws://`) · **reverse tabnabbing** (`target=_blank` without `rel=noopener`) ·
**password fields with autocomplete enabled** · **secrets &amp; sensitive developer notes in HTML comments** ·
session token stored in localStorage/sessionStorage · forms posting over plaintext HTTP · password fields served over HTTP · subdomain takeover · secrets &amp; weak JWTs · **known-vulnerable JS libraries** (retire.js-style — jQuery/jQuery UI/AngularJS/Bootstrap/Lodash/Moment/Handlebars/DOMPurify/Axios/Underscore/Highlight.js/Marked with CVE notes) · exposed JS source maps · server/framework/CMS version
disclosure · private-IP disclosure · filesystem path disclosure · SQL error-message disclosure · sensitive data in
URL parameters · cacheable responses that set a session cookie · exposed debug endpoints (e.g. Symfony profiler) ·
exposed API docs/schema (Swagger UI / OpenAPI / ReDoc / GraphQL Playground / Spring Actuator) · exposed Prometheus `/metrics` ·
**AI/LLM integration surface** (flags LLM-backed responses so you test the OWASP LLM Top 10) · **MCP (Model
Context Protocol) server endpoints** (JSON-RPC AI-agent surfaces — test auth, excessive agency, injection via tool
results) · **BaaS backends**
(Firebase / Supabase — go test the access rules) · **open cloud-storage bucket listings** · **OAuth/OIDC
authorization-request weaknesses** (implicit flow, missing `state`, missing PKCE) · **GraphQL endpoints** (flagged
so you follow up on introspection, field-level authz, argument injection and query batching/alias abuse) ·
**GraphQL introspection enabled** (flags a served `__schema` response — the whole schema is disclosed) ·
**insecure-deserialization markers** (Java `rO0AB…` / PHP `O:…` / .NET BinaryFormatter blobs round-tripping through
cookies, URL or body — an RCE-class attack surface) · **modern JS stack fingerprint** (Next.js, Nuxt, SvelteKit,
Remix, Gatsby, Astro, plus React/Vue/Angular/Svelte — scopes which framework checks apply, e.g. the Next.js
CVE-2025-29927 probe) · **Angular version disclosure** (`ng-version`) · **Next.js development mode in production**
(dev-only assets / `buildId=development` leak source &amp; stack traces).

**AI / LLM security testing (OWASP Top 10 for LLMs).** The passive scanner flags AI/LLM-backed endpoints, the
**Audit** scanner then runs **automated active LLM checks** on them, each confirmed so false positives stay near
zero: **prompt injection (LLM01)** — inject an instruction to return the product of two unique numbers and confirm
only when that computed value (which a plain reflection can never produce) comes back; **insecure output handling
(LLM02)** — make the model emit an HTML tag wrapping that computed value and confirm when it reaches the response
un-escaped (model-driven XSS); and **system-prompt disclosure (LLM07)** — ask the model to reveal its hidden
instructions and flag a clear jump in system-prompt-style directives. The
**Intruder** payload library has a dedicated **AI / LLM** category — prompt injection (LLM01), system-prompt leak
(LLM07), jailbreak/guardrail-bypass scaffolds, insecure-output (LLM02), indirect-injection and **agent tool-call
injection** (LLM08 excessive agency / MCP) probes — to fuzz
LLM-backed inputs in an authorized assessment. The **Injection** category also carries a **GraphQL** set
(introspection, `__type`/field-suggestion, query batching) and a **Prototype pollution** set (`__proto__` /
`constructor.prototype` in query-string and JSON-body forms) to probe GraphQL and JS back-ends by hand, and the **Redirects &amp;
SSRF** category covers per-cloud metadata endpoints (AWS IMDSv2 / GCP / Azure / Alibaba / DigitalOcean / OpenStack)
plus filter-bypass forms (decimal/octal/hex IP, IPv6-mapped, `nip.io`, userinfo tricks). An **Evasion / WAF
bypass** category carries obfuscated XSS, comment/encoding SQLi and path-traversal variants for getting past naive
signature filters (authorized testing only). The **Files &amp; paths** category adds a modern **API &amp; cloud
paths** list (GraphQL, OpenAPI/Swagger, `.well-known`, actuator/metrics, MCP) for content discovery.

Every finding carries severity, evidence, remediation guidance and references.

### AI &amp; automation

- **AI Triage** — a scope-gated, human-in-the-loop, non-destructive assistant that analyzes a request/response or
  code and proposes findings, safe verification steps, and remediation. Use any model — Anthropic, OpenAI, Gemini,
  OpenRouter, Groq, Mistral, DeepSeek, xAI, local Ollama/LM Studio, or any OpenAI-compatible endpoint
  (Settings → AI model; keys kept in the OS keyring, read only when an AI feature uses them — opening Settings
  never touches the keychain, so macOS doesn't ask for your password just to open Settings).
- **Explain a finding with AI** — in the **Findings** panel, select any finding and click **Explain with AI** for a
  per-finding *What it is (with CWE) → Why it fired → Safe verification → Remediation* write-up from your configured
  model. Scope-gated locally: a finding whose host isn't in the engagement scope is refused and never sent to the AI
  provider.
- **AI agents (MCP)** — connect an MCP client (Claude Code/Desktop, Cursor, VS Code…) so an AI can work alongside you
  on an authorized engagement: it reads in-scope traffic/site map/findings, runs passive checks and recon, and asks
  approval before any active request. Scope-enforced and audit-logged (Settings → AI agents).

### Reporting

- **Findings → report** — export a **client-ready PDF** (one click, rendered by Wyrm), or **HTML, Markdown, JSON,
  CSV**, or **SARIF 2.1.0** (for GitHub code scanning / CI). The PDF/HTML/Markdown reports lead with a
  confidential cover (engagement, assessment window, classification), an **executive summary** with a risk
  statement, severity counts and a **priority-findings rollup** (the critical/high items to fix first), scope,
  **methodology**, a **severity-rating key**, then the findings — each with **remediation guidance &amp;
  references** (OWASP/PortSwigger). Evidence that is a captured HTTP exchange is formatted as a **proof of concept**
  with the request and response split out, and the report closes with a **retest checklist** (one tick-box row per
  finding, for tracking remediation and sign-off) and a point-in-time disclaimer.
- **Security Search** (default engine) — CVE/CWE/IP/domain/hash intel, ranked by real-world risk
  (CISA KEV → EPSS → CVSS), with recon and bug-bounty pivots.

## Keyboard shortcuts

Press `Ctrl+/` in the app for this list at any time. On macOS, use `⌘` where `Ctrl` is shown.

### Tabs &amp; windows
| Shortcut | Action |
|---|---|
| `Ctrl+T` | New tab |
| `Ctrl+N` | New window |
| `Ctrl+Shift+N` | Private window |
| `Ctrl+Alt+N` | Tor window |
| `Ctrl+W` | Close tab |
| `Ctrl+Shift+T` | Reopen closed tab |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Ctrl+1…8` | Go to tab |
| `Ctrl+9` | Last tab |
| `Ctrl+Shift+A` | Search tabs |

### Navigation
| Shortcut | Action |
|---|---|
| `Ctrl+L` | Focus address bar |
| `Alt+←` / `Alt+→` | Back / forward |
| `F5` | Reload |
| `Ctrl+Shift+R` | Hard reload |
| `Alt+Home` | Home |
| `Esc` | Stop |
| `Ctrl+H` / `⌘Y` | History |

### Page
| Shortcut | Action |
|---|---|
| `Ctrl+F` | Find in page |
| `Ctrl+G` | Find next |
| `Ctrl +` / `Ctrl -` | Zoom in / out |
| `Ctrl+0` | Reset zoom |
| `Ctrl+Alt+R` | Reader mode |
| `Ctrl+Alt+P` | Picture in picture (video) |
| `Ctrl+S` | Save page |
| `Ctrl+P` | Print |
| `Ctrl+U` | View source |
| `F12` / `Ctrl+Shift+I` | Developer tools |

### Tools &amp; panel
| Shortcut | Action |
|---|---|
| `Ctrl+K` | Command palette |
| `Ctrl+Shift+S` | Security panel |
| `Shift+F11` | Security panel full screen |
| `Ctrl+Shift+F` | Add finding |
| `Ctrl+D` | Bookmark |
| `Ctrl+Shift+B` | Bookmarks bar |
| `Ctrl+,` | Settings |
| `Ctrl+/` | This shortcut list |
| `F11` | Full screen |
| `F1` | Help |

## Address-bar bangs &amp; smart terms

Type a bang prefix to search a specific engine: `!g` (Google), `!ddg` (DuckDuckGo), `!cve`, `!edb` (Exploit-DB),
`!shodan`, `!crt` (crt.sh), `!h1` (HackerOne), `!r` (Reddit).

Smart terms jump straight to the right place: a `CVE-YYYY-NNNN`, a `CWE-NNN`, or a MITRE ATT&amp;CK technique `T####`.

## Use cases

**Bug-bounty hunting (recon → report)**
1. Create an **Engagement** and set the target scope (the IN/OUT-of-scope badge and authorization gate keep you honest).
2. **Recon** (subdomains, Wayback URLs, robots/sitemap/security.txt, Chaos) and **Scanner** (subfinder, httpx, katana,
   nuclei, naabu… if installed).
3. Browse with the **intercepting proxy** on — full request/response history (with bodies) is captured and searchable.
4. **Intercept a request** (XHR/API calls too), tamper a parameter or header, then Forward — or Drop it.
5. Send interesting requests to **Repeater** to iterate, or **Intruder** to fuzz an ID/parameter.
6. Confirm blind bugs (SSRF/XXE) with **OOB Interactions** (Collaborator-style callbacks).
7. Record **Findings** and export an **HTML / Markdown / SARIF** report.

**API &amp; web-app testing**
- Inspect/decode **JWTs**, hashes and encoded values in **Tools**.
- **Match &amp; Replace** / **Workflows** to strip CSP, inject headers or rewrite responses live across the session.
- **Session / auth** macros re-login automatically so long Scanner / Intruder runs don't die.

**Real-time / WebSocket apps**
- See every **WebSocket** frame over `wss://`, edit a frame's payload before it's sent, or drop it.

**Blue team / internal review**
- Passive **Overview** security grade (headers, CSP, TLS, cookies, tech + CVE) on any page you open.
- **Security Search** for CVE / CWE / IP / domain / hash intel, ranked by real-world risk.

**Everyday private browsing (companies &amp; individuals)**
- Shields block ads / trackers / malware / phishing, anti-fingerprinting, HTTPS-Only + encrypted DNS, and
  private / Tor windows — the security panel stays out of the way until you open it.

## Authorization

> **Only test systems you own or have explicit written permission to test.**
> Wyrm is built for defensive work and authorized testing. It deliberately has **no** unthrottled
> fuzzing/brute-force, credential stuffing, or automated exploitation.
