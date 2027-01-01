# Changelog

What's new in each version of Wyrm Browser. The release workflow publishes the section for the current
version (from `wyrm/__init__.py`) as the release description and the in-app **Update** tooltip, so keep the
most important points first. Each build of a version adds an "Also in this build" list automatically.

## v0.6.15

- **New proof tool: NoSQL injection (Tools → NoSQL).** Promote a *suspected* MongoDB-style injection to a
  confirmed one, non-destructively. Paste the captured JSON body and Wyrm swaps a string field for a query
  **operator** (`{"$ne":null}`, `{"$gt":""}`, `{"$regex":".*"}`) to confirm injection, builds the **no-password
  login-bypass** bodies, and **extracts a hidden value** character by character with `$regex` anchors. In-scope
  targets only.
- **New proof tool: XXE (Tools → XXE).** Promote a *suspected* XML external-entity bug to a confirmed one,
  non-destructively. Paste the captured XML body; Wyrm grafts an external entity and, with the OOB listener,
  **confirms blind XXE from a single callback**, **reads a local file** and matches its signature for in-band
  disclosure (with an escalation map from each leak to the access it unlocks), or emits the **parameter-entity
  exfil DTD** and XInclude/SVG variants when the file isn't reflected. In-scope targets only.
- **Redesigned Settings — Brave-style, no more endless scroll.** Settings now opens as a compact, categorized
  panel: a left sidebar of focused sections (General, Appearance, Search, Performance, Downloads, AI model, AI
  agents, Privacy & Security, Location, Network) so each page is short. Advanced sub-options (AI *Advanced*,
  *Shields*, *Proxy server details*) tuck into groups that **expand on hover or click** (click pins them open),
  and the search box still reveals any setting even inside a collapsed group.
- **Removed the festive app-icon badge.** The taskbar/window icon no longer overlays a holiday emoji during
  festivals — Wyrm keeps its own clean icon year-round. (Removes the ⋮ → Theme → "Festive app icon" toggle.)
- **Faster, quieter Windows updates.** Update downloads now <b>resume</b> after an interruption instead of starting
  over, reuse an already-verified installer rather than fetching it twice, and keep one connection — so updates are
  quicker and lighter on flaky networks. On Windows the installer is cached in a <b>dedicated per-user folder</b>
  (not the system temp directory) and its <b>mark-of-the-web is cleared only after</b> the SHA-256 and signature
  checks pass — both cut down the false <b>Defender / SmartScreen</b> warnings that can interrupt a silent update.
  The durable fix, Authenticode code-signing, is scaffolded for when a certificate is in place.
- **Wyrm now speaks <b>Khmer (ខ្មែរ, beta)</b> as well as English.** Pick your language right on the first-run
  welcome screen or anytime from <b>⋮ → Language</b> — it <b>applies live</b> (the menu rebuilds and the page
  re-renders on the spot, no restart). Khmer is in beta while the wording is refined. Translations load from bundled
  locale files, so more languages can be added without a rebuild. Want to help translate? Visit <b>bykh.org</b>.
- **Editions — Standard vs Enterprise.** A new in-app page (<b>⋮ → Editions</b>, <code>wyrm://editions</code>)
  honestly compares the open <b>Standard</b> edition you have today — the complete toolkit, no account — with the
  planned <b>Enterprise</b> direction (team collaboration, governance, SSO, support). Positioning only: nothing is
  locked, and unbuilt items are marked <b>Planned</b>. Your edition also shows in <b>About Wyrm</b>.
- **Funding.** Wyrm is funded by <b>Kim Enterprises</b> (shown in About and the README).
- **A new signature look — the <b>Venom</b> theme, now the default.** Wyrm's own emerald-on-near-black identity
  with a faint acid-green glow on actions and mono data views; Red-team mode shifts the accent to coral-red. It
  only applies to fresh installs — your saved theme is never overridden. Switch anytime from <b>⋮ → Theme</b> or
  the Customize panel.
- **A suite of <b>proof tools</b> that turn <i>suspected</i> findings into report-grade confirmations.** All live
  under <b>Security → Tools</b>, scope-gated and non-destructive:
  - <b>GraphQL</b> — introspection schema dump, field-suggestion ("clairvoyance") recovery when introspection is
    off, batching / alias amplification (rate-limit bypass proof), CSRF test, and a <b>query-depth / cost DoS</b>
    probe that finds a self-referential cycle and checks whether the server enforces a depth limit.
  - <b>API Authz</b> — test authorization straight from an imported OpenAPI/Swagger, Postman or GraphQL spec:
    BOLA/IDOR object-ID swaps, <b>multi-session replay</b> (replay one user's request as another to confirm the
    leak), and mass-assignment of privileged fields.
  - <b>Smuggle</b> — confirm an HTTP request-smuggling (CL.TE / TE.CL) desync with a non-destructive timing probe.
  - <b>Cache Poison</b> — prove web cache poisoning is <i>served from cache</i> (not just reflected) via a
    cache-busted unkeyed-header canary.
  - <b>Cache Deception</b> — prove a private, authenticated page gets cached under an attacker-chosen path.
  - <b>Host Header</b> — prove a spoofed host reaches a sensitive sink (redirect, Set-Cookie, password-reset
    link), ranked by severity. <b>Add to findings</b> saves the worst reflection into the report.
  - <b>CORS</b> — probe cross-origin trust with forged Origins (arbitrary site, <code>null</code>,
    your-domain-as-a-prefix, an arbitrary subdomain, an http downgrade) <i>and</i> a preflight (OPTIONS) check;
    a reflected origin with credentials — or an approved credentialed cross-origin write — is flagged critical.
    One-click <b>Add to findings</b>.
  - <b>Deserialize</b> — turn an insecure-deserialization sink into an OOB-confirmed <b>proof of RCE</b>,
    non-destructively (crafts pickle / node-serialize gadgets itself, hands you the ysoserial/phpggc command for
    the rest).
  - <b>File → RCE</b> — chain a file read/write primitive to RCE: read the secrets a working traversal unlocks,
    or drop a benign OOB-callback write proof.
  - <b>SSTI</b> — confirm server-side template injection with an arithmetic differential across template syntaxes
    (the product returns, the literal does not), fingerprint the engine, then build a benign OOB RCE gadget for it.
  - <b>Open Redirect</b> — confirm an unvalidated redirect with canary-carrying bypass payloads
    (<code>//canary</code>, <code>/\canary</code>, <code>https:/canary</code>, <code>target@canary</code>…),
    resolving the destination the browser's way across Location/Refresh headers and meta/JS body sinks.
  - <b>CSRF</b> — turn a <i>suspected</i> cross-site request forgery into a reproducible one-click PoC: paste the
    captured state-changing request, Wyrm weighs the defenses that would block a forgery (anti-CSRF token, a guard
    header a form can't set, a JSON content-type no form can produce, a <code>SameSite</code> cookie), and when
    nothing blocks it builds the attacker page — an auto-submitting HTML form or a credentialed fetch — to copy,
    save, or file as a finding. Nothing is sent from the tool.
  - <b>CVE Exploits</b> — rank a CVE by KEV/EPSS/CVSS and pin the concrete public exploits (Exploit-DB refs and
    top GitHub PoCs) with a maturity label; lookup only, never runs them.
  - <b>Password Spray</b> — lockout-aware credential spraying: one password across every account per round,
    scheduled under the target's lockout policy with a plan preview, judged against a known-failure baseline, and
    halted the instant a lockout signature appears. Scope-gated and authorized-only.
- **Richer engagement reports.** The PDF/HTML/Markdown report now leads with a <b>priority-findings rollup</b>
  (the critical/high items to fix first), formats captured HTTP evidence as a <b>proof of concept</b> with the
  request and response split out, and closes with a <b>retest checklist</b> (a tick-box row per finding).
- **See the roadmap in-app.** <b>⋮ → Roadmap — what's shipped &amp; coming</b> (<code>wyrm://roadmap</code>)
  renders the development roadmap with a shipped / in-review / planned tally and a status badge per item.
- **Faster startup and a roomier workspace.** The Security panel's tools now build on first use instead of all at
  once — about <b>25% faster</b> window open and new-window/tab-tearoff. The Security panel also opens wider by
  default and can be dragged wider still, so tool controls never clip.

## v0.6.14

- **Inspect each Intruder result inline.** Click any result row to see the exact <b>request that was sent</b>
  and the <b>response it returned</b> (status, headers and body) in panes right below the table — no need to
  open Repeater just to look. Double-click still sends it to Repeater.
- **Reports now carry the proof of concept.** <b>Add as finding</b> on an Intruder result saves the full
  request <i>and</i> response as the finding's evidence, so the exported Markdown/HTML/JSON report shows exactly
  how the issue was demonstrated.
- **Choosing a payload set now replaces the list (not piles onto it).** Picking a built-in set clears the old
  payloads so you fuzz one payload type at a time; tick <b>Add to current list</b> in the Payloads menu first if
  you want to combine sets. The menu button also no longer shows a double arrow.
- **Bigger, more advanced payload library (≈460 payloads).** Expanded XSS, SQLi, SSTI, command injection, path
  traversal, LFI, open-redirect, SSRF, NoSQL and credential sets; added an <b>SSTI (RCE escalation)</b> set
  (Jinja2/SpEL/Freemarker/Velocity/Twig), more well-known <b>WAF-bypass</b> payloads, and a new
  <b>WAF bypass — headers</b> set (X-Forwarded-For, X-Original-URL, …).

## v0.6.13

- **Scope fix: several targets on one line now work.** If you typed scope entries separated by commas or spaces
  (e.g. `*.example.com, *.test.com`) — as many tools accept — Wyrm was treating the whole line as one broken
  pattern, so an in-scope host like `sub.example.com` was wrongly rejected as "not in scope" in Intruder,
  Repeater and the scope badge. Entries now split on commas, spaces and semicolons, and this also repairs scopes
  you already saved. One entry per line still works exactly as before.
- **Click to mark payload positions in Intruder (no more hunting for the § symbol).** Above the request there are
  now **Add §** and **Clear §** buttons: select the text you want to fuzz and click **Add §** to wrap it in
  `§…§`, just like Burp's "Add §" (with nothing selected it drops a ready-made `§FUZZ§` at the cursor).
  **Clear §** removes every marker.

## v0.6.12

- **Hover tooltips on every action button.** Point at any button in Repeater, Intruder, the Session/auth panel,
  the Decoder, JWT, Comparer, Sequencer, Match & Replace and the Exploit/AI-Triage tools and a short line now
  explains exactly what it does — no more guessing from a terse label.
- **Calmer, clearer number steppers in Intruder.** The **Rate** and **Max requests** inputs now use a neutral,
  soft-bordered **▲/▼** stepper stacked to the right of the value (standard spin-box style), replacing the loud
  coloured −/+ buttons.
- **Repeater actions tidied.** **Active scan**, **Race ×20** and **Copy as** are back to the app's normal button
  colour and stay grouped so they wrap together on a narrow panel; the **Copy as** drop-down chevron is now white
  so it's visible on the dark button.
- **Session/auth panel is easier to read.** The "When to re-login & where to apply" box now gives each input its
  own labelled line and spells out the status-code *or* body-regex rule, so it's clear what every field means.

## v0.6.11

- **Clearer number steppers in Intruder.** The **Rate** and **Max requests** inputs now have roomy, colour-matched
  **−/+ buttons** on either side of the value (blue for Rate, amber for Max requests) instead of the cramped native
  spinners that crowded the number.
- **Colour-coded Repeater actions.** The request action buttons are now easy to tell apart at a glance and sit at
  full height: **Active scan** is amber, **Race ×20** is purple, and **Copy as** stays a neutral utility — no more
  three identical dark buttons.

## v0.6.10

- **The Burp-style raw request editor is now everywhere requests are edited.** The method + URL on the first line,
  highlighted headers below and a syntax-highlighted body — the look v0.6.9 brought to Repeater — now also power
  **Intruder** and the **Proxy intercept editor**, so a request reads and edits the same in every tool.
- **Intruder payload positions are highlighted.** Each `§…§` mark is shown with an amber highlight in the request
  and body editors, so you can see exactly where payloads will be substituted. Long lines soft-wrap, too.

## v0.6.9

- **Burp-style raw request editor in Repeater.** The method and URL are no longer a separate dropdown and text
  field — they sit on the first line of the request, just like a raw HTTP request in Burp (`POST https://target/api`
  followed by the headers). The method, URL and header names are colour-highlighted, and long lines soft-wrap at
  word boundaries so JSON and other payloads stay readable without a horizontal scrollbar.
- **Syntax highlighting for request bodies and payloads.** The request-body pane colours JSON keys, strings and
  numbers (and XML tags, and form-urlencoded fields) so payloads are easy to scan while you edit them.
- **Scope wildcards made clear.** One `*.example.com` entry already covers the domain **and** every subdomain —
  no need to list each host. The Engagement scope dialog now spells this out, with hints for CIDR ranges,
  middle wildcards (`api-*.example.com`) and `!` exclusions.
- **macOS: Repeater Preview no longer shows a black background** when you zoom in — the preview now renders on a
  white page like it already did on Windows.

## v0.6.8

- **Windows update reliably reopens the app.** The post-update relaunch no longer races two launches (the
  installer's own relaunch *and* the helper's) — which, on a per-machine install, could open the browser twice at
  different privilege levels, clash over the profile and leave no window. Now a single helper reopens the app at
  your own privilege level once the installer has fully finished, retrying briefly if the new file is still locked.

## v0.6.7

- **Request bodies in Traffic — no proxy needed (Burp-style).** The Traffic list is fed by Chromium's request
  interceptor, which can't see request bodies. Now, for **fetch / XHR** API calls, the full request body (a
  POST's JSON, for example) is captured in-page and carried along when you **Send to Repeater / Intruder /
  Comparer** or **Copy as code** — so you can replay an API request straight away without turning on the
  intercepting proxy. The in-page capture that powers this is now **on by default** (toggle it in the **API &
  WebSocket** tab). Full-page form submits (navigations) aren't fetch/XHR, so their bodies still need the proxy.

## v0.6.6

- **Clearer help icons and buttons.** The help cards no longer use emoji — they now show a clean line-art help
  icon (a question mark in a circle) drawn in Wyrm's own icon style. Each tool's help button is now a plain
  **How to use** link instead of a stray "?" character.

## v0.6.4

- **Cleaner help-card icons.** The "How to use the security tools" / "How to use Wyrm" cards now use a crisp
  line-art **help** icon (the standard question-in-a-circle) drawn in Wyrm's own icon style, instead of an emoji.

## v0.6.3

- **Red team is the default workspace.** Wyrm is offense-first, so a fresh launch now opens in **Red** (the full
  offensive toolset) instead of Blue. Click the team pill in the tab strip to switch to the defensive workspace;
  your choice is remembered.

## v0.6.2

- **One Red/Blue switch, in the tab strip.** The Security-panel workspace now follows the **team pill** in the tab
  strip (the RED TEAM / BLUE TEAM chip) instead of a second toggle inside the panel — one control, no duplicate.
  Switching the team there reshapes the panel: Blue shows the defender's tools, Red the full offensive kit.

## v0.6.1

- **🔴 Red / 🔵 Blue workspaces.** The team pill in the tab strip gives each team its own set of tools.
  **Red** is the offensive kit (Recon, Scanner, Audit, Exploit, Intruder, smuggling, client-side). The new **Blue**
  workspace is a defender's role built from the same data: a **Hardening report** that turns your own site's passive
  analysis + stack CVEs into a prioritised *what to fix* list (things **exploited right now** — CISA KEV / high
  EPSS — at the top, each with a concrete fix), and an **Asset watch** that checks your saved domains against the
  live trending-exploit feeds and warns when a component is being attacked in the wild. The accent colour follows
  the workspace and Wyrm remembers your choice.
- **OWASP Top 10 coverage.** Overview's new **Standards** button shows how your testing maps to the **OWASP Top
  10** — per category: tested & passed, failed (with the findings), not-tested, or **manual review** for the
  categories no scanner can judge from outside (Insecure Design, Logging/Monitoring — called out, never marked
  safe). It combines the passive analysis, the active Audit and the stack CVE scan, and is blunt that *not tested
  isn't safe*. The edition ships in the app so reports stay reproducible, and **Check for newer edition** pings
  OWASP to tell you when a newer Top 10 lands.

## v0.6.0

A full-stack web-pentest release — the tools a red team needs to go from *detecting* an issue to *proving* it,
and to test what today's engagements actually test.

- **Client-side scanning only a real browser can do.** Overview's new **Client-side scan** reads the *live* DOM —
  the one scan a proxy can't — for **DOM-XSS source→sink flows** (e.g. `location.hash → innerHTML`), **postMessage
  handlers with no origin check**, **client-side path-traversal (CSPT)** candidates and **prototype-pollution**
  probe URLs. Findings join the results tree and save to the engagement like any other. Read-only — nothing is
  sent to the server.
- **Modern web attacks: smuggling & race conditions.** The Scanner gains a non-destructive **HTTP request
  smuggling** probe (CL.TE / TE.CL timing test for front-end/back-end desync — flagged as *suspected*, confirm by
  hand), and Repeater gains **Race ×20** — fire 20 copies of a request at once to catch race conditions (TOCTOU),
  like redeeming a single-use coupon twice. Both are scope-gated.
- **Point Wyrm at an API spec.** Repeater's new **Import API** loads an **OpenAPI/Swagger**, **Postman**
  collection or **GraphQL** introspection description (paste or file) and turns every operation into a
  ready-to-fire request — query strings and JSON body skeletons filled in from the schema — so you can start
  testing an API in seconds instead of hand-building requests.
- **Auth testing, deeper.** The **JWT** tool now **cracks** the HMAC signing secret (HS256/384/512 against a
  built-in common/framework-default list, plus your own extra words) and lets you **forge `alg:none`** and
  re-sign arbitrary claims once cracked — the proof that a weak secret is exploitable. And the passive **Overview**
  now reviews the **auth flow**: OAuth2/OIDC implicit flow, tokens in the URL, missing `state`/PKCE, loose
  `redirect_uri`, and unsigned SAML assertions — straight from the authorize/callback URL.
- **Prove it, don't just flag it — scope-gated exploitation.** A new **Tools → Exploit** turns a *detected*
  vulnerability into *evidenced* impact. **Blind SQL injection extraction** recovers a read-only value (DB
  version / user / database name) one character at a time across MySQL, PostgreSQL, MSSQL, Oracle and SQLite;
  **SSRF proof** points a confirmed SSRF at an out-of-band canary and cloud-metadata / localhost and reports what
  answered. It's non-destructive (proof, never mass data), runs **only on in-scope engagement hosts** behind an
  explicit authorization tick and legal notice, calibrates true-vs-false before extracting, and saves to findings
  with evidence in one click.
- **See what's being exploited *right now*.** The stack CVE scan now pulls a **🔥 Trending — exploited right
  now** panel to the top: the CVEs on your target that are on **CISA KEV** (confirmed exploited in the wild) or
  carry a high **EPSS** score, each labelled with *why* — confirmed exploited, used in ransomware, newly
  weaponised, or high exploit probability. It's computed live from those feeds every scan, so it never goes
  stale. A new **nuclei (trending — critical/high CVEs)** preset runs only the critical & high CVE templates —
  the actively-exploited class — and, with nuclei's templates auto-refreshing every 6 hours, always checks the
  newest weaponised CVEs without you choosing templates.

## v0.5.0

- **Every pro tool is discoverable — and tells you when it isn't ready.** The Scanner's Tools picker now lists
  *all* the ProjectDiscovery tools (subfinder, nuclei, httpx, katana, naabu…), not just the ones already present.
  Any that isn't available on your machine is shown marked **(not installed)**; select or run it and Wyrm explains
  how to enable it instead of silently doing nothing. Part of a wider effort to tell you clearly whenever a
  feature isn't supported in your setup, rather than failing quietly.
- **Route the browser through a SOCKS5 / VPN proxy.** Settings → Network now has a **Type** choice — **SOCKS5**
  (a VPN/proxy provider's endpoint) or HTTP (Burp/ZAP). The whole browser is routed through it, so the IP and
  **country a website sees actually changes** — the thing a browser VPN *extension* can't do on Wyrm's engine.
- **Honest warning for extensions that can't work here.** Wyrm's engine implements only a subset of the Chrome
  extension APIs. When you add an extension that needs one it can't honor — a **VPN/proxy** extension (the
  `proxy` API) or old Manifest-V2 request blocking — Wyrm now tells you up front that part of it won't work, and
  points you to the native feature that does (Settings → Network for proxy/VPN; Shields for blocking).
- **Scan the whole stack for CVEs.** Security → Overview adds **Scan stack for CVEs**: after a page is analysed,
  one click looks up known CVEs for *every* detected component at once — matched against OSV (npm, PyPI, Go,
  Maven, RubyGems, Packagist…) and NVD (servers, CMS) — and ranks them by real-world risk: **CISA KEV**
  (exploited in the wild) first, then **EPSS** exploit probability, then **CVSS**. Library coverage is no longer
  JavaScript-only. Also available to AI agents as the `wyrm_scan_stack_cves` MCP tool.
- **Fixed two live wallpapers that could fail to start.** **CRT glitch** and **Circuit board** could render blank
  when the start page opened before it had laid out; their animation loops now recover once the canvas has a real
  size (a regression test guards every scene against this).
- **Lighter, adaptive wallpaper animation.** On top of the existing 30fps cap, capped pixel density, pause-when-
  hidden and hold-still-while-scrolling, the background now **measures each frame and eases down toward 15fps on a
  struggling machine** (recovering when it speeds up), and idles at ~8fps when your OS asks to reduce motion — so
  a live wallpaper never drags the computer down.
- **Search-engine logos in Settings.** The default-search-engine dropdown in Settings now shows each engine's logo
  (matching the address-bar picker), not just its name.
- **Tidier Intruder throttle.** The **Rate** and **Max requests** inputs are now the same size and colour-coded by
  role — blue for Rate (how fast), amber for Max requests (the hard cap) — with matching labels.
- **Wyrm light wallpaper (white).** Customize → Background adds **Wyrm light** — the same hexagon grid and WYRM
  wordmark as our Wyrm wallpaper, on a clean white backdrop. The start-page text (title, clock, chips, status
  pills, weather card and shortcuts) switches to dark so nothing is white-on-white. The **Blue team / Red team**
  label now keeps its team colour on every wallpaper — blue for Blue team, red for Red team.
- **Choose how you're located.** Click the city on the start page to pick: **Device location** (most accurate —
  follows your device in real time and upgrades the moment you turn it on), **Internet location** (approximate,
  from your connection, no permission needed), or **a specific city**. When the weather is only an IP guess, Wyrm
  nudges you once to turn on Location Services, and on macOS offers a one-click **Open Location Settings**.
- **Fixed the Starfield wallpaper.** It no longer renders blank when the window opens — the stars are rebuilt once
  the canvas has real dimensions.
- **Cleaner Scanner, one scan at a time.** The separate "ProjectDiscovery" and "Wyrm tools" rows (each with its
  own Run/Stop) are now a single grouped **Tools** list with one Run/Stop, so you can't accidentally start two
  scans at once — starting any scan locks every other trigger until it finishes. The whole panel also reflows
  when you resize the dock: the quick checks wrap 3 → 2 → 1 per line, and the Run/Stop pair always stays
  together on one line instead of splitting apart.
- **Client-ready reports.** Findings → **Export report…** now produces a one-click **PDF** (rendered by Wyrm —
  no "open the HTML and print" step), alongside HTML, Markdown, JSON, CSV and SARIF. The PDF/HTML/Markdown
  reports now lead with a confidential cover (engagement, assessment window, classification), an **executive
  summary** with a risk statement and severity counts, scope, **methodology** and a **severity-rating key**,
  then each finding with remediation and a point-in-time disclaimer.
- **New hacker wallpapers.** Customize → Background adds live scenes drawn by Wyrm: **Terminal** (scrolling
  commands with a blinking cursor), **Circuit board** (PCB traces with travelling data pulses) and **CRT glitch**
  (a broken-monitor look) — all follow your team colour. They run offline and hold still while you scroll.
- **Brighter sunny sky.** The clear-sky weather wallpaper now reads as a bright blue daytime sky — a stronger sun
  bloom and a lighter legibility scrim during the day — instead of a dimmed one. Text stays readable.
- **Four new built-in security tools** in Security → Scanner (nothing to install): **TLS/SSL audit** (weak
  protocols and ciphers, certificate and HSTS problems), **Email spoofing posture** (SPF / DMARC / DKIM / MTA-STS),
  **Subdomain takeover** (dangling CNAMEs pointing at unclaimed services), and **Content discovery** (common
  hidden paths — admin, backups, config, API). The active tools are scope-gated to your engagement; content
  discovery is throttled and capped (no unthrottled brute-force) and calibrates the site's not-found page first.
- **Most visited is honest now.** A site appears there only after you've opened it on 3 different days in the
  last 90 days. Before, clicking a few pages of a site you'd visited twice was enough to list it.
- **Security tools stay current.** The ProjectDiscovery tools check for new versions daily and the nuclei
  templates (where new CVE checks arrive) every 6 hours — also while Wyrm stays open — without being blocked by
  GitHub's rate limit; a failed check is retried within the hour instead of the next day.
- **Paste targets any way.** subfinder and alterx now search the main domain when given `https://www.example.com/…`
  (they used to look for subdomains of `www.example.com` and find almost nothing).
- **No more false "checksum mismatch" when updating.** If a newer build was released between Wyrm finding an
  update and downloading it, the download failed as "damaged or altered". Wyrm now re-reads the release right
  before downloading and fetches the newest build; a genuinely damaged download is still refused.
- **The Update button shows up sooner.** Wyrm now checks for a new version every 30 minutes and whenever you
  switch back to it (instead of every 6 hours), so a new release appears within minutes, not hours.
- **Scanners can't be stalled by hostile pages.** The secret finder, JS endpoint finder, passive audit checks and a
  few other text matchers were rewritten so a crafted page or script can't make them crawl (no more regex
  "catastrophic backtracking"); they find exactly what they found before.

- **Security tools have their own guide.** *How to use Wyrm* now covers everyday browsing and every keyboard
  shortcut, with a clear link to the separate *How to use the security tools* page (⋮ → Security tools guide) —
  the Security panel, engagements &amp; findings, and every tool step by step.
- **Wyrm wallpaper.** A new live wallpaper of our own in Customize: a fine hexagon grid (from the Wyrm logo) and a
  large WYRM wordmark in your team colour — blue for Blue team, red for Red team — with a soft glow drifting across.
- **Smoother scrolling on the start page.** The wallpaper no longer repaints the whole screen on every scroll step,
  the background layers are GPU-composited, the glass cards use a lighter blur, and animated wallpapers hold still
  for a moment while you scroll.
- **Slimmer start-page search box.**
- **Smaller weather card.** The start-page weather is now a compact two-line card — icon and temperature, then
  ➤ city · conditions over *Feels like* · today's *L ━●━ H* bar — about half the size, in line with the clock.
- **Update checks no longer fail with "rate limit exceeded".** Wyrm now reads each release's update info from
  GitHub's download servers, which don't limit how often you can check; if a check still fails, you get a short,
  plain explanation instead of a raw error and web address.
- **Rounded pop-ups too.** Message boxes, confirmation dialogs, What's new, Clear browsing data, Downloads,
  the command palette and tab search now have the same slightly rounded corners as the rest of the browser
  (macOS and Windows).
- **Keep browsing while a video plays in picture in picture.** Like Brave, the video now plays in its own small
  player and the tab stays a normal page — scroll it, pick the next video or read comments. *Back to tab*
  continues the tab's video from the same moment.
- **Cleaner selected tab.** The coloured line on the selected tab now follows its rounded top instead of bending
  into thick corners.
- **What's new fits its content.** A short list of changes no longer leaves a large empty gap at the bottom of
  the What's new window; long lists still scroll.
- **Slightly rounded design.** The whole browser keeps its IBM Carbon colours, type and focus rings, but
  corners are now a little rounded on one consistent scale — tabs, buttons and fields, the address bar and toolbar
  buttons, lists, menus, the find bar, the start-page search box and cards — instead of a mix of square and
  rounded pieces.
- **Redesigned start-page weather card.** The weather now sits in its own rounded card (frosted glass over a
  wallpaper) with a large condition icon, the temperature, ➤ your city, the conditions with *Feels like*, and an
  Apple-style *L ━●━ H* bar showing where the current temperature sits in today's range.
- **Picture in picture shows only the video.** The page behind the floating video can no longer be scrolled,
  so the video can't slide out of view.
- **Weather reads like Apple Weather.** A big temperature with ➤ your city, the conditions, *Feels like* and
  today's *High / Low*. The "Your location" dialog no longer strands Cancel in the middle: *Choose a city
  instead…* sits on the left, Cancel next to *Detect my location* on the right.
- **Location is detected automatically — no typing.** When the computer's location service isn't available,
  Wyrm now finds you from nearby Wi-Fi networks (street-level, like other browsers) before falling back to an IP
  lookup, which it now cross-checks across several providers. Clicking the city offers *Detect my location*
  (and a shortcut to macOS Location Services if access is off); choosing a city by name is just an override.
- **Accurate location, like Apple Weather.** On macOS Wyrm now uses Core Location (your Mac's Wi-Fi location —
  it asks once) instead of guessing from your IP address, which pointed many people at their provider's hub city
  (e.g. Seoul). The city shows **≈** when it's only an IP guess; it also follows you if you move.
- **Measured temperature.** The start page shows the temperature measured at the nearest official weather
  station (within 25 km) when there's a recent reading, instead of only a forecast-model estimate that could be
  several degrees off. Hover it to see the station and time.
- **Picture-in-picture button in the toolbar** appears while a tab plays sound.
- **No more Keychain password prompt when opening Settings (macOS).** Settings used to read every saved AI key
  and the AI-agent token from the Keychain just to show them hidden, and macOS asks for your password after each
  update. Keys stay safely in the Keychain but are now read only when a feature uses them, at most once per run;
  a saved key shows as "saved — type to replace", and only keys you change are written.
- **Picture in picture.** Pop a video out into a small floating window that stays on top while you browse or
  use other apps (Ctrl/Cmd+Alt+P, ⋮ → Tools, or right-click a video or tab). Drag, resize, play/pause, or send it
  back to its tab — it's the same player, so nothing reloads.
- **YouTube background play.** Keep listening when you switch tabs, minimise the window or switch apps (on by
  default; Settings → Keep YouTube playing in the background).
- **Video full screen works.** Full-screen buttons on videos (YouTube and others) now fill the screen; Esc exits,
  and Wyrm always shows which site went full screen.
- **More natural weather wallpaper.** The Live weather background now draws soft, realistic clouds —
  sunlit on top, shaded underneath, with flat bases — that drift slowly in layers, instead of cartoon
  bubbles. The sun is a soft glow without rays.
- **Update reminder.** If an update has been waiting for 2 days, Wyrm asks once: Install and Relaunch, Install
  on Quit, or Don't Install (asks again in 2 days) — with a switch for automatic updates. Your tabs reopen.
- **Weather stays current.** The start-page temperature was fetched only when Wyrm opened, so a browser left
  running (common on macOS, also across sleep) kept showing an old reading. It now refreshes every 15 minutes
  and as soon as the Mac wakes; hover the temperature to see when it was updated. It's the actual air
  temperature, not "feels like".
- **What's new shows what's actually new.** Each update now lists only the changes since the previous release
  (before, every update repeated the same list), with a cleaner look: counts and categories as plain coloured
  text instead of badges.
- **Engagements no longer reset your tabs.** Creating an engagement, switching to another one or going back to
  Personal keeps every open tab exactly as it is — no reload, nothing closed; new tabs use the active
  engagement's isolated session. "Add this site to engagement scope" with no engagement yet now opens New
  engagement with the site already in the scope.
- **Your tabs come back.** Wyrm now reopens the tabs you had open last time by default. Prefer a clean start?
  Settings → General → On startup → "Start fresh with the home page", and previous tabs are never kept after you
  close the browser. Tor and private windows are never saved. After restarting to install an update, your tabs
  always come back.
- **Dragonglass theme.** A new glass look made for Wyrm: smoked obsidian layers, rounded floating surfaces, a
  faint dragon-scale texture in the tab strip and an accent glow that follows your team mode — frost-cyan in Blue
  team, and the whole glass warms to ember in Red team. Data views stay solid and high-contrast. Choose it in
  ⋮ → Theme → Dragonglass, or Settings → General → Theme.
- **A clearer What's new.** The update window now groups changes into New, Improved, Security and Fixed, with
  a count for each, an area tag, a bold headline and a readable description for every change, plus a link to the
  full release notes.
- New scanner check: JWTs signed with a weak or well-known HMAC secret (HS256/384/512). The key is cracked offline
  against a built-in wordlist — no extra requests are sent to the target — and a hit is reported as high severity
  with remediation guidance.
- **AI agents (MCP).** Connect the AI assistant you already use (Claude Code, Claude Desktop, Cursor, VS Code or
  any MCP client) to Wyrm so it can work alongside you on an authorized engagement. It reads in-scope traffic
  (requests flagged as possible IDOR, reflected input, verbose errors and more), the site map, findings and open
  pages; runs passive checks and recon on in-scope hosts; drafts findings marked [AI draft]; and, if you allow
  active tools, asks your approval before every request or scan it sends. Built-in playbooks guide the AI through
  kickoff, traffic triage, safe verification and the report. Wyrm enforces the rules, not the model: in scope only,
  never personal, Tor or private browsing, rate-limited, with an audit log. Turn it on in Settings → General →
  AI agents (MCP).
- **Any AI model.** AI Triage is no longer Claude-only: choose Anthropic, OpenAI, Google Gemini, OpenRouter, Groq,
  Mistral, DeepSeek, xAI, a local Ollama or LM Studio model, or any OpenAI-compatible endpoint (Custom + base URL)
  in Settings → General → AI model. Every connection detail is a setting — base URL, API key (one per provider,
  kept in the system keyring), model, extra headers and extra request parameters as JSON. The AI agents (MCP)
  guide now spells out the three parameters any MCP client needs, whatever model it runs.
- **Tool documentation.** A new step-by-step guide for every Security-panel tool (⋮ → Tool documentation, or the
  "? How to use" button at the top of each tool), with prerequisites, tips and safety notes.
- Data-fetching panels (Overview, Recon, Scanner, DOM, Audit, Repeater response) now show a shimmering loading
  skeleton while results load, instead of a bare spinner — the wait reads as "content is on its way".
- Scanner results: the Severity column now appears only when a tool actually reports severities (tools like
  technology detection and JS-endpoint discovery no longer show a blank column), and severity text is shown in
  its own colour, bold.
- Repeater fixes: sending a request from the Traffic list now includes its full headers and body (pulled from
  the intercepting proxy when it's on) instead of an empty body; sending from Intruder keeps the body too. JSON
  request bodies are shown pretty-printed, there's a "Beautify JSON" button, and an edited body is now sent with
  the correct length (a stale Content-Length no longer overrides it). A hint shows when a body needs the proxy.
- The active scanner now detects blind SQL injection — boolean-based (a TRUE vs FALSE condition that changes the
  page) and time-based (MySQL/PostgreSQL/SQL Server), catching injectable parameters that don't leak a database
  error. Time-based confirms by timing with a guard so naturally slow pages aren't flagged, and runs at
  "Thorough" intensity; the boolean check is fast and runs at every intensity.
- The scanner also flags secrets exposed in a response — AWS/Google/Stripe/Slack/GitHub keys and private-key
  blocks — with the value redacted in the finding.
- New CORS misconfiguration check: flags apps that reflect an arbitrary Origin (critical when combined with
  Allow-Credentials) or trust a 'null' origin, with remediation guidance.
- New XXE check: when an endpoint accepts XML, it tests whether the parser resolves external entities (local
  file disclosure or an out-of-band callback) and reports it with remediation guidance.
- New host-header injection check: flags apps that build redirects or page links from the request Host /
  X-Forwarded-Host (password-reset poisoning, web-cache poisoning).
- New GraphQL introspection check: flags GraphQL endpoints that leave introspection enabled (full schema
  disclosure), with remediation guidance.
- The scanner now inspects responses for more sensitive exposure: payment card numbers (Luhn-validated, masked),
  weak JSON Web Tokens (unsigned alg:none, or no expiry), active mixed content on HTTPS pages, and POST forms
  with no anti-CSRF token.
- SSRF detection now also catches cloud-metadata SSRF (169.254.169.254) without needing an out-of-band listener.
- Scans now also fuzz REST-style URL path segments (e.g. /api/users/123, /files/report.pdf), so every check
  tests path ids and filenames, not just query/body parameters.
- Audit results are listed most-severe first, with a severity breakdown when a scan finishes (e.g. "2 high,
  3 medium, 5 low").
- Add-ons can now register their own scanner checks (ctx.add_scan_check), which run alongside the built-in
  checks at Fast and Thorough intensity.
- HTTP/2 interception is now on by default in the intercepting proxy and handles a page's many streams at the
  same time, so modern sites are captured fully without slowing down (it was previously experimental and off).
- This build: smoother browsing — the start page now updates in place instead of reloading every time news,
  weather or the vulnerability feed arrives, and Wyrm's own pages no longer flash white when they open.
- The start-page weather reads "4°C Clear" again (the temperature and condition no longer run together).
- No more crash when quitting, including private windows.
- A web page can no longer forge rows in the API & WebSocket capture view; those rows are now labelled
  "page-reported", and capture also records URL/Request bodies, request headers and failed requests.
- Anti-fingerprinting no longer makes you stand out: the WebGL graphics card now matches your real operating
  system, repeated canvas reads give the same result, every frame of a page sees the same values, and your own
  drawings on a page are never altered.
- Your AI Triage API key now lives in the system keychain (macOS Keychain, Windows Credential Manager, Linux
  Secret Service) and is removed from the settings file; Settings → AI has a Test connection button and errors
  show the HTTP status and reason.
- Your browsing history, engagements and findings are now private to your user account on this computer, and
  history is kept in a single place.
- The Proxy panel shows when upstream TLS isn't being verified, and that choice is now per engagement.
- Active scans (nuclei, katana, naabu…) are checked against the engagement scope at the moment they start —
  IP ranges included — and automatic page analysis stays passive.
- Page info now finds postMessage handlers added with addEventListener.
- Faster scans: katana crawls small sites about a third faster and also parses JavaScript for endpoints;
  nuclei's default scan focuses on exposures, misconfigurations, headers and technologies — the same findings
  as the full template set in about half the time — with a fastest "automatic" mode and the full set one click
  away.
- New "Freeze updates" setting (or WYRM_NO_UPDATE=1) for demos and engagements: no automatic app installs and
  no daily tool/template refresh.
- macOS builds are ready for Developer ID signing and notarization (enabled once the signing certificate is
  added to the release workflow).

- Security hardening: anti-fingerprinting no longer reveals that you're using Wyrm and now uses realistic,
  per-session values, so the feature protects your privacy instead of making you easier to single out.
- Web pages can no longer open restricted addresses (internal pages, local files, or in-page scripts), and a
  website can no longer read your browsing history.
- The Security panels now show everything captured from a target site as plain, inert text, and a page can no
  longer forge or inject rows into the Traffic/API view.
- Your AI Triage API key is now encrypted on your device (Windows DPAPI) instead of being kept in plain text.
- The intercepting proxy now protects its certificate-authority key and automatically removes its trusted
  certificate after a crash, so it never lingers.
- Updates now require a verified checksum and reject a damaged or tampered installer; the installer also locks
  down its program folder so other users on the PC can't modify it.
- AI Triage ships with a working default model, the About box shows the Chromium engine version, and Recon now
  reads IP and host:port targets correctly (e.g. 127.0.0.1:8777).
- The Security panel closes with one clear control, and a detached panel closes with Ctrl+W.
- Vertical tabs redesigned as a clean left-hand list (readable titles + favicons), replacing the old rotated
  tab bar that showed an empty panel; the top tab strip hides while it's on.
- Open a local file by typing its plain path (e.g. C:\folder\image.png), not just file://.
- Fixed the Update button: it now shows download progress and responds to the first click (no more clicking
  several times) — clicking while an update is downloading restarts to finish as soon as it's ready.
- Customize backgrounds: a new Gradients set (vibrant multi-colour and a mesh gradient), and the live-wallpaper
  cards now preview each scene (weather, aurora, matrix, particle network, starfield) instead of one gradient.
- Most visited: the start page now shows tiles for the sites you visit most (from your local history), like
  other browsers — remove one with ×, or turn the whole row off in Customize → Start page.
- Deleting a shortcut or bookmark no longer reloads the start page — it updates in place.
- Bookmark the current page with Ctrl+D; mute a noisy tab from its right-click menu.
- Right-click any page for quick security actions: Scan this page, Send to Repeater, and Copy as cURL.
- More tools in the menu: New window (Ctrl+N), Downloads, and a More tools submenu (find, zoom, full screen,
  print, save page, view source, developer tools).
- Separate Weather and Location toggles for the start page, and setting your city now shows matching places to
  pick from (accurate, no more IP guessing).
- Bookmarks bar at the top, like other browsers: your shortcuts and folders (folders open a drop-down menu),
  each showing the site's own logo. Right-click it to add a bookmark or folder; toggle it from the Layout menu
  or with Ctrl+Shift+B. Right-click a folder for Open all / Rename / Delete.
- Redesigned Customize: a centered panel with a left sidebar (Background, Start page) and a card grid — pick a
  wallpaper, upload your own, choose a live wallpaper, solid colour, or none. Hover a card to delete an upload.
- Tidier toolbar: removed the duplicate shield icon. The Shields button opens the security panel, and
  Ctrl+Shift+S still toggles it.
- HTTPS certificate viewer: click the lock in the address bar to see the site's certificate — issuer, validity,
  alternative names, key, signature, the negotiated TLS version and cipher, and the SHA-256 fingerprint, with a
  one-click Copy PEM. It shows expired and self-signed certificates too (handy for testing).
- Cleaner address bar: the https:// scheme is hidden (the lock icon shows security), and right-click adds
  "Paste and go" plus a choice of searching your selection on the web or for vulnerabilities.
- Start-page shortcuts (speed dial): add and remove your own sites, each showing the site's own logo.
- Show or hide the start-page weather and location from Customize → Start page.
- Settings redesigned: a left sidebar with a search box, so you can find any setting fast.
- History: a "Recently closed" section to restore tabs you closed, like other browsers.
- A cleaner update notification with the app logo and tidier "What's new".
- Faster Traffic panel when there are thousands of requests.

## v0.4.0

- Realistic live weather wallpaper (Customize → Live weather): the start-page background is now drawn to look
  real, not abstract — volumetric sunlit clouds, a sky that shifts from dawn to day to dusk to night with sun
  glow and god-rays, parallax rain with ground ripples, depth-layered snow, drifting fog, and storms with
  branching lightning. Runs offline, no video files.
- Accurate weather location: Wyrm now uses your device's location service (Wi-Fi/GPS, like a phone's weather app)
  for a precise city, falling back to IP if that's unavailable. Wrong place? Click the location on the start page
  to set your city by name — your choice always wins.
- Start-page shortcuts (speed dial): a grid of your own sites and tools you can add and remove, like other browsers.
- Vertical tabs (Layout menu → Vertical tabs): move the tab bar to a left panel, like Edge/Arc — handy with many
  tabs. Off by default.
- Clock format: click the start-page clock to switch between 24-hour and AM/PM.

## v0.3.0

- WebSocket frame editing (Security panel → WebSocket): with the intercepting proxy on, every WebSocket frame
  — even over wss:// (TLS) — is decoded and shown live. Turn on "Intercept frames" to pause a text frame, edit
  its payload and forward it, forward it unchanged, or drop it. Developers: Kwan, Oda.
- Workflows (Security panel → Workflows): Caido-style automation pipelines that rewrite live traffic through the
  proxy — set/remove request or response headers, regex find/replace in bodies, force a response status — scoped
  to URLs you choose, applied to HTTPS too. Build, enable and reorder steps; each workflow shows how often it fired.
- Session / auth macros (Security panel → Session / auth): define a login macro (one request). When a response
  looks logged-out (a 401/403, or text you specify), Wyrm re-runs the macro, grabs the fresh session cookies and
  injects them into later in-scope requests — so long Scanner/Intruder runs don't die when the session expires.
  Right-click a proxy flow → Send to Session macro to fill it in.
- Technology logos: Scanner → Technologies now shows each detected technology's logo (the open Wappalyzer icon
  set, fetched on demand and cached locally).

## v0.2.0

- Animated live wallpapers (Customize → Background): Aurora, Matrix rain, Particle network, Starfield — drawn
  by Wyrm itself, no video files, run offline. (Replaces the bundled sample videos; keeps your own image/video upload.)
- Everything's bundled now: Tor and the nuclei templates ship inside the installer, so Tor windows and nuclei
  scans work right after install with no extra download
- The security tools auto-update: when you're online, Wyrm quietly fetches newer ProjectDiscovery releases
  (and nuclei templates) in the background, once a day
- Smarter updates: routine updates (same version line) now install automatically when you restart Wyrm — no
  more clicking "Update" on every build. Only feature/major releases (or unusually large ones) ask you to update
- Intercepting HTTPS proxy (Burp/Caido-style) — Security panel → Proxy. Turn it on (installs a local CA and
  restarts) and every request/response flows through Wyrm: the full messages, with bodies, are captured and
  searchable. Turn on "Intercept responses" to pause a response, edit its body, and forward it to the page.
  Right-click a flow → Send to Repeater / Intruder. Developers: Kwan, Oda.

## v0.1.0

- First-run welcome screen introducing Wyrm's main tools
- API & WebSocket capture (Security panel → API & WebSocket): opt-in, shows fetch/XHR calls with request and
  response bodies, and WebSocket frames, from the pages you browse — no proxy needed (read-only; send to Repeater)
- Location control now has three modes (Settings → Privacy): Normal, Hide (deny every request — disappear), or
  Show a chosen location (appear elsewhere, e.g. match your VPN/Tor exit)
- Frosted-glass start page over image/video backgrounds, keeping the IBM Carbon square style
- New OOB Interactions (Security panel → OOB Interactions): a Collaborator-style callback listener to confirm
  blind bugs (blind SSRF, blind XSS, SSTI, XXE, OOB command injection). Start the listener, copy the unique
  payload URL into a target, and watch incoming callbacks (time, source IP, method, path, headers, body).
  It listens on your machine, so it catches callbacks from hosts that can reach you (internal targets, your LAN,
  or any target when Wyrm runs on a public IP / with the port forwarded)
- "Send to" bus: right-click traffic → Send to Repeater / Intruder / Comparer, so the tools work together
- Everything from the 0.0.x line: built-in ProjectDiscovery tools, Intercept, Technologies + JS recon,
  video/image backgrounds, downloads panel, Hacker theme, and many fixes

## v0.0.8

- Downloads button in the toolbar (Ctrl+J) with a downloads panel, like other browsers: see progress, and
  Open or Show-in-folder each finished file (Open now checks the file is there and reports if it can't open it)
- Home page background can now be a video: pick a built-in video wallpaper, or upload your own (Customize →
  Background). Videos are WebM; your uploaded MP4 may not play because Wyrm's engine ships no H.264 codec
- Extensions: clearer note that extensions needing Chrome background APIs (like Wappalyzer) can't fully run in
  Wyrm yet — use Scanner → Technologies for technology detection instead
- New Scanner → JS recon: pulls endpoints, API paths and leaked secrets (AWS, Google, GitHub, Stripe, Slack,
  JWTs, private keys and more) from the open page's scripts — inline and same-scope external (LinkFinder /
  SecretFinder style). Interesting endpoints (admin, token, api, graphql …) are starred
- Home page now shows a live clock, the date, and your location + weather (based on your exit IP, so it follows
  a VPN / Tor; turn it off in Settings)
- Downloads: choose where to save each file (or set a default folder in Settings), and Open / Show-in-folder
  when a download finishes
- Detected technologies now show their category and link straight to CVE searches (Wyrm, NVD, CVE Details),
  with the version included
- Location control (Settings → Privacy): report a chosen position to websites so it matches your VPN/Tor exit,
  not your real GPS ("Use my IP location" fills it in)
- Extensions manager shows each extension's status, and warns when an extension can't fully run in Wyrm
- Fixed: switching tools in the Security panel sometimes needed two clicks
- Fixed: Developer Tools showed two close buttons
- Tor on macOS: load the bundled libraries correctly and clear the download quarantine so it starts

## v0.0.7

- Scanner → Technologies detects far more, with versions and categories: it now inspects the live page like
  Wappalyzer (JavaScript globals, page elements, every script URL, meta tags, cookies, headers) against ~7,700
  open fingerprints. Example: nextjs.org went from 3 to 16 technologies, with Next.js and other versions
- Fixed: response headers (Server, Set-Cookie, ...) of open pages weren't captured

## v0.0.6

- Scanner → Technologies now analyses the page you have open (its HTML and response headers), like Wappalyzer:
  works behind bot checks and logins, and doesn't contact the site again. Leave the target empty to use it
- Intercept button in the toolbar (pause icon, Ctrl+Alt+I); it lights up while requests are being held
- Note: the Wappalyzer extension itself can't run in Wyrm (its background needs Chrome's toolbar API, which
  Qt WebEngine doesn't provide); use Scanner → Technologies instead

## v0.0.5

- Fixed: Wyrm crashed when closing with an extension switched on and an engagement profile open
- Fixed: extension popups closed as soon as you clicked inside them; they now stay open (Esc or click away closes)
- New Extensions button (puzzle piece) in the toolbar: your extensions and their popups in one click
- Intercept (Burp-style), ⋮ → Intercept requests or Ctrl+Alt+I: hold page requests and form submissions, edit the
  method, URL, headers and body, then Forward, Drop, or send to Repeater / Intruder
- Traffic: right-click → Send to Intruder, next to Send to Repeater
- Faster: the window opens about 40% sooner, and ad/tracker checks on every request are 4x faster
- New theme: ⋮ → Theme → Hacker (pro dark), graphite with an orange accent and monospace data views

## v0.0.4

- Fixed: the browser froze or closed after adding an extension, and when it started with one switched on.
  Extensions such as Wappalyzer now install, stay on after a restart and open their popup (⋮ → Extensions)
- Note: Qt WebEngine supports only part of Chrome's extension features, so some extensions may not work
  fully (for example Wappalyzer's toolbar badge); their popups and page features work

## v0.0.3

- Extensions: add Chrome extensions (Manifest V3) from the Chrome Web Store, a .zip / .crx file or a folder
  (⋮ → Extensions); switch them on/off or remove them; never run in private or Tor windows
- Chrome Web Store pages show an “Add to Wyrm Browser” bar: install extensions such as Wappalyzer in one click
- Scanner → Technologies: built-in Wappalyzer-style detection of what a site is built with (CMS,
  frameworks, servers, CDN, analytics)
- Wyrm Shield warnings before adding an extension (what it will be able to do) and before keeping files that
  can run code (programs, scripts, installers, macro documents); the safe choice is always the default
- Security tools: dnsx, tlsx, cdncheck, alterx and katana fixed for the latest tool versions; asnmap
  explains that it needs a free ProjectDiscovery Cloud API key
- Scanner target box takes a domain, URL, host:port, IP, IP range or AS number; each tool gets what it
  needs (https:// or http:// picked automatically, ports kept, ranges for naabu/httpx/tlsx) and
  the status line shows exactly what ran
- Repeater: loading animation while the response Preview renders
- Security tools: fixed "charmap codec can't decode" errors; Stop works instantly; failures say why
- Updates are checked against the release's SHA-256 before installing; Linux now updates in place too
- ProjectDiscovery tools now come built in: subfinder, dnsx, naabu, httpx, katana, nuclei, tlsx, asnmap,
  cdncheck, uncover, mapcidr and alterx are installed with the browser — nothing extra to set up; developer: @kwan
- Windows installer: the security tools are optional ("Browser only"), in case your antivirus objects to them
- Updates install silently: the browser closes and comes back updated, no Setup window
- Each release lists SHA-256 checksums of every download, so you can verify what you installed
- Scanner now runs the ProjectDiscovery tools you have installed — subfinder, dnsx, naabu, httpx, katana,
  nuclei, tlsx, asnmap, cdncheck, uncover, mapcidr, alterx — with live results; developer: @kwan
- Tools that contact the target run on in-scope hosts only
- Update button now asks "Restart now" or "Later"; choosing Later installs quietly when you close the browser
- Port scanner: nmap options appear only when nmap is installed (built-in TCP scan otherwise)
- Pointing-hand cursor on every clickable control (buttons, checkboxes, tabs, dropdowns)

## v0.0.2

- History: every page you visit, by day, with search and remove (⌘Y / Ctrl+H) — developer: @kwan
- Clear browsing data: history, address-bar history, cookies and cached files in one place — developer: @kwan
- Scanner: port scan of the top 100 TCP ports (uses nmap if installed) for in-scope targets — developer: @kwan
- Scanner: CORS misconfiguration test, after Chen et al., USENIX Security 2018 — developer: @kwan
- Scanner: clickjacking test and framing proof-of-concept, after Huang et al., USENIX Security 2012 — developer: @kwan
- Start-page wallpaper is cached: going back Home or restarting shows it instantly, no re-download
- Recon: ProjectDiscovery Chaos search (~800 public bug-bounty programs) and private windows (from v0.0.1)

## v0.0.1

- Recon: ProjectDiscovery Chaos — search ~800 public bug-bounty programs and load their subdomains
- Recon: subdomains from certificate logs (crt.sh), Wayback Machine URLs, robots.txt / sitemap / security.txt
- Private windows (Ctrl+Shift+N / ⇧⌘N): history, cookies and site data are deleted when you close them
- Tor windows: browse through the Tor network, nothing saved to disk
- Security panel: page security grade, traffic, site map, Intruder, DOM analysis, findings and reports
- Tools: Repeater, Decoder, JWT, Hash, Match & Replace, Comparer, Sequencer and AI Triage
- Shields: blocks ads, trackers, malware and phishing; anti-fingerprinting, HTTPS-Only, encrypted DNS
- Start page: latest cybersecurity news, CISA exploited-vulnerability feed, customizable background
- Search: Security Search for CVEs, IPs and domains, plus logos for every search engine
- One-click updates, reopens your tabs, asks before closing, Red/Blue team modes and a built-in guide (F1)
