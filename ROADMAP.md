<!--
  Wyrm — ROADMAP.md
  Development roadmap toward the 2027 demo. Built weekday-by-weekday; each feature is developed, tested
  locally, then reviewed by the maintainer before it is pushed/released. Seeded from EXPLOITATION.md +
  FEATURES.md. Keep this current: move items between sections and date them as they progress.
-->
# Wyrm — Development Roadmap (toward the 2027 demo)

**Cadence:** one roadmap item at a time, Mon–Fri. Each is built → tested locally → **reviewed by the
maintainer in the live app** → only then pushed (every push builds all-OS + releases). Status legend:
`✅ shipped` · `🧪 in review` (built + tested, awaiting maintainer sign-off) · `⏳ planned`.

## In review
- 🧪 **GraphQL toolkit** (Tools → GraphQL) — _started 2026-12-24_. Introspection schema dump; field-suggestion
  (“clairvoyance”) recovery when introspection is off; batching / alias amplification (rate-limit bypass proof);
  CSRF test (operation over GET). Backend `wyrm/security/graphql.py` (+tests), UI in `panels/tools.py`.
- 🧪 **GraphQL query-depth / cost DoS indicator** (Tools → GraphQL → _Analyze cost_ / _Depth probe_) —
  _started 2026-12-24_. Static cost scoring of an operation (depth / selections / alias fan-out); live
  depth probe that auto-finds a self-referential cycle from the schema, nests it once, and reports whether
  the server enforces a depth / complexity limit. Non-destructive (probe depth clamped ≤100). `graphql.py`
  `query_metrics` / `assess_cost` / `find_cyclic_field` / `build_nested_probe` / `analyze_depth_response` (+tests).

- 🧪 **API Authz — BOLA/IDOR + multi-session replay + mass assignment** (Tools → API Authz) — _started 2026-12-24_.
  Imports OpenAPI/Postman/GraphQL via `apispec.py`; detects object IDs (path/query/body) and sends neighbour-swapped
  variants (distinct-object detection via `bola.idor_hits`); **Replay as B** replays the same object request with
  another user's headers for a confirmed BOLA proof (surfaces the previously-unwired `bola.py` multi-session replay);
  injects privileged fields into write bodies and flags reflected ones. Backend `apiauthz.py` + `bola.py`, UI in
  `panels/tools.py`.

## UI / identity
- 🧪 **Venom signature theme** (⋮ → Theme → Venom (emerald)) — _added 2026-12-24_. Wyrm's own emerald-on-near-black
  look with a faint acid-green accent/glow on actions; mono data views; coral-red accent in Red-team mode. Now the
  featured default for fresh installs (never overrides an existing saved theme). `theme.py` palette + `VENOM_QSS`,
  registered in the Theme menu / Customize picker.

## Performance
- 🧪 **Lazy Tools sub-tools** — _2026-12-24_. The Security panel's 12 Tools sub-tools now build on first
  selection instead of all up front. Measured: window construction **1.36s → 1.02s (−25%)**, **~335 fewer
  widgets** per window at startup (faster open-panel / new-window / tab tear-off). Entry points
  (`_select_tool` / `load_request` / `compare_add` / `_r_live`) ensure-build on demand; live Match & Replace
  rules are unaffected (they live in `win.rules`).

## Next up (API / GraphQL track)

## HTTP-layer track
- 🧪 **Request smuggling confirmation** (Tools → Smuggle) — _started 2026-12-24_. Surfaces the existing
  `smuggle.py` confirmation backend as a guided UI: pick CL.TE/TE.CL + a TE obfuscation, sends a control request
  and a non-destructive timeout probe over a raw socket (`desync.probe`), classifies the timing (`desync.verdict`).
  Never builds a victim-poisoning payload.
- 🧪 **Web cache poisoning proof** (Tools → Cache Poison) — _started 2026-12-24_. Promotes the scanner's
  _suspected_ unkeyed-header reflection to a served-from-cache proof. Appends a unique `?cb=<token>` cache-buster
  so it only poisons its own isolated key (never the live shared entry), sends an unkeyed header with a canary,
  then re-fetches the same busted URL **without** the header — a canary served back confirms poisoning. Backend
  `wyrm/security/cachepoison.py` (`cache_buster` / `is_cacheable` / `cache_state` / `verdict` + tests), UI in
  `panels/tools.py`.
- 🧪 **Web cache deception proof** (Tools → Cache Deception) — _started 2026-12-24_. Promotes a _suspected_
  deception to a served-from-cache proof. You supply the sensitive URL, your session headers and an
  authenticated-only marker; Wyrm fetches the page authenticated, grafts bogus static-looking suffixes carrying a
  unique token (`/account/<token>.css`, `;.css`, `%2f.css`…) so it only caches its own key, then re-fetches each
  crafted URL **without** the session — a marker leaked to the session-less request confirms the bug. Backend
  `wyrm/security/cachedeception.py` (`deception_urls` / `swallowed` / `marker_leaked` / `verdict` + tests), UI in
  `panels/tools.py`.
- 🧪 **Host-header injection proof** (Tools → Host Header) — _started 2026-12-24_. Sends the request with each
  host header (`Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `Forwarded`) set to a unique canary
  domain and classifies **where** it reflects — `Location` redirect, `Set-Cookie`, another header, or an absolute
  body link (password-reset-link poisoning) — ranked by severity. Non-destructive (canary host only). Backend
  `wyrm/security/hostheader.py` (`find_sinks` / `SINK_RANK` / `verdict` + tests), UI in `panels/tools.py`.

- 🧪 **CORS misconfiguration prober** (Tools → CORS) — _started 2026-12-26_. Requests the endpoint once per forged
  `Origin` (arbitrary site, `null`, your-domain-as-a-prefix, an arbitrary subdomain, an http downgrade) and
  classifies the `Access-Control-Allow-Origin` / `Allow-Credentials` returned — reflected-with-credentials is
  flagged critical, `null`-with-credentials high, wildcard/no-credential cases lower. Also sends a **preflight
  (OPTIONS)** probe (credentialed cross-origin PUT approved → rated above a read). Non-destructive (only sets an
  Origin header, reads CORS headers), scope-gated. One-click **Add to findings** saves the worst result into the
  report. Backend `wyrm/security/cors.py` (`probe_origins`/`classify`/`classify_preflight`/`verdict` + tests,
  12/12), UI in `panels/tools.py`.

## Exploitation / proof-of-impact track
- 🧪 **Deserialization → RCE** (Tools → Deserialize) — _started 2026-12-25_. Promotes `deser.py` sink detection to
  an **OOB-confirmed proof of RCE**, non-destructively. Detects the platform (Java/PHP/pickle/.NET/Ruby/Node),
  builds a gadget whose only action is a callback to the OOB listener; crafts Python-pickle + node-serialize
  gadgets natively, and emits the exact ysoserial/phpggc/ysoserial.net generator command (benign callback
  pre-filled) for the rest. Scope-gated send (Cookie/query/body), polls `oob.oob_hit` for the token → `verdict`.
  Backend `wyrm/security/deser.py` (`oob_command`/`python_pickle_payload`/`node_serialize_payload`/`proof_payload`/
  `verdict` + tests), UI in `panels/tools.py`.
- 🧪 **File read/write → RCE chaining** (Tools → File → RCE) — _started 2026-12-25_. Escalation layer over the
  LFI/traversal read primitive (`exploit.traversal_payloads`). Read chain: finds the working traversal (via
  `/etc/passwd`), then reads a curated set of RCE-enabling files (SSH keys, Laravel/Django/Flask/Rails secrets,
  AWS creds, wp-config, Tomcat users) through it and reports the escalation each leak unlocks. Write proof: a
  benign OOB-callback file per language (php/jsp/aspx/python/shell). Backend `wyrm/security/filechain.py`
  (`TRAVERSAL_STYLES`/`build_candidate`/`read_confirmed`/`rce_leads`/`write_proof`/`verdict` + tests), UI in
  `panels/tools.py`.
- 🧪 **SSTI confirmation → RCE** (Tools → SSTI) — _started 2026-12-30_. Promotes a _suspected_ server-side template
  injection to a confirmed one, non-destructively. Sends one arithmetic probe per template syntax (`{{a*b}}`,
  `${a*b}`, `#{a*b}`, `<%= a*b %>`, `@(a*b)`) with **fresh random operands** — product returns + literal gone =
  evaluated = SSTI (random operands avoid a coincidental on-page number). A follow-up probe fingerprints the engine
  (`{{7*'7'}}` → `7777777` Jinja2 vs `49` Twig). Opt-in RCE step builds the engine's gadget (Jinja2/Twig/Nunjucks/
  Freemarker/Velocity/Smarty/Mako/ERB/EJS/Thymeleaf/Razor) whose only action is an OOB callback. Backend
  `wyrm/security/ssti.py` (`arithmetic_probes`/`evaluated`/`candidate_engines`/`narrowing_probe`/`identify_engine`/
  `rce_payloads`/`oob_command`/`verdict_eval`/`verdict_rce` + tests, 12/12), UI in `panels/tools.py`.
- 🧪 **NoSQL-injection confirmation → auth bypass / blind extraction** (Tools → NoSQL) — _started 2027-01-01_.
  Promotes a _suspected_ MongoDB-style injection to a confirmed one, non-destructively. Paste the captured JSON
  body; **Test operators** swaps a string field for a query operator object (`$ne`/`$gt`/`$regex`/`$nin`) and
  compares to the original (changed result = injectable); **Auth bypass** builds the canonical no-password login
  bodies (and both-fields-as-operators to log in as the first user); **Extract field** recovers a hidden value
  char-by-char with anchored `$regex` probes (boolean oracle via success marker or status/length differential).
  Backend `wyrm/security/nosql.py` (`is_json`/`parse_fields`/`set_field`/`operator_payloads`/`string_payloads`/
  `authbypass_bodies`/`charset`/`prefix_pattern`/`exact_pattern`/`regex_body`/`extraction_step`/`is_true`/
  `verdict_operator`/`verdict_bypass` + tests, 13/13), UI in `panels/tools.py`.
- 🧪 **XXE confirmation → file read / OOB proof** (Tools → XXE) — _started 2027-01-01_. Promotes a _suspected_
  XML external-entity bug to a confirmed one, non-destructively. Paste the captured XML body; Wyrm grafts a
  `<!DOCTYPE>` external entity and references it in the first text node. **Confirm blind (OOB)** points the entity
  at the OOB listener (a callback proves the parser resolved it, even blind); **Confirm file read** reads a local
  file and matches its signature (`/etc/passwd`/`win.ini`) for in-band disclosure, with a curated escalation set
  (SSH keys, `.env`/framework secrets, cloud creds) mapping each leak to the access it unlocks; **Build exfil DTD**
  emits the parameter-entity out-of-band exfiltration chain; plus XInclude/SVG variants for no-DOCTYPE and
  upload cases. Backend `wyrm/security/xxe.py` (`is_xml`/`inject_entity`/`oob_payload`/`file_read_payload`/
  `file_leaked`/`read_leads`/`param_entity_dtd`/`param_entity_payload`/`xinclude_payload`/`svg_payload`/
  `verdict_oob`/`verdict_file` + tests, 12/12), UI in `panels/tools.py`.
- 🧪 **Open-redirect confirmation** (Tools → Open Redirect) — _started 2026-12-30_. Promotes the scanner's
  _suspected_ unvalidated redirect to a reproducible PoC. Fires a curated bypass set (`//canary`, `/\canary`,
  `https:/canary`, `target@canary`, triple-slash, fragment/question confusion) carrying a unique canary host, then
  resolves the destination the way a browser would (backslash→slash, userinfo, single-slash quirk) across the
  Location/Refresh headers and `<meta refresh>` / JS `location` body sinks — a destination of the canary host is a
  confirmed open redirect, with an OAuth/phishing/SSRF chaining note. Read-only (never follows the redirect).
  Backend `wyrm/security/openredirect.py` (`payloads`/`destination_host`/`classify`/`body_redirect_targets`/
  `find_sink`/`chaining_note`/`verdict` + tests, 11/11), UI in `panels/tools.py`.
- 🧪 **CSRF confirmation → one-click PoC** (Tools → CSRF) — _started 2026-12-31_. Promotes a _suspected_ cross-site
  request forgery (the analyzer's "POST form without a CSRF token") to a reproducible PoC. You paste the captured
  state-changing request; Wyrm weighs every defense that would stop a cross-origin forgery — an anti-CSRF token
  field, a guard header a plain form can't set (`X-Requested-With`/`X-CSRF-Token`/`Authorization`), a content-type
  no HTML form can produce (JSON), a `SameSite` session cookie — and, when nothing blocks it, builds the exact
  attacker page: an auto-submitting HTML form (form-producible bodies) or a credentialed `fetch` (JSON /
  PUT/PATCH/DELETE). Copy / save / **Add to findings** with the PoC as evidence. Pure static — **nothing is sent**
  from the tool. Backend `wyrm/security/csrf.py` (`is_state_changing`/`body_kind`/`form_producible`/`parse_params`/
  `find_token_params`/`required_guard_headers`/`samesite_blocks`/`assess`/`verdict`/`build_form_poc`/
  `build_fetch_poc`/`build_poc` + tests, 15/15), UI in `panels/tools.py`.
- 🧪 **Known-CVE → exploit matching** (Tools → CVE Exploits) — _started 2026-12-25_. Pins the *concrete* public
  exploits for a CVE on top of the existing KEV/EPSS/CVSS ranking (`secsearch`): vetted Exploit-DB references
  first, then the most-starred GitHub PoCs (nomi-sec PoC-in-GitHub), with an exploit-maturity label
  (weaponized/public-exploit/poc/none). Lookup only — sends nothing to a target, never runs the exploit. Backend
  `wyrm/security/exploitmatch.py` (`poc_url`/`parse_pocs`/`edb_from_refs`/`maturity`/`pin` + tests), UI in
  `panels/tools.py`.
- 🧪 **Scoped credential attacks** — password spraying against the engagement's own login, lockout-aware. _In review._
  Backend `wyrm/security/spray.py` (`plan` lockout-safe schedule, `attempt_order`, `pause_after_round`, `is_lockout`,
  `classify` success/failure/lockout + tests, 7/7). UI shipped in **Tools → Password Spray**: scope- and
  authorization-gated, **Preview plan** (attempts, rounds/window, pauses, lockout-safe verdict), a deliberate
  known-failure baseline to classify each response, lockout-window pauses, and a hard halt on the first lockout
  signature. Docs on all four surfaces. Sends real login attempts via `requests` (captures `Location`).

## Reporting / workflow track
- 🧪 **One-click engagement report polish** — _In review._ The PDF/HTML/Markdown report now leads the executive
  summary with a **priority-findings rollup** (critical/high first), formats HTTP-exchange evidence as a **proof of
  concept** with request/response split out, and closes with a **retest checklist** (one tick-box row per finding).
  `wyrm/security/report.py` (`_priority_findings`, `_poc_segments`, `_is_poc`) + tests (16/16 in `test_report.py`).
- 🧪 **Top-level roadmap status in-app** — _In review._ This file is now rendered inside the browser at
  **wyrm://roadmap** (⋮ → _Roadmap — what's shipped & coming_, and linked from both built-in guides): a
  shipped/in-review/planned tally, then every item grouped by track with a status badge. `wyrm/roadmap.py`
  (`parse`/`load`, bundled via `wyrm.spec` + a build-time presence check) + `pages.render_roadmap` + tests
  (`test_roadmap.py`, 4/4).

## Product / UX track
- 🧪 **Editions — Standard vs Enterprise** — _started 2026-12-29._ An honest in-app comparison at **wyrm://editions**
  (⋮ → _Editions — Standard vs Enterprise_, linked from both guides): Standard = the complete single-user toolkit
  shipping today; Enterprise = the planned team/org direction (collaboration, governance, SSO, support). Positioning
  only — no feature gating; unbuilt items are marked **Planned**. The edition also shows in **About Wyrm**.
  `wyrm/edition.py` (single source of truth) + `pages.render_editions` + tests (`test_edition.py`, 8/8).
- ⏳ **Enterprise capabilities** — team engagements, centralized findings, RBAC, audit log, SSO/SAML, custom report
  branding, priority support. Positioned on the Editions page today; implementation to follow.
- 🧪 **Localization — English & Khmer (ខ្មែរ)** — _started 2026-12-29._ A dependency-free translation layer
  (`wyrm/i18n.py`): English in-code, other locales lazy-loaded from bundled `wyrm/locales/<code>.json`, with
  English→key fallback so a missing string never crashes the UI. First version ships **English + Khmer**, switchable
  from ⋮ → _Language_ **or right on the first-run welcome screen**, and **applies live** — the ⋮ menu rebuilds and
  the page re-renders on the spot, no restart. Khmer ships as **beta** (wording still being refined). The menu, the
  welcome page and the Editions page are wired through `t()`. Tests (`test_i18n.py`, 12/12). More languages drop in
  as reviewed JSON files.
- ⏳ **Full UI localization** — extend `t()` coverage to every panel, dialog and built-in guide, and add more
  reviewed languages (Korean, Chinese, Japanese, Spanish, French are registered).

---
_Shipped features live in [FEATURES.md](FEATURES.md); the offensive-capability catalog is in
[EXPLOITATION.md](EXPLOITATION.md). This file tracks what's next and what's awaiting review._
