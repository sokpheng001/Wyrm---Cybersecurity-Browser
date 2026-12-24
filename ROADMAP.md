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

## Exploitation / proof-of-impact track
- ⏳ **Deserialization → RCE** (guarded, scope-gated).
- ⏳ **File read/write → RCE** chaining.
- ⏳ **Known-CVE → exploit matching** — KEV/EPSS-ranked stack CVE → pinned public exploit, explicit confirm.
- ⏳ **Scoped credential attacks** — password spraying against the engagement's own login, lockout-aware.

## Reporting / workflow track
- ⏳ **One-click engagement report polish** — richer PoC formatting, severity rollups, retest checklist.
- ⏳ **Top-level roadmap status in-app** — surface this file in the Overview tab.

---
_Shipped features live in [FEATURES.md](FEATURES.md); the offensive-capability catalog is in
[EXPLOITATION.md](EXPLOITATION.md). This file tracks what's next and what's awaiting review._
