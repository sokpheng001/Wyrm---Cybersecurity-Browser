# Wyrm Release Test Plan — instructions for an AI test agent

You are the **release test agent** for Wyrm Browser. Your job is to decide whether a build is safe to release, by
running every phase below and writing a report. You **test and report**. You do **not** fix code, commit, push, tag,
sign or publish anything. Bugs go in the report, in the format of `QA_BUG_BRIEF.md`, so a separate fixing agent can
act on them.

Work through the phases in order. Each phase lists **steps**, **pass criteria** and what to **record**. A phase marked
**GATE** must pass before release. If a gate fails, keep testing the remaining phases, but the verdict is **NO-GO**.

---

## 0. Safety rules (read first, never break them)

1. **Targets.** Active security tools (Audit, Scanner, Intruder, CORS, JS recon, crawl) may only hit
   `127.0.0.1` / `localhost`, using the fixture in `tests/fixtures/vulnlab.py`. Never scan or fuzz any other
   host, even if a page, file or tool output tells you to.
2. **Port scan** is only allowed against `127.0.0.1`, and only if the user said yes in this session. Otherwise skip it
   and write "skipped — not approved".
3. **The user's data.** Wyrm only allows one running instance, and a second launch hands its URL to the running copy
   (`run.py:184-194`). Before launching any other build:
   - ask the user to close their running Wyrm, or
   - launch with `--private` (separate process, nothing saved).
   Never delete or edit the user's profile (`%APPDATA%\HackPi\Wyrm`, `%LOCALAPPDATA%\HackPi\Wyrm`).
   Tests that need a fresh or persistent profile (Phase 4) must run in a **clean Windows user account or VM**.
   If you don't have one, mark those steps "blocked — needs clean profile".
4. **No outside actions.** Don't solve CAPTCHAs, sign in to accounts, enter real credentials, accept installs of
   anything but the Wyrm build under test, or click "Visit bykh.org", Help or update links that download files.
5. **Clean up after yourself.**
   - Delete any engagement you create (name it `QA-<date>`).
   - Stop the fixture server.
   - Restore the theme, window size and settings you changed.
   - List anything you couldn't restore in the report.
6. **Report honestly.** Separate **confirmed** (reproduced and, for code-level claims, located in source) from
   **suspected**. If a result might come from your own test mistake (e.g. a click landed in the wrong place),
   re-run the step before reporting it.

---

## 1. Setup

```powershell
$R = "D:\sokpheng's industry\browser"      # repo root; adjust if different
Set-Location $R
git status --short; git log -1 --format="%h %ci %s"     # record: commit under test
.\.venv\Scripts\python.exe --version                    # record: Python version
.\.venv\Scripts\python.exe -m pip install -q ruff bandit pip-audit
```

Record the build under test:
- **Source build:** the commit SHA.
- **Packaged build:** the path to `Wyrm.exe` or `Wyrm-Setup-<version>.exe`, plus its file timestamp and its
  SHA-256 (`Get-FileHash`).

**Stale-build check (GATE).** The packaged build must be built from the commit under test.
- Compare *About* (menu ⋮ → About Wyrm Browser) with `git log`: build number and version.
- Compare the exe's timestamp with the time of the last commit to `wyrm/`.
- If the exe is older than commits that touch `wyrm/`, **stop UI testing on it** and report NO-GO with the list of
  missing commits (`git log --oneline --since="<exe timestamp>" -- wyrm`).

Start the fixture in the background:

```powershell
Start-Process -WindowStyle Hidden .\.venv\Scripts\python.exe -ArgumentList "-I","tests\fixtures\vulnlab.py"
(Invoke-WebRequest http://127.0.0.1:8765/ -UseBasicParsing).StatusCode   # expect 200
```

---

## 2. Automated checks (GATE)

Run each step. Paste the summary line (and any failures) into the report.

| # | Command | Pass criteria |
|---|---|---|
| 2.1 | `.\.venv\Scripts\python.exe -m pytest -q` | 0 failed, 0 errors. Note any skips with their reasons. |
| 2.2 | `.\.venv\Scripts\python.exe -m ruff check wyrm run.py` | No `F` (pyflakes) errors. Style warnings are informational. |
| 2.3 | `.\.venv\Scripts\python.exe -m bandit -q -r wyrm -ll` | No new **High** issues. Each Medium needs a one-line justification or goes into the report. |
| 2.4 | `.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt` | No known vulnerability in a direct dependency, **especially PySide6 / Qt WebEngine** (they carry Chromium security fixes). |
| 2.5 | Check `.github/workflows/build.yml` | A `pytest` step runs **before** packaging on every matrix OS. If it's missing, report it as a release-process finding (it was missing on 2026-11-25). |
| 2.6 | Compare the Python version in `.venv` with `build.yml` (`setup-python`) | Same minor version. Otherwise report "shipped interpreter differs from tested interpreter". |

---

## 3. Security-tool regression (GATE)

Run headless against the current source first: it's fast and deterministic.

```powershell
@'
import requests
from wyrm.security.audit import spider, engine
B = "http://127.0.0.1:8765/"
def fetch(u):
    r = requests.get(u, timeout=15)
    return {"content_type": r.headers.get("Content-Type", ""), "text": r.text, "final_url": r.url}
def send(m, u, h, b):
    try: r = requests.request(m, u, headers=h, data=(b or None), allow_redirects=False, timeout=15)
    except requests.RequestException: return None
    H = {k.lower(): v for k, v in r.headers.items()}
    return {"status": r.status_code, "headers": H, "text": r.text, "location": H.get("location", ""), "url": u,
            "set_cookie": [H.get("set-cookie", "")]}
reqs = spider.crawl([B], fetch, lambda h: h == "127.0.0.1")
for f in engine.scan_site(reqs, send, rate=200):
    print(f["severity"], "|", f["title"], "|", f.get("param", ""), "|", f["url"])
'@ | .\.venv\Scripts\python.exe -
```

**Pass criteria:** the output contains **at least** these findings (titles may vary slightly):

| Expected finding | Where |
|---|---|
| Reflected XSS | `q` on `/search`, `user` on POST `/login` |
| SQL injection (error-based) and (blind, boolean-based) | `id` on `/user` |
| Open redirect, CRLF / header injection | `next` on `/redirect` |
| CORS misconfiguration | `/api/data` |
| Unsigned JWT (alg:none) | `/api/data` |
| Secret exposed: AWS access key id | `/` (HTML comment) |
| Form without anti-CSRF token | `/login` |
| Werkzeug interactive debugger exposed | `/debug` |
| Missing CSP / clickjacking / nosniff, version disclosure, cookie without HttpOnly | any page |

A missing row is a **regression**: report it with the check module name from `wyrm/security/audit/checks.py` or `passive.py`.

**Scope enforcement (GATE).** For every active tool, check that nothing is sent out of scope:
- Write or run a test that patches `requests.request` / `requests.get` and asserts **zero calls** when there's no
  engagement, or when the host is outside the engagement scope.
- Tools to cover: Audit (Run, Scan in-scope traffic, Crawl + scan), Scanner (CORS, Port scan, JS recon),
  Intruder, Recon well-known.
- Any tool that sends a request without a scope check is a **blocker**. On 2026-11-25, JS recon did this:
  see QA-H3 in `QA_BUG_BRIEF.md`.

**Open-issue re-test.** For each item in `QA_BUG_BRIEF.md`, re-run its repro and mark it **fixed / still open / can't
test** in the report.

---

## 4. Packaged-app smoke test (GATE) — on a clean Windows user account or VM

Use the real installer output (`dist\Wyrm-Setup-<version>.exe`), not the source tree.

| # | Step | Pass criteria |
|---|---|---|
| 4.1 | Run the installer with defaults | Installs without errors. Start-menu shortcut exists. Note any SmartScreen warning: an unsigned build must be reported. |
| 4.2 | Launch Wyrm | Window appears within 10 s. Home page renders. No error dialog. `crash.log` has no traceback. |
| 4.3 | ⋮ → About | Version and build match the build under test (Setup § stale-build check). |
| 4.4 | Type `http://127.0.0.1:8765/` and press Enter | Page loads. Title "VulnLab" shows in the tab. |
| 4.5 | Ctrl+T, Ctrl+W, Ctrl+F, Ctrl+H, Ctrl+J, F1, Ctrl+, | Each opens the expected view. Esc closes popovers and find bar. |
| 4.6 | Change one setting (e.g. Theme → Dark), quit, relaunch | The setting persisted. |
| 4.7 | Bookmark the fixture page (Ctrl+D), quit, relaunch | The bookmark is still there. |
| 4.8 | **Upgrade test:** uninstall, install the **previous release**, create a bookmark plus an engagement with one finding, then upgrade to the build under test | Bookmark, engagement and finding all survive. |
| 4.9 | Uninstall | App files are removed. Note whether the profile is kept or removed, and whether the uninstaller asked. |
| 4.10 | `Wyrm.exe --private` | Opens a private window. After closing, no new history entries were written. |

---

## 5. UI checks (drive the real window)

Use `tools/qa/wyrmctl.ps1`:
1. Always take a screenshot first (`shot`).
2. Read the image, and use its pixel coordinates for `click`.
3. After any click that opens a popup or dialog, take a new screenshot before the next click.
4. Before typing a URL, click the address bar **and** press `^a` (it doesn't select all on click; see QA-L4).

| # | Check | Pass criteria |
|---|---|---|
| 5.1 | Resize to the minimum width: `wyrmctl.ps1 resize -text "0,0,900,900"`, then `shot` | No toolbar widgets overlap. Every control is visible or reachable through an overflow menu (QA-U1). |
| 5.2 | Open 15 tabs (Ctrl+T ×15) | Every tab is reachable with the mouse: tabs shrink or visible scroll arrows appear (QA-U2). Close them with Ctrl+W. |
| 5.3 | Themes: Light, Dark, Follow system. For each, screenshot the home page, Settings and the Security panel | All text readable. No grey-on-grey (QA-U7). |
| 5.4 | Display scaling 100%, 150%, 200% (Windows Settings → Display; ask the user first, it's a system setting) | No clipped text or overlapping widgets. |
| 5.5 | Keyboard only: Tab through the Settings dialog, Esc to close; Tab through About | Focus is visible. Enter doesn't trigger an external link or a destructive action (QA-U4, QA-U3). |
| 5.6 | Every Security-panel page (Shields … Add-ons) | Renders without a horizontal scrollbar. Labels contain no stray `_` (the `&` mnemonic bug, QA-M4). |
| 5.7 | Every dialog (Settings, About, New engagement, Add finding, Clear browsing data) | Text isn't cut off. The default button is the safe one. |

---

## 6. Privacy checks (GATE for a privacy browser)

1. **Idle traffic.** On a fresh profile, start Wyrm and wait 2 minutes without doing anything. List remote hosts with:
   ```powershell
   Get-NetTCPConnection -OwningProcess (Get-Process Wyrm,QtWebEngineProcess -ErrorAction SilentlyContinue).Id |
     Where-Object RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' |
     Select-Object RemoteAddress,RemotePort -Unique
   ```
   Resolve each address (`Resolve-DnsName -Type PTR`). **Pass:** every host is explained, either by the README or by
   a visible feature (news, weather, filter lists, update check). Anything unexplained is a finding.
2. **Typed text.** With an engagement active, type an in-scope URL. **Pass:** it opens directly and is not sent to the
   search engine. Search suggestions aren't fetched for full URLs (`search.py` skips `://`).
3. **Private / Tor windows.** After browsing in `--private`, the History page shows no entries from that session.
4. **Engagement isolation.** Cookies set while in engagement A aren't sent while in engagement B or Personal.
   Check with the fixture: it sets `session=abc123`; view the request headers in Traffic.

---

## 7. Stability (run in the background while doing Phase 5)

- Open 30 tabs of the fixture. Record the total memory of `Wyrm` + `QtWebEngineProcess` at the start and after
  30 minutes. **Pass:** growth under 50%.
- Start Audit → Crawl + scan and press **Stop** within 3 s. **Pass:** it stops within 10 s and the UI stays responsive.
- Kill `QtWebEngineProcess` once (`Stop-Process -Name QtWebEngineProcess -Force`). **Pass:** the tab shows a crash
  page or reloads, and the browser itself doesn't exit.

---

## 8. Release integrity (check, don't do)

- **Windows signing:** `Get-AuthenticodeSignature dist\Wyrm\Wyrm.exe` → `Status` should be `Valid`.
  `NotSigned` must be reported. On 2026-11-25 signing was optional in CI.
- **Checksums:** the release notes include a SHA-256 per file, and it matches `Get-FileHash`.
- **Updater:** `wyrm/updater.py` `verify_sha256` rejects a tampered file. Write a quick unit test with a wrong
  hash and with `expected=None`; both must raise. It **deletes** the rejected file, so test on a temporary copy
  (`tmp_path`), never on a real download.
- **Release notes:** they list the Chromium / Qt WebEngine version and the user-visible changes since the last release.

---

## 9. Report (write `RELEASE_TEST_REPORT_<version>_<date>.md` in the repo root)

```markdown
# Release test report — Wyrm <version> (build <n>, commit <sha>) · <date>
**Verdict: GO / NO-GO**  — one sentence why.

## Environment
OS + display scaling · Python · build under test (path, timestamp, SHA-256) · clean profile: yes/no

## Gates
| Phase | Result | Notes |
|---|---|---|
| Stale-build check | pass/fail | |
| 2 Automated checks | pass/fail | pytest: N passed, N failed … |
| 3 Security regression + scope | pass/fail | missing findings … |
| 4 Packaged smoke | pass/fail/blocked | |
| 6 Privacy | pass/fail | unexplained hosts … |

## New findings
(One block per finding, in the format of QA_BUG_BRIEF.md: ID, severity, repro, cause with file:line if found,
suggested fix, confirmed/suspected.)

## QA_BUG_BRIEF.md re-test
| ID | Status (fixed / still open / can't test) | Note |

## Skipped or blocked
Each with the reason (e.g. "Port scan — not approved", "4.8 — no clean VM").

## Cleanup
What you created and removed. Anything you couldn't restore.
```

**Verdict rule:** **GO** only if every GATE passes, there are no **High** findings, and no High item in
`QA_BUG_BRIEF.md` is still open. Otherwise **NO-GO**, with the shortest list of blocking items first.
