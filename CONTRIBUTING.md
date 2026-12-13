# Contributing to Wyrm

Welcome! Wyrm is a privacy-and-security browser (PySide6 + QtWebEngine) with a built-in, Burp/Caido-class web
security toolkit, maintained by [ByKh R&D Group](https://bykh.org) and HackPi. This guide tells a new developer
how to set up, where things live, the conventions we hold to, and how to add a feature the way the rest of the
codebase does it.

New to the project? Read **[README.md](README.md)** (install, build, project structure) and
**[FEATURES.md](FEATURES.md)** (what every tool does) first — this file is about *how we develop*.

---

## 1. Set up a dev environment

Requires **Python 3.11+** (CI builds on 3.12).

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate       macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
pip install pytest                       # tests only; not a runtime dependency

python run.py                 # run Wyrm
python run.py --private       # a private window
python run.py --tor           # a Tor window
```

## 2. Run the tests

The suite is **offscreen Qt** (no display needed). `pytest` is **not** in `requirements.txt` and **CI does not
run the tests** — it only builds — so run them yourself before every push.

```bash
# from the repo root, using the venv's python
QT_QPA_PLATFORM=offscreen python -m pytest -q -p no:cacheprovider
```

On Windows (Git Bash) with the repo's venv that's typically:
`QT_QPA_PLATFORM=offscreen .venv/Scripts/python.exe -m pytest -q -p no:cacheprovider`.

- Add tests for any new logic. Pure logic (parsers, scanner checks, exploit cores) should be unit-tested with
  **no network and no live browser** — pass in a fake `send`/`fetch`/oracle callback, as the existing tests do
  (see `tests/test_audit_checks.py`, `tests/test_exploit.py`, `tests/test_authcrack.py`).
- The scanner has a benchmark guard (`tests/test_scanner_benchmark.py`) that must stay **0 false-negatives /
  0 false-positives**. If you touch a check, run it.

## 3. Where things live

See the full map in [README.md](README.md#project-structure). The short version:

| Path | What |
|------|------|
| `run.py` | app entry (normal / `--private` / `--tor`) |
| `wyrm/mainwindow/` | the main window, one module per area (tabs, home, engagement, docks, chrome, updates…) |
| `wyrm/panels/` | the 🛡 Security panel, one module per tab (scanner, tools, proxy, findings, audit…) |
| `wyrm/security/` | engines with **no UI**: `mitm` (proxy), `exploit`, `authcrack`, `audit/` (scanner), `pdtools`/`pdupdate` (third-party tools), `oob`, recon… |
| `wyrm/browser/` | web-engine pieces: injected scripts, request interceptor, tab view |
| `wyrm/addons/` | the Python add-on (plugin) API + loader — see [ADDONS.md](ADDONS.md) |
| `wyrm/pages.py` | internal `wyrm://` pages (start page, in-app guide) |
| `tests/` | the test suite |

## 4. Conventions we hold to

These are enforced in review (some by tests). Match them in every change.

1. **Author header on every file.** Keep the existing block at the top of each file, including the `Authors:` line.
   New files get one too. Critical security files (`audit/checks.py`, `advice.py`, `passive.py`, `exploit.py`,
   `authcrack.py`, …) list the security authors; other files list the full team. Copy the block from a neighbouring
   file in the same area and keep it.
2. **Scope-gate every active tool.** Anything that sends attack traffic or target data outward must first check the
   engagement scope and refuse out-of-scope hosts — `exploit.authorize(engagement, host)` for exploitation,
   `engagement.in_scope(host) is True` for scanner/AI features. Never send target data to a third party (incl. an
   AI provider) for an out-of-scope host.
3. **Proof-of-impact, never damage.** Exploit/active modules recover a read-only banner, reach an out-of-band
   canary, or confirm a missing gate. They do not write, delete, dump at scale, or deny service. See
   [EXPLOITATION.md](EXPLOITATION.md) for the boundary (and the *deliberately excluded* list).
4. **Bound every parse of untrusted data.** Attacker-controlled input (proxy bodies, responses, imported files)
   must be parsed with the hardened helpers — `safexml.fromstring`, `tools._bounded_decompress`, capped
   `mitm.inflate` — never the raw stdlib parser. An unbounded parse of attacker data is a DoS bug.
5. **Keep logic pure and testable.** Put request/response I/O behind a callback the caller supplies, so the core is
   a pure function you can unit-test. This is why `exploit.py` and `audit/` take `send`/`fetch`/oracle callbacks.
6. **No developer names in user-facing release surfaces.** The update dialog and release notes must not show
   individual developer names.

## 5. Recipes — add a feature the house way

**A new scanner check** (`wyrm/security/audit/`):
- Add a check class to `checks.py` with a `run(point, build, send, baseline, rand, oob=None)` (per-insertion-point)
  or `run_request(method, url, headers, body, send, baseline, rand, oob=None)` (per-request) method returning a
  finding dict or `None`. Compare against the **baseline** to avoid false positives.
- Register it in `ALL_CHECKS`.
- Add remediation text in `audit/advice.py` keyed by the check's `key` — a test requires every check key to have
  advice.
- Add unit tests driving a fake vulnerable `send` **and** a safe one (prove it stays quiet). Keep the benchmark green.

**A new exploitation proof** (`wyrm/security/exploit.py`):
- Write the logic as pure functions/builders that take a `fetch`/oracle callback (see the UNION and blind-SQLi
  cores). Keep payloads read-only and marker-wrapped.
- Wire it into the Exploit UI behind `authorize(...)` and the legal-notice confirmation. Add tests for the core.

**An add-on / plugin:** see [ADDONS.md](ADDONS.md) and `examples/addons/` — no core change needed.

## 6. Commits, docs & the release flow

- **Commit subjects are user-facing.** The in-app *What's new* is built from them: `feat:` → New, `fix:` → Fixed,
  `perf:` → Improved; `ci`/`docs`/`test`/`chore`/`style` are omitted. Write the subject for a user, not a changelog.
- **Update the docs in the same change** as the feature: [FEATURES.md](FEATURES.md), the in-app guide
  (`render_help` in `wyrm/pages.py`), and the tool docs (`wyrm/docs.py`).
- **Don't add tool-generated attribution/co-author trailers** to commits or PRs.
- **Branch & PR.** Work on a feature branch off `wyrm-browser`; open a PR into `wyrm-browser`; don't merge your own
  without review. **Every push to `wyrm-browser` builds and releases for all platforms** (see
  [README](README.md#releases-are-automatic)) — so keep that branch releasable, and run the tests before you push.

## 7. Building the installers locally (all OSes, without CI)

You don't need GitHub Actions to produce installers — the same two scripts CI runs work on your own machine. The
one hard rule: **PyInstaller cannot cross-compile.** A Windows `.exe` must be built *on* Windows, a macOS `.dmg`
*on* macOS, a Linux `.tar.gz` *on* Linux. "Build for all OSes locally" therefore means running the matching script
on each target — on real machines, or on VMs you keep around (a Windows VM, a Linux VM, and a Mac for the two
`.dmg` arches). Each script bootstraps its own `.venv`, fetches filter lists + the ProjectDiscovery tools, stamps
the build info, and runs PyInstaller — so a clean checkout is all you need.

**Windows** (PowerShell) → `dist\Wyrm\Wyrm.exe` (portable), `dist\Wyrm-windows.zip`, `dist\Wyrm-Setup-<ver>.exe`:

```powershell
winget install JRSoftware.InnoSetup      # once; without it the installer step is skipped (portable zip still built)
./build_windows.ps1
# Reproduce CI's own-bootloader build (fewer AV false positives; needs MSVC Build Tools):
$env:WYRM_OWN_BOOTLOADER = "1"; ./build_windows.ps1
```

**macOS** (per CPU arch — run on an Apple Silicon Mac for `arm64`, on an Intel Mac for `intel`) →
`dist/Wyrm Browser.app` + `dist/Wyrm-macos-<arm64|intel>.dmg`:

```bash
bash build_unix.sh
```

**Linux** → `dist/Wyrm-linux.tar.gz` (contains `install.sh`, a per-user install needing no root):

```bash
# the Qt/Chromium runtime libs CI installs (Debian/Ubuntu names):
sudo apt-get install -y libegl1 libxkbcommon-x11-0 libxcb-cursor0 libnss3 libxcomposite1 \
                        libxdamage1 libxrandr2 libxtst6 libasound2t64
bash build_unix.sh
```

Everything lands in `dist/`. To assemble a full cross-OS set by hand, build on each OS and collect the four
artifacts (`*Setup*.exe`, both `*.dmg`, `*.tar.gz`) into one folder — that is exactly the set CI's release job
gathers and ships.

**Code signing is optional and off by default** (unsigned builds run locally fine; they just trip SmartScreen /
Gatekeeper warnings on other machines). To sign your own build, set the same env vars CI reads before running the
script: Windows `SIGN_PFX` + `SIGN_PFX_PASSWORD`; macOS `MACOS_SIGN_IDENTITY` (plus `APPLE_ID` / `APPLE_TEAM_ID` /
`APPLE_APP_PASSWORD` to notarize). Leave them unset to get a clean unsigned/ad-hoc build.

> CI only does this on every push so you don't *have* to — but building locally is the fastest way to smoke-test a
> frozen build (e.g. that every data file is bundled and the app actually launches) before you push.

Thanks for contributing. When in doubt, read a nearby module in the same area and mirror it — consistency with the
surrounding code matters more than any rule written here.
