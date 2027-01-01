# Wyrm

A privacy and security browser for cybersecurity professionals — and simple enough for everyone.
Chromium engine, built-in ad/malware/phishing protection, Tor windows, anti-fingerprinting, and a full
panel of tools for **authorized** web security testing.

Built by **[ByKh R&D Group](https://bykh.org)** and **HackPi — Ethical Hackers Group** · Website: [bykh.org](https://bykh.org)
Funded by **Kim Enterprises**
Copyright © 2023–present ByKh R&D Group · Version 0.5.0

### History

Wyrm was developed by **ByKh R&D Group** starting in **2023** and had its **first public release in 2024**
(v0.0.1). Every release since then is published on the [Releases](../../releases) page.

### The name

A **wyrm** (Old English *wyrm*, “serpent/dragon”) is a wingless, coiled dragon — a watchful guardian that
hoards and protects. It fits a browser that stays low, watches every request, and guards the person using it.

## Install

Download the file for your computer from the [Releases](../../releases) page (open the latest release →
**Assets**).

| Your computer | File to download |
|---|---|
| Windows 10/11 (64-bit) | `Wyrm-Setup-<version>.exe` |
| Mac with Apple Silicon (M1, M2, M3, M4…) | `Wyrm-macos-arm64.dmg` |
| Mac with Intel processor | `Wyrm-macos-intel.dmg` |
| Linux (x64) | `Wyrm-linux.tar.gz` |

> Wyrm is free and not yet signed with a paid Apple / Microsoft publisher certificate, so the first launch
> shows a security warning. This is expected — the steps below get past it. See
> [Why the warning](#why-the-warning-smartscreen--antivirus).

### macOS (12 Monterey or newer)

**1. Which Mac do I have?** Apple menu  → **About This Mac**.
"Chip: Apple M…" → download `Wyrm-macos-arm64.dmg`. "Processor: Intel…" → download `Wyrm-macos-intel.dmg`.
Or in Terminal:

```bash
uname -m      # arm64 = Apple Silicon, x86_64 = Intel
```

**2. Install.** Double-click the `.dmg`, then drag **Wyrm Browser** onto the **Applications** folder in the window
that opens. Eject the "Wyrm Browser" disk afterwards.

**3. Allow it to open (first launch only).** macOS will say *"Wyrm is damaged and can't be opened"* or
*"Apple could not verify Wyrm is free of malware"*. It is **not** damaged — macOS says this about every app
downloaded from the internet that isn't signed with a paid Apple Developer ID. Fix it with **one** of these:

- **Terminal (recommended, works on every macOS version).** Open **Terminal** (Applications → Utilities)
  and run:

  ```bash
  xattr -dr com.apple.quarantine "/Applications/Wyrm Browser.app"
  ```

  Then open Wyrm Browser normally from Applications or Launchpad.

- **System Settings.** Double-click Wyrm once and close the warning. Go to **System Settings → Privacy &
  Security**, scroll down to *"Wyrm was blocked…"*, click **Open Anyway** and enter your password.
  (On macOS 15 and newer, right-click → **Open** no longer works for this.)

Repeat step 3 after installing each new version.

**If it still won't open:**

```bash
# "You can't open the application because it's not supported on this Mac" → you downloaded
# the wrong chip version; check step 1.

# Still "damaged"? Remove the download flags from the whole app and re-seal it:
sudo xattr -cr "/Applications/Wyrm Browser.app"
codesign --force --deep --sign - "/Applications/Wyrm Browser.app"
```

**Uninstall:** drag **Wyrm Browser** from Applications to the Trash. To also remove settings and history:

```bash
rm -rf ~/Library/Application\ Support/HackPi/Wyrm ~/Library/Caches/HackPi/Wyrm ~/Library/Preferences/com.hackpi.Wyrm.plist
```

### Windows 10/11

1. Run `Wyrm-Setup-<version>.exe` (no administrator rights needed).
2. If **"Windows protected your PC"** (SmartScreen) appears, click **More info → Run anyway**.
3. Follow the wizard. Wyrm is added to the Start menu.

**Uninstall:** Settings → Apps → Installed apps → **Wyrm** → Uninstall.

### Linux (x64)

```bash
tar xzf Wyrm-linux.tar.gz
./Wyrm/install.sh            # installs for your user only (~/.local), no sudo needed
```

Then start **Wyrm** from your app menu, or run `Wyrm` in a terminal (make sure `~/.local/bin` is on your
`PATH`). If it fails to start with a Qt / `xcb` error, install the usual runtime libraries
(Debian/Ubuntu):

```bash
sudo apt install libegl1 libxkbcommon-x11-0 libxcb-cursor0 libnss3 libxcomposite1 libxdamage1 libxrandr2 libxtst6
```

**Uninstall:**

```bash
rm -rf ~/.local/opt/wyrm ~/.local/bin/Wyrm ~/.local/share/applications/wyrm.desktop \
       ~/.local/share/icons/hicolor/512x512/apps/wyrm.png
```

## Features

Wyrm is a full browser plus a security-testing suite: private browsing with Shields, an intercepting proxy,
recon, an active/passive vulnerability scanner, scope-gated proof-of-impact exploitation (blind SQLi extraction,
SSRF reach), and a toolbox (Decoder, JWT, Hash, Repeater, Comparer…).

Highlights:

- **Browsing** — Shields (ads, trackers, malware, phishing), HTTPS-Only, encrypted DNS, private and Tor windows,
  your tabs reopen on the next start (or start fresh), command palette (`Ctrl+K`), reader mode, picture in
  picture and YouTube background play, colour and
  vertical tabs, a certificate viewer, and a start page with security news, the CISA KEV feed, live weather
  (located automatically, or choose device / internet / a specific city), custom wallpapers (including our own
  **Wyrm** scene in dark or white) and most-visited sites.
- **Security testing** — engagements with scope and isolated sessions (switching keeps your tabs), an
  intercepting HTTPS proxy, recon, an active + passive scanner (injection, GraphQL, JWT, CORS, cache
  poisoning/deception, Next.js CVE-2025-29927, CSP bypass, secrets and more), whole-stack CVE scanning of the
  detected technologies (OSV across npm/PyPI/Go/Maven/RubyGems + NVD, ranked by CISA KEV, EPSS and CVSS, with the
  trending/exploited-right-now CVEs surfaced from those live feeds), built-in TLS/SSL audit, email
  spoofing posture (SPF/DMARC/DKIM), subdomain-takeover and content-discovery tools, Intruder, Repeater with
  *Copy as code* in ten formats, Decoder, JWT, Hash, OOB interactions, and a suite of **proof tools** that promote
  *suspected* findings to report-grade — GraphQL toolkit, API authorization (BOLA / multi-session replay /
  mass-assignment), request-smuggling desync, web cache poisoning, web cache deception, host-header injection,
  SSTI, XXE (blind OOB / file-read / exfil-DTD), NoSQL (operator injection / auth bypass / $regex extraction) and
  CSRF (one-click auto-submitting / credentialed-fetch PoC) — plus add-ons.
- **AI** — AI Triage and *Explain with AI* on any model (Anthropic, OpenAI, Gemini, local Ollama…), and an MCP
  server so an AI assistant can help on an authorized engagement, scope-enforced and audit-logged.
- **Reports** — export findings as HTML, Markdown, JSON, CSV or SARIF, with remediation guidance.
- **Updates** — automatic, with a short *What's new* after each update and a reminder if an update waits 2 days.

**→ See [FEATURES.md](FEATURES.md) for the complete feature list, how to use each tool, and every keyboard shortcut.**
Inside the browser: **⋮ → Help — how to use Wyrm** (`F1`, everyday browsing and every shortcut) and its own
**Security tools guide** (`wyrm://docs`: the Security panel, engagements and every tool step by step; also the
**? How to use** button on each tool). Add-on development is documented in [ADDONS.md](ADDONS.md).

> **Only test systems you own or have explicit written permission to test.**
> Wyrm is built for defensive work and authorized testing. It deliberately has **no** unthrottled
> fuzzing/brute-force, credential stuffing, or automated exploitation.

## Why the warning (SmartScreen / antivirus)

New, independently-published apps aren't yet signed with a paid publisher certificate, and PyInstaller's
start-up stub resembles a self-extractor — so Windows SmartScreen or some AV engines may flag the installer
as "unknown publisher" or a false positive. It is **not** infected. To run it: **More info → Run anyway**
(Windows) or follow the macOS step 3 under **Install** above. You can verify any download on [VirusTotal](https://www.virustotal.com).

**In-app updates** keep the noise down the right way: the installer is cached in a dedicated per-user folder
(not the system temp directory, a common AV trigger) and its Windows mark-of-the-web is cleared **only after**
the download's SHA-256 matches the release's published checksum — integrity-gated, never a blind bypass. The
durable fix is Authenticode code-signing, which is scaffolded in the updater (`REQUIRE_SIGNATURE`) for when a
certificate is in place.

## Build from source

New contributor? Start with **[CONTRIBUTING.md](CONTRIBUTING.md)** — dev setup, running the tests, project
conventions, and how to add a feature the house way.

Requires Python 3.11+.

```bash
pip install -r requirements.txt
python run.py                 # run
python run.py --tor           # run a Tor window
```

Installers: `./build_windows.ps1` (Windows, needs [Inno Setup](https://jrsoftware.org/isinfo.php)) or
`bash build_unix.sh` (macOS / Linux).

### Releases are automatic

Every push to `wyrm-browser` is built on GitHub Actions for Windows, macOS (Apple Silicon + Intel) and
Linux. It is released only when the Windows, Linux and macOS installers are built. If GitHub has no Apple Silicon
Mac runner free (a GitHub capacity outage), the release goes out without the Apple Silicon `.dmg` (Apple Silicon
Macs can run the Intel build meanwhile) and the **Retry Apple Silicon build** workflow re-runs that build
automatically (up to 2 times, newest commit only), adding the `.dmg` to the same build. The version comes from `__version__` in
`wyrm/__init__.py` (bump it yourself for a new version, e.g. 0.6.0); every release also gets a new, always
increasing **build number**, so installed copies see a newer build of the same version and update. Installed
copies show the **Update** button and update themselves in place (Windows: silent installer; macOS: the app is
replaced and relaunched). Only the newest release is kept.

The in-app **What's new** lists the commits since the previous release (`feat` → New, `fix` → Fixed,
`perf` → Improved; `ci`/`docs`/`test`/`chore` are left out), so write commit subjects for users. Add every new or
changed feature to [FEATURES.md](FEATURES.md), the in-app guide (`render_help` in `wyrm/pages.py`) and the tool
docs (`wyrm/docs.py`) in the same change.

## Project structure

```
run.py                 app entry (normal, --private, --tor windows)
wyrm/
  mainwindow/          the main window, one module per area (tabs, search, session, home, privacy,
                       engagement, appearance, docks, chrome, menu, updates, tor, downloads, papers, layout)
  panels/              the Security panel, one module per tab (overview, traffic, recon, scanner, tools, intruder,
                       dom, proxy, wsintercept, workflows, sessionauth, capture, oob, sitemap, shields, findings)
                       + panel.py / common.py
  browser/             web-engine pieces: injected scripts, request interceptor, tab view
  ui/                  shared UI: icons/constants, one-click updater
  security/            recon, analysis & proxy engines (no UI): secsearch, chaos, analyzer, intel, news, mitm,
                       wsframe, workflows, sessionauth, techdetect, pdtools, oob, …
  pages.py · scheme.py internal wyrm:// pages (start page, guide, search results)
  theme.py · widgets.py styling and reusable widgets
installer/ · build_*   installers and build scripts; .github/workflows/build.yml = automatic releases
```

## Developers

Wyrm is built and maintained by **[ByKh R&D Group](https://bykh.org)** and **HackPi — Ethical Hackers Group**:

- **Oda**
- **Kwan**
- **Kim**
- **Lida**
- **Naly**
- **Buri**

## Credits

**Funding:** this project is funded by **Kim Enterprises**.

Qt WebEngine (Chromium) · ad/tracker blocking via community filter lists (EasyList, EasyPrivacy, uBlock Origin,
URLhaus, phishing-filter) · Tor Project (Tor, stem) · NVD, CISA KEV, FIRST EPSS, OSV, Shodan InternetDB ·
IBM Plex fonts · Carbon Design System. Research informing the design: PriVaricator (anti-fingerprinting),
CSP Is Dead Long Live CSP (CCS 2016), EPSS (FIRST), CiteSee (CHI 2023).

## License

Wyrm is released under the [MIT License](LICENSE) — Copyright © 2023–present **ByKh R&D Group**.
You may use, modify and redistribute it, including commercially, as long as the copyright and license
notice are kept. It comes with no warranty.
