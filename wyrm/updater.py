#------------------------------------------------------------------------------
# Wyrm — wyrm/updater.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""In-app updates via GitHub Releases — check, download, and install without a manual reinstall.

The update check queries the project's official GitHub release feed, compares the published version to
the running one, and (on Windows) downloads the signed-style Inno Setup installer and runs it silently.
The installer closes the running app, updates the files in place, and relaunches it — so the user only
clicks "Update". Downloads are accepted only from github.com / its release CDN, over HTTPS.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import requests

REPO = "sokpheng001/Wyrm---Cybersecurity-Browser"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPO}/releases/latest"
# CI attaches latest.json (the same fields as the API answer) to every release. Release files are served by GitHub's
# download CDN, which has no 60-requests-per-hour limit like the REST API, so many installs behind one IP (an office,
# a campus) never hit "rate limit exceeded". The API stays as the fallback for releases made before latest.json.
LATEST_JSON = f"https://github.com/{REPO}/releases/latest/download/latest.json"


class UpdateCheckError(Exception):
    """A check that failed, with a short plain-language reason that is safe to show (no URLs or raw errors)."""


def friendly_error(err) -> str:
    """What to tell the user when a check fails: never a raw exception, URL or server message."""
    if isinstance(err, UpdateCheckError):
        return str(err)
    if isinstance(err, requests.exceptions.SSLError):
        return "Wyrm couldn't make a secure connection to the update server. Check your network or proxy settings."
    if isinstance(err, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
        return "Wyrm couldn't reach the update server. Check your internet connection and try again."
    return "Wyrm couldn't check for updates right now. Please try again in a few minutes."
UA = "Wyrm-Updater"
_ALLOWED_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
                  "codeload.github.com")



def updates_frozen(settings=None) -> bool:
    """Freeze updates (demos, engagements): WYRM_NO_UPDATE=1 or Settings → General → "Freeze updates" turns off
    automatic app downloads/installs and the daily ProjectDiscovery tool + nuclei template refresh. A manual
    "Check for updates…" still works and asks before installing."""
    import os
    if os.environ.get("WYRM_NO_UPDATE", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    if settings is None:
        return False
    v = settings.value("updates/freeze", False)
    return v is True or str(v).lower() in ("true", "1")

def _ver_tuple(v: str) -> tuple:
    nums = re.findall(r"\d+", (v or "").lstrip("vV"))
    nums = [int(x) for x in nums[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


def is_newer(latest: str, current: str) -> bool:
    return _ver_tuple(latest) > _ver_tuple(current)


def _mac_arch() -> str:
    """'arm64' on Apple Silicon (even when this process is running under Rosetta), else 'intel'. Picking the wrong
    one makes updates install an x86_64 build on Apple Silicon — slow under Rosetta — so we detect the real CPU."""
    import subprocess
    try:
        r = subprocess.run(["sysctl", "-n", "hw.optional.arm64"], capture_output=True, text=True, timeout=5)
        if r.stdout.strip() == "1":
            return "arm64"
    except (OSError, subprocess.SubprocessError):
        pass
    return "intel"


def _asset_for_platform(assets: list[dict]) -> dict | None:
    if sys.platform == "win32":
        pats = [r"setup.*\.exe$", r"\.exe$"]
    elif sys.platform == "darwin":
        if _mac_arch() == "arm64":
            pats = [r"(arm64|aarch64|apple[-_]?silicon).*\.dmg$", r"\.dmg$", r"\.pkg$"]
        else:
            pats = [r"(intel|x86[_-]?64|x64).*\.dmg$", r"\.dmg$", r"\.pkg$"]
    else:
        pats = [r"\.appimage$", r"\.deb$", r"linux.*\.tar\.(gz|xz)$", r"\.tar\.(gz|xz)$"]
    for pat in pats:
        for a in assets:
            if re.search(pat, a.get("name", ""), re.I):
                return a
    return None


def _latest_release(proxies=None, verify=True) -> dict:
    """The newest published release: latest.json from the download CDN first, else the REST API. Raises
    UpdateCheckError with a plain reason when neither answers."""
    hdr = {"User-Agent": UA}
    try:
        r = requests.get(LATEST_JSON, headers=hdr, timeout=20, proxies=proxies, verify=verify)
        if r.status_code == 200:
            from urllib.parse import urlparse
            if urlparse(r.url).hostname in _ALLOWED_HOSTS:   # followed redirects must stay on GitHub
                d = r.json()
                if isinstance(d, dict) and d.get("tag_name"):
                    return d
    except (requests.RequestException, ValueError):
        pass   # fall back to the API below
    try:
        r = requests.get(API, headers={**hdr, "Accept": "application/vnd.github+json"},
                         timeout=20, proxies=proxies, verify=verify)
    except requests.RequestException as e:
        raise UpdateCheckError(friendly_error(e)) from None
    if r.status_code in (403, 429) and (r.headers.get("x-ratelimit-remaining") == "0" or "rate limit" in r.text.lower()):
        raise UpdateCheckError("The update server is busy right now (too many checks from your network). Wyrm "
                               "will try again automatically — or try again in a few minutes.")
    if r.status_code != 200:
        raise UpdateCheckError("Wyrm couldn't check for updates right now. Please try again in a few minutes.")
    try:
        return r.json()
    except ValueError:
        raise UpdateCheckError("Wyrm couldn't read the update information. Please try again later.") from None


def check(current: str, proxies=None, verify=True, build: int = 0) -> dict:
    """Latest release info and whether it is newer than the running copy: a higher version, or the same version
    with a higher build number (CI publishes every good build as the same version with a new build)."""
    d = _latest_release(proxies, verify)
    tag = d.get("tag_name") or d.get("name") or ""
    m = re.search(r"wyrm-build:\s*(\d+)", d.get("body") or "")  # hidden marker CI writes into the notes
    rel_build = int(m.group(1)) if m else 0
    if d.get("draft") or d.get("prerelease"):
        d = {}  # not published yet: never offer it
    # only installers that finished uploading ("starter" = upload still in progress)
    assets = [a for a in d.get("assets") or [] if a.get("state", "uploaded") == "uploaded"]
    asset = _asset_for_platform(assets)
    url = asset.get("browser_download_url") if asset else None
    from urllib.parse import urlparse
    if url and urlparse(url).hostname not in _ALLOWED_HOSTS:
        url, asset = None, None  # refuse anything not hosted by GitHub
    return {
        "version": tag.lstrip("vV"),
        "tag": tag,
        "build": rel_build,
        # newer AND its installer for this OS is ready to download: otherwise no Update button yet
        "newer": bool(tag) and bool(url) and (is_newer(tag, current)
                                              or (_ver_tuple(tag) == _ver_tuple(current)
                                                  and rel_build > int(build or 0))),
        "notes": d.get("body") or "",
        "html_url": d.get("html_url") or RELEASES_PAGE,
        "asset_name": asset.get("name") if asset else None,
        "asset_url": url,
        "asset_size": asset.get("size", 0) if asset else 0,
        "asset_sha256": _expected_sha256(asset, d.get("body") or "") if asset else None,
    }


def _clean_change(line: str) -> str:
    line = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", line)        # [text](url) -> text
    line = re.sub(r"https?://\S+", "", line)                        # bare links
    # (?<!\s) starts each match at the beginning of a whitespace run, so the leading \s+/\s* can't backtrack
    line = re.sub(r"(?<!\s)\s+by @\S.*$|(?<!\s)\s+in\s*$", "", line)   # GitHub's "by @x in <url>" tails
    line = re.sub(r"(?<!\s)\s*(?:[—–\-·.]\s*)?Developers?:.*$", "", line, flags=re.I)  # never show developer credits
    return re.sub(r"[*_`]", "", line).strip(" -–—:")


def whats_new(notes: str, limit: int = 12) -> list[str]:
    """Clean, user-facing 'what's new' bullets from release notes: the curated changelog bullets only — wrapped
    lines rejoined, markdown/links/developer credits stripped, and the auto-generated commit list and checksums
    (everything from the first heading or 'Also in this build') dropped."""
    out: list[str] = []
    cur: str | None = None

    def flush():
        nonlocal cur
        if cur:
            c = _clean_change(cur)
            if c:
                out.append(c)
        cur = None
    for raw in (notes or "").splitlines():
        s = raw.strip()
        low = s.lower()
        if low.startswith(("#", "also in this build", "checksum", "sha-256", "sha256")) \
                or re.match(r"[0-9a-fA-F]{64}\s", s):   # end of the human changelog → stop
            break
        if s.startswith(("- ", "* ")):
            flush()
            cur = s[2:]
        elif not s:
            flush()
        elif cur is not None:
            cur += " " + s                              # continuation of a wrapped bullet
        if len(out) >= limit:
            return out
    flush()
    return out[:limit]


_NOISE_TYPES = ("chore", "docs", "test", "tests", "style", "ci", "build", "refactor", "revert")
_CC_PREFIX = re.compile(r"^(feat|fix|perf|chore|docs|test|tests|style|ci|build|refactor|revert)"
                        r"(\([^)]*\))?!?:\s*", re.I)


def _bundled_build_changes() -> str | None:
    """Raw text of wyrm/_buildchanges.txt (this build's commits since the previous release, written at build
    time), or None when it isn't bundled — i.e. a source/dev run."""
    from pathlib import Path
    for base in (getattr(sys, "_MEIPASS", None), Path(__file__).resolve().parent.parent):
        if not base:
            continue
        try:
            return (Path(base) / "wyrm" / "_buildchanges.txt").read_text(encoding="utf-8-sig")
        except OSError:
            continue
    return None


def _per_build_changes(limit: int) -> list[str]:
    """This build's own change list, bundled as wyrm/_buildchanges.txt (commit subjects written at build time).
    Returns user-facing lines (feat/fix/perf), de-conventional-ized — so each build shows its real changes,
    not the static CHANGELOG section (which never moves while the version is frozen)."""
    from pathlib import Path
    for base in (getattr(sys, "_MEIPASS", None), Path(__file__).resolve().parent.parent):
        if not base:
            continue
        try:
            raw = (Path(base) / "wyrm" / "_buildchanges.txt").read_text(encoding="utf-8")
        except OSError:
            continue
        out, seen = [], set()
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _CC_PREFIX.match(line)
            if m and m.group(1).lower() in _NOISE_TYPES:
                continue   # skip chore/docs/test/etc. — not user-facing
            clean = _CC_PREFIX.sub("", line).strip()
            clean = clean[:1].upper() + clean[1:] if clean else clean
            if clean and clean.lower() not in seen:
                seen.add(clean.lower())
                out.append(clean)
            if len(out) >= limit:
                break
        if out:
            return out
    return []


def current_changes(limit: int = 20) -> list[str]:
    """'What's new' bullet lines: this build's own changes if bundled, else the CHANGELOG section for the version."""
    per_build = _per_build_changes(limit)
    if per_build or _bundled_build_changes() is not None:
        return per_build   # a built app shows only ITS changes — never the same static CHANGELOG list again
    from pathlib import Path
    from . import __version__
    txt = None
    for base in (getattr(sys, "_MEIPASS", None), Path(__file__).resolve().parent.parent):
        if not base:
            continue
        try:
            txt = (Path(base) / "CHANGELOG.md").read_text(encoding="utf-8")
            break
        except OSError:
            continue
    if not txt:
        return []
    m = re.search(r"(?m)^##\s+.*" + re.escape(__version__), txt)   # the "## vX.Y.Z" section for this version
    if not m:
        return []
    rest = txt[m.end():]
    nxt = re.search(r"(?m)^##\s", rest)
    return whats_new(rest[:nxt.start()] if nxt else rest, limit)


# ---- structured "What's new" (the redesigned dialog groups changes by kind, with an area tag and a title) ----
_KIND_OF_TYPE = {"feat": "new", "fix": "fixed", "perf": "improved", "security": "security", "sec": "security",
                 "harden": "security"}
_AREA_NAMES = {"ui": "Interface", "ai": "AI", "mcp": "AI agents", "jwt": "JWT", "dom": "DOM", "oob": "OOB",
               "tls": "TLS", "csp": "CSP", "api": "API", "pdtools": "Recon tools"}
_RICH_PREFIX = re.compile(r"^(feat|fix|perf|security|sec|harden|chore|docs|test|tests|style|ci|build|refactor|revert)"
                          r"(?:\(([^)]*)\))?!?:\s*", re.I)


def _area_name(scope: str) -> str:
    scope = (scope or "").strip().split(",")[0].split("/")[0]
    if not scope:
        return ""
    return _AREA_NAMES.get(scope.lower(), scope.replace("-", " ").replace("_", " ").title())


def _split_title(text: str, max_title: int = 72) -> tuple[str, str]:
    """Short headline + the rest as detail: '**Title.** body' markdown, else the first clause/sentence."""
    parts = re.split(r"\[skip release\]", text, flags=re.I)   # drop the marker and the whitespace before it
    text = ("".join(p.rstrip() for p in parts[:-1]) + parts[-1]).strip()
    m = re.match(r"\*\*(.+?)\*\*\s*(.*)$", text, re.S)
    if m:
        return _clean_change(m.group(1)).rstrip(".:"), _clean_change(m.group(2))
    text = _clean_change(text)
    depth, top = 0, []        # depth of parentheses at each index: never split inside "( … )"
    for ch in text:
        top.append(depth == 0)
        depth += (ch == "(") - (ch == ")")
        depth = max(depth, 0)
    for sep in (" — ", " – ", "; ", ": ", ". ", " (", ", "):
        i = text.find(sep)
        while i != -1 and (not top[i] or (sep == ". " and re.search(r"(?:e\.g|i\.e|etc|vs)$", text[:i], re.I))):
            i = text.find(sep, i + 1)
        if i == -1:
            continue
        if sep == " (" and not text.endswith(")"):
            continue   # only peel off a trailing parenthetical
        if 12 <= i <= max_title:
            head, rest = text[:i], text[i + len(sep):]
            if sep == " (":
                rest = rest[:-1]
            return head.rstrip("."), _cap(rest.strip())
    return text.rstrip("."), ""


def _guess_kind(text: str) -> str:
    """Kind for a changelog bullet: judged on its headline (a fix mentioned in passing doesn't make it a fix)."""
    bold = re.match(r"\*\*(.+?)\*\*", text.strip())
    title, body = _split_title(text)
    t, low = title.lower(), (title + " " + body).lower()
    if re.search(r"\bfix(e[sd])?\b|\bcrash|\bregression", t):
        return "fixed"
    if bold or t.startswith(("new", "add", "a new")):
        return "new"
    if re.search(r"\b(vulnerab|harden|least[- ]privilege)", t):
        return "security"
    if re.search(r"\b(now|faster|better|no longer|improv)", low):
        return "improved"
    return "new"


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:] if s else s


def rich_changes(limit: int = 20) -> list[dict]:
    """This build's changes as dicts {kind, area, title, body} for the What's new dialog. kind is one of
    'new' | 'improved' | 'fixed' | 'security'. Uses the bundled per-build commit list (conventional-commit type ->
    kind, scope -> area tag). Only a source/dev run (no bundled list) falls back to the CHANGELOG section;
    a built app never repeats that static list, so each update shows what actually changed in it."""
    from pathlib import Path
    out: list[dict] = []
    seen: set[str] = set()
    for base in (getattr(sys, "_MEIPASS", None), Path(__file__).resolve().parent.parent):
        if not base:
            continue
        try:
            raw = (Path(base) / "wyrm" / "_buildchanges.txt").read_text(encoding="utf-8-sig")
        except OSError:
            continue
        for line in raw.splitlines():
            line = line.strip()
            m = _RICH_PREFIX.match(line)
            if not line or (m and m.group(1).lower() in _NOISE_TYPES):
                continue
            body_txt = _RICH_PREFIX.sub("", line)
            title, body = _split_title(body_txt)
            if not title or title.lower() in seen:
                continue
            seen.add(title.lower())
            kind = _KIND_OF_TYPE.get(m.group(1).lower(), "new") if m else _guess_kind(body_txt)
            out.append({"kind": kind, "area": _area_name(m.group(2) if m else ""), "title": _cap(title),
                        "body": _cap(body)})
            if len(out) >= limit:
                return out
        return out   # bundled list found: this build's own changes only (may be empty: maintenance build)
    for c in _changelog_raw_bullets():   # source/dev run only
        title, body = _split_title(c)
        if title and title.lower() not in seen:
            seen.add(title.lower())
            out.append({"kind": _guess_kind(c), "area": "", "title": _cap(title), "body": _cap(body)})
        if len(out) >= limit:
            break
    return out


def _changelog_raw_bullets() -> list[str]:
    """The CHANGELOG bullets for this version with their markdown kept (so **bold titles** survive)."""
    from pathlib import Path
    from . import __version__
    txt = None
    for base in (getattr(sys, "_MEIPASS", None), Path(__file__).resolve().parent.parent):
        if not base:
            continue
        try:
            txt = (Path(base) / "CHANGELOG.md").read_text(encoding="utf-8")
            break
        except OSError:
            continue
    if not txt:
        return []
    m = re.search(r"(?m)^##\s+.*" + re.escape(__version__), txt)
    if not m:
        return []
    rest = txt[m.end():]
    nxt = re.search(r"(?m)^##\s", rest)
    out, cur = [], None
    for raw in (rest[:nxt.start()] if nxt else rest).splitlines():
        st = raw.strip()
        if st.startswith(("- ", "* ")):
            if cur:
                out.append(cur)
            cur = st[2:]
        elif not st:
            if cur:
                out.append(cur)
            cur = None
        elif cur is not None:
            cur += " " + st
    if cur:
        out.append(cur)
    return out


def _expected_sha256(asset: dict, notes: str) -> str | None:
    """SHA-256 the release says this installer has: GitHub's own asset digest, else the checksum list CI writes
    into the release notes. None for old releases that have neither."""
    dg = (asset.get("digest") or "").lower()
    if dg.startswith("sha256:") and re.fullmatch(r"[0-9a-f]{64}", dg[7:]):
        return dg[7:]
    name = asset.get("name", "")
    for m in re.finditer(r"^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$", notes, re.M):
        if m.group(2) == name:
            return m.group(1).lower()
    return None


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_matches(path: Path, expected: str | None) -> bool:
    """True when `path` exists and its SHA-256 equals `expected`. Non-destructive (unlike verify_sha256, which
    deletes a mismatch): used to reuse an already-downloaded, verified installer instead of fetching it again."""
    try:
        return bool(expected) and Path(path).is_file() and _sha256_file(path) == expected
    except OSError:
        return False


def verify_sha256(path: Path, expected: str | None) -> None:
    """Raise (and delete the file) if a downloaded update has no checksum, or doesn't match it (SEC-9: no silent
    fallback — an update we can't integrity-check is refused rather than installed)."""
    if not expected:
        _reject(path, "This update has no published checksum, so it couldn't be verified; it was not installed.")
    if _sha256_file(path) != expected:
        _reject(path, "The downloaded update is damaged or was altered (checksum mismatch); it was not installed.",
                ChecksumMismatch)


def update_cache_dir() -> Path:
    """A dedicated per-user folder for downloaded installers — deliberately NOT the system temp dir. Running an
    installer straight out of %TEMP% is a pattern Windows Defender/SmartScreen heuristically treats as suspicious,
    so a stable per-user app location (the same choice Chrome, Brave and VS Code make) avoids that false positive —
    and, because it persists, lets a verified download be reused instead of fetched again. Falls back to the system
    temp dir if the folder can't be created."""
    import os
    import tempfile
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    elif sys.platform == "darwin":
        base = str(Path.home() / "Library" / "Caches")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    try:
        d = Path(base) / "Wyrm" / "Updates"
        d.mkdir(parents=True, exist_ok=True)
        return d
    except OSError:
        return Path(tempfile.gettempdir())


def safe_asset_name(name: str, default: str = "wyrm-update.bin") -> str:
    """A release asset name reduced to a safe local filename before it is joined to the update cache folder:
    basename only (no `..`/path traversal), no NTFS alternate-data-stream ':' or drive-letter trick, and a
    conservative character allowlist. Defence-in-depth — the release is ours and GitHub-hosted, but the updater
    writes and later executes this file, so a crafted asset name must never steer it outside its own cache dir."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]   # strip any directory part (both separators)
    base = base.split(":", 1)[0].strip()                        # drop an ADS suffix / "C:" drive trick
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")    # allowlist; never a dotfile or bare ".."
    return base or default


_INSTALLER_SUFFIXES = (".exe", ".dmg", ".pkg", ".appimage", ".deb", ".bin", ".part")


def prune_update_cache(directory: Path, keep: str = "") -> None:
    """Delete stale installers/partials left in the update cache, keeping only the file named `keep` (the one about
    to be used). Keeps the cache from growing a copy per build. Best-effort — a locked or vanished file is skipped."""
    try:
        entries = list(Path(directory).iterdir())
    except OSError:
        return
    for p in entries:
        try:
            if p.name == keep or not p.is_file():
                continue
            if p.suffix.lower() in _INSTALLER_SUFFIXES or p.name.lower().endswith((".tar.gz", ".tar.xz")):
                p.unlink()
        except OSError:
            pass


def clear_mark_of_the_web(path: Path) -> None:
    """Remove the 'mark of the web' (the Zone.Identifier alternate data stream) from a downloaded installer — only
    ever AFTER its SHA-256 has matched the release's published checksum (and the Authenticode check has run). The
    mark makes SmartScreen hard-block an 'unrecognized' app, which, mid silent-update, stalls or fails the install.
    Clearing it is exactly the manual 'Unblock' a user does in the file's Properties — performed here only once the
    download is cryptographically confirmed to be the exact published installer, so it is integrity-gated unblocking,
    not a security bypass. No-op off Windows and when there is no such stream. The durable fix is Authenticode
    signing (REQUIRE_SIGNATURE), which earns SmartScreen reputation outright."""
    if sys.platform != "win32":
        return
    import os
    try:
        os.remove(f"{path}:Zone.Identifier")   # deleting the ADS clears the mark
    except OSError:
        pass   # no mark present (or not an NTFS volume): nothing to clear


# SEC-9: Authenticode authenticity. Once the installer is code-signed, set REQUIRE_SIGNATURE=True so an unsigned
# update is refused, and set EXPECTED_PUBLISHER to the signing certificate's subject CN to pin the publisher.
# Until then, a signature that IS present must still verify (tamper detection); unsigned is allowed (checksum-gated).
REQUIRE_SIGNATURE = False
EXPECTED_PUBLISHER = ""   # e.g. "ByKh R&D Group" — the Authenticode certificate subject to require


def _reject(path: Path, msg: str, exc=ValueError) -> None:
    try:
        path.unlink()
    except OSError:
        pass
    raise exc(msg)


def verify_authenticode(path: Path) -> None:
    """Verify the installer's Windows digital signature. No-op off Windows. A present-but-invalid signature is
    always refused; an unsigned installer is refused only when REQUIRE_SIGNATURE is set (SEC-9)."""
    if sys.platform != "win32":
        return
    import subprocess
    q = "'" + str(path).replace("'", "''") + "'"
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"$s=Get-AuthenticodeSignature -LiteralPath {q}; "
             "$s.Status.ToString()+'|'+[string]$s.SignerCertificate.Subject"],
            capture_output=True, text=True, timeout=30, creationflags=0x08000000)
        status, _, subject = (r.stdout or "").strip().partition("|")
        status = status.strip()
    except (OSError, subprocess.SubprocessError):
        status, subject = "", ""
    if status == "Valid":
        if EXPECTED_PUBLISHER and EXPECTED_PUBLISHER.lower() not in subject.lower():
            _reject(path, "This update is signed by an unexpected publisher; it was not installed.")
        return
    if status in ("HashMismatch", "NotTrusted"):   # a signature IS present but tampered/untrusted → always refuse
        _reject(path, f"This update installer's digital signature is invalid ({status}); it was not installed.")
    # NotSigned / NotSupportedFileFormat / UnknownError / unreadable: no verifiable signature present
    if REQUIRE_SIGNATURE:
        _reject(path, "This update installer is not digitally signed; it was not installed.")
    # unsigned permitted for now — integrity is still enforced by the mandatory checksum above


def download(url: str, dest: Path, proxies=None, verify=True, progress=None, resume: bool = True) -> Path:
    """Stream a release asset to `dest` (GitHub host enforced). Writes into a `.part` file and only renames it into
    place when the transfer completes, so a truncated file is never mistaken for a finished download; reuses one
    keep-alive connection; and, when a `.part` from an interrupted attempt is present, resumes it with an HTTP Range
    request instead of starting over. The SHA-256 check in download_verified() still validates the final bytes, so a
    resumed-but-corrupt partial is caught and refused."""
    from urllib.parse import urlparse
    if urlparse(url).hostname not in _ALLOWED_HOSTS:
        raise ValueError("Refusing to download an update from a non-GitHub host.")
    part = dest.with_name(dest.name + ".part")
    headers = {"User-Agent": UA}
    try:
        have = part.stat().st_size if (resume and part.exists()) else 0
    except OSError:
        have = 0
    if have:
        headers["Range"] = f"bytes={have}-"
    with requests.Session() as s:
        with s.get(url, headers=headers, timeout=120, stream=True, proxies=proxies, verify=verify) as r:
            if have and r.status_code == 200:          # server ignored Range → it is sending the whole file again
                have = 0
            elif have and r.status_code == 416:        # the partial is already the whole file
                part.replace(dest)
                if progress:
                    size = dest.stat().st_size
                    progress(100, size, size)
                return dest
            r.raise_for_status()
            total = (int(r.headers.get("content-length", 0)) + have) or 1
            got = have
            with open(part, "ab" if have else "wb") as fh:
                for chunk in r.iter_content(1024 * 1024):
                    fh.write(chunk)
                    got += len(chunk)
                    if progress:
                        progress(min(int(got * 100 / total), 100), got, total)
    part.replace(dest)   # atomic on the same volume: a complete file appears only now
    return dest


class ChecksumMismatch(ValueError):
    """The downloaded file doesn't match the checksum we expected for it."""


def download_verified(info: dict, dest: Path, proxies=None, verify=True, progress=None, refresh=None) -> dict:
    """Download the update in `info` and check its SHA-256. Every build is published under the same download
    address (the version tag moves to the newest build), so if a newer build is released between finding the
    update and downloading it, the file no longer matches the checksum we remembered. So: refresh the release
    info right before downloading (`refresh()` -> fresh check() result), and if the checksum still doesn't match,
    refresh once more and retry — only when the release really changed. A mismatch against the CURRENT release's
    own checksum is still refused (damaged or tampered download). Returns the info that was installed."""
    def fresh(cur):
        if refresh is None:
            return cur
        try:
            new = refresh()
        except Exception:  # noqa: BLE001  # NOSONAR - offline etc.: keep what we have
            return cur
        return new if new.get("asset_url") and new.get("asset_sha256") else cur

    info = fresh(info)
    if sha256_matches(dest, info.get("asset_sha256")):
        if progress:
            size = dest.stat().st_size
            progress(100, size, size)
        return info   # a previous attempt already downloaded and verified this exact installer — reuse it, no re-fetch
    for attempt in (1, 2):
        download(info["asset_url"], dest, proxies, verify, progress=progress)
        try:
            verify_sha256(dest, info.get("asset_sha256"))
            return info
        except ChecksumMismatch:
            newer = fresh(info) if attempt == 1 else info
            if newer.get("asset_sha256") == info.get("asset_sha256"):
                raise   # same release, still wrong: genuinely damaged or altered
            info = newer  # a newer build replaced it while we were downloading: fetch that one instead
    raise ChecksumMismatch("The downloaded update is damaged or was altered (checksum mismatch); "
                           "it was not installed.")


def _ps_quote(s: str) -> str:
    """Quote a string for a PowerShell single-quoted literal ('' escapes a single quote)."""
    return s.replace("'", "''")


def run_installer_windows(path: Path, relaunch: bool = True) -> None:
    """Install a downloaded update on Windows the smooth, VS Code-style way: a tiny detached PowerShell helper
    FIRST waits for this process to fully exit — so Qt/QtWebEngine shut down cleanly on their own and no files are
    locked — and only THEN runs the silent Inno Setup installer and (optionally) relaunches.

    The previous version launched the installer immediately with /CLOSEAPPLICATIONS, so Restart Manager force-
    closed the still-running browser while it was overwriting files mid-shutdown — which is what produced the
    crash dialog right after clicking Update. Waiting for a clean exit first removes the race.

    Relaunch is done by THIS helper alone — a single Start-Process at the user's own integrity level once the
    installer has fully exited. We deliberately do NOT also pass the installer's /RELAUNCH flag: that made the
    installer reopen the app too, and the two launches race. When they run at different integrity levels — a
    per-machine (elevated) install reopens the app elevated while this helper reopens it normally — run.py's
    single-instance guard (the WyrmBrowser-instance QLocalServer) can't see across the integrity boundary, so BOTH
    open the on-disk Chromium profile at once, which crashes QtWebEngine and leaves no window at all. One launch,
    at the right time and integrity, reopens the app reliably with no race and no second window."""
    import os
    import subprocess
    import sys
    import tempfile
    pid = os.getpid()
    inst = _ps_quote(str(path))
    # A reassuring "Updating…" splash (shown only for a relaunch) watches for this sentinel file and closes the
    # moment the helper finishes — so the ~2-minute silent installer gap becomes a visible, Brave-style progress
    # window instead of a blank screen that looks like a crash. Fully decoupled from the install: a separate hidden
    # process, wrapped so any failure is swallowed — it can never affect whether the update installs or relaunches.
    done_flag = str(Path(tempfile.gettempdir()) / f"wyrm-update-{pid}.done")
    done_q = _ps_quote(done_flag)
    # The relaunched app writes this marker once its window is actually up (run.py, on WYRM_RELAUNCH_MARKER). It is
    # the ONLY reliable "the update reopened" signal: a process can be "alive" 1.5s after Start-Process yet die
    # moments later in QtWebEngine init (profile-lock contention right after the force-kill + install) with no window
    # ever shown — the exact "updated but didn't reopen" symptom. The helper waits for this marker, not a bare
    # liveness poll, so a crash-on-init is detected and retried instead of logged as a false "started and alive".
    relaunch_marker = str(Path(tempfile.gettempdir()) / f"wyrm-relaunch-{pid}.ok")
    marker_q = _ps_quote(relaunch_marker)
    exe = _ps_quote(sys.executable)                         # the running Wyrm.exe; updated in place at this path
    workdir = _ps_quote(str(Path(sys.executable).resolve().parent))
    exe_name = _ps_quote(Path(sys.executable).stem)         # e.g. "Wyrm" — the process name to clear before relaunch
    # Installer flags: close any app still locking the install tree AND force it without prompting, but DON'T let the
    # installer restart what it closed (/NORESTARTAPPLICATIONS) — this helper owns the single, correctly-timed
    # relaunch. No /RELAUNCH either (see docstring): two launches race and both open the Chromium profile at once.
    args = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
            "/CLOSEAPPLICATIONS", "/FORCECLOSEAPPLICATIONS", "/NORESTARTAPPLICATIONS"]
    arglist = ",".join("'" + a + "'" for a in args)
    # The long-standing "updated but never reopened" bug, root-caused: the app hands off with a HARD exit
    # (os._exit), so its QtWebEngine renderer/GPU children are orphaned — and an orphaned child can keep holding the
    # Chromium profile's SingletonLock indefinitely (it never gets the clean-shutdown IPC). The old helper only
    # *waited* for those children to leave; they often never did, so it relaunched into a still-locked profile and
    # the new process crashed at QtWebEngine init with no window. -PassThru then reported "launched" for a process
    # that died at once. Fix: FORCE-KILL any lingering Wyrm/QtWebEngineProcess (not just wait) so the lock is
    # guaranteed released — before the installer runs (clean file replace) and again right before relaunch — then
    # confirm the relaunched process is still alive 1.5s later, else retry. Every step logs to update.log.
    # Relaunch, and CONFIRM the window actually came up — not just that the process exists for a moment. Each attempt:
    # FreeLock (release any lock-holder the previous try or the installer left), settle briefly so Windows finishes
    # releasing file/profile handles, start the app with the marker env var it signals readiness through, then wait up
    # to ~25s for EITHER the marker (window is up -> real success) OR an early exit (crashed in init -> retry). If the
    # app stays alive the whole window but never writes a marker, it's an older build without marker support: accept it
    # as started. This turns the old false-positive ("alive at 1.5s" while it was about to crash) into a real check.
    relaunch_cmd = (
        f"L ('relaunch: exeExists=' + (Test-Path -LiteralPath '{exe}')); "
        f"Remove-Item -LiteralPath '{marker_q}' -Force -ErrorAction SilentlyContinue; "
        f"$env:WYRM_RELAUNCH_MARKER='{relaunch_marker}'; $ok=$false; "
        "for ($i=0; $i -lt 4 -and -not $ok; $i++) { "
        "FreeLock; Start-Sleep -Milliseconds 1200; try { "
        f"$p = Start-Process -FilePath '{exe}' -WorkingDirectory '{workdir}' -PassThru; "
        "for ($w=0; $w -lt 50 -and -not $ok; $w++) { Start-Sleep -Milliseconds 500; "
        f"if (Test-Path -LiteralPath '{marker_q}') {{ $ok=$true; L 'relaunch: window confirmed' }} "
        "elseif ($p -and $p.HasExited) { L ('relaunch: attempt ' + $i + ' exited early (code ' + $p.ExitCode + ')'); break } }; "
        "if (-not $ok -and $p -and -not $p.HasExited) { $ok=$true; L 'relaunch: started (older build, no marker)' } } "
        "catch { L ('relaunch: attempt ' + $i + ' error ' + $_); Start-Sleep -Milliseconds 800 } }; "
        "if (-not $ok) { L 'relaunch: ALL attempts failed' }; "
        f"Remove-Item -LiteralPath '{marker_q}' -Force -ErrorAction SilentlyContinue; "
    ) if relaunch else "L 'relaunch: skipped (installed-on-close)'; "
    # FreeLock: make sure no Wyrm / QtWebEngine process is left holding the profile lock. Try a graceful close
    # first, then force-kill whatever remains, looping until the process list is clear (or we give up after ~8s).
    free_lock = (
        f"$exeName='{exe_name}'; "
        "function FreeLock { "
        "for ($k=0; $k -lt 20; $k++) { "
        "$live=@(Get-Process -Name $exeName,'QtWebEngineProcess' -ErrorAction SilentlyContinue); "
        "if ($live.Count -eq 0) { L 'freelock: clear'; return }; "
        "foreach ($p in $live) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }; "
        "Start-Sleep -Milliseconds 400 }; "
        "L 'freelock: gave up (processes still present)' }; "
    )
    # Wait up to 120s for our PID to go, clear any lock-holding leftovers, run the installer and wait for it, delete
    # the downloaded file, clear leftovers once more, then relaunch. Every step is logged and guarded so a stray
    # error never leaves a half state. The log shows exactly where an "updated but didn't reopen" run stops.
    ps = (
        "$log = Join-Path $env:LOCALAPPDATA 'Wyrm\\update.log'; "
        "try { New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null } catch {}; "
        "function L($m){ try { Add-Content -LiteralPath $log -Value ((Get-Date -Format o) + '  ' + $m) } catch {} }; "
        f"{free_lock}"
        f"L 'update: waiting for pid {pid} to exit'; "
        f"try {{ Wait-Process -Id {pid} -Timeout 120 }} catch {{}}; "
        "FreeLock; Start-Sleep -Milliseconds 400; L 'update: running installer'; "
        f"try {{ Start-Process -FilePath '{inst}' -ArgumentList {arglist} -Wait; L 'update: installer exited' }} "
        "catch { L ('update: installer error ' + $_) }; "
        f"Remove-Item -LiteralPath '{inst}' -Force -ErrorAction SilentlyContinue; "
        "FreeLock; "
        f"{relaunch_cmd}"
        # last step: drop the sentinel so the "Updating…" splash (if any) closes the instant we're done
        + (f"New-Item -ItemType File -Force -Path '{done_q}' | Out-Null; " if relaunch else "")
    )
    # CREATE_NO_WINDOW ONLY (0x08000000) — never DETACHED_PROCESS (0x8). DETACHED_PROCESS gives powershell.exe no
    # console and no std handles, so it exits during host start-up before running a single line: that silently broke
    # EVERY Windows self-update from commit 1a9d111 on (no installer, no relaunch — not even update.log was created,
    # which is exactly the "updated but never reopened / can't relaunch" symptom). CREATE_NO_WINDOW gives it a hidden
    # console so it initialises and runs, and the helper still outlives our os._exit() hand-off (verified: it keeps
    # running seconds after the parent exits). stdio -> DEVNULL so it never touches our closing handles.
    # This install helper is launched FIRST (and is what tests assert on); it blocks on Wait-Process for our exit,
    # so the splash below still appears immediately.
    subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
                     creationflags=0x08000000, close_fds=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Best-effort "Updating…" splash — a tiny hidden WinForms window that animates while the installer runs and
    # closes as soon as the sentinel appears (or after a 7-minute safety timeout). Launched only for a relaunch,
    # and wrapped so nothing here can ever affect the install helper already running above.
    if relaunch:
        splash = (
            "try { Add-Type -AssemblyName System.Windows.Forms,System.Drawing; "
            "$f=New-Object Windows.Forms.Form; $f.FormBorderStyle='None'; $f.StartPosition='CenterScreen'; "
            "$f.Size=New-Object Drawing.Size(480,190); $f.TopMost=$true; $f.ShowInTaskbar=$false; "
            "$f.BackColor=[Drawing.ColorTranslator]::FromHtml('#14161b'); "
            "$t=New-Object Windows.Forms.Label; $t.Text='Updating Wyrm Browser'; $t.ForeColor='White'; "
            "$t.Font=New-Object Drawing.Font('Segoe UI',15,[Drawing.FontStyle]::Bold); $t.TextAlign='MiddleCenter'; "
            "$t.SetBounds(30,42,420,30); $f.Controls.Add($t); "
            "$s=New-Object Windows.Forms.Label; "
            "$s.Text='This takes a moment - Wyrm will reopen automatically.'; "
            "$s.ForeColor=[Drawing.ColorTranslator]::FromHtml('#9aa0aa'); "
            "$s.Font=New-Object Drawing.Font('Segoe UI',9.5); $s.TextAlign='MiddleCenter'; "
            "$s.SetBounds(30,78,420,24); $f.Controls.Add($s); "
            "$pb=New-Object Windows.Forms.ProgressBar; $pb.Style='Marquee'; $pb.MarqueeAnimationSpeed=30; "
            "$pb.SetBounds(60,124,360,10); $f.Controls.Add($pb); "
            "$tm=New-Object Windows.Forms.Timer; $tm.Interval=500; $g=[ref]0; "
            f"$tm.Add_Tick({{ $g.Value+=500; if ((Test-Path -LiteralPath '{done_q}') -or $g.Value -gt 420000) "
            f"{{ Remove-Item -LiteralPath '{done_q}' -Force -ErrorAction SilentlyContinue; $f.Close() }} }}); "
            "$tm.Start(); [Windows.Forms.Application]::Run($f) } catch {}"
        )
        try:
            subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Sta", "-WindowStyle", "Hidden",
                              "-Command", splash],
                             creationflags=0x08000000, close_fds=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass   # no splash is fine; the install proceeds exactly as before


def run_installer(path: Path, relaunch: bool = True) -> None:
    """Launch the downloaded installer so it updates the app in place once we quit; caller then quits.
    relaunch=True ("Restart now") starts the new version afterwards; False ("Later" → installed on close) doesn't."""
    import subprocess
    if sys.platform == "win32":
        run_installer_windows(path, relaunch)
    elif sys.platform == "darwin":
        if not install_macos(path, relaunch):
            subprocess.Popen(["open", str(path)])  # dev run / unexpected layout: let the user drag it
    else:
        if not install_linux(path, relaunch):
            subprocess.Popen(["xdg-open", str(path)])  # not a packaged build / unexpected archive: let the user do it


def install_linux(archive: Path, relaunch: bool = True) -> bool:
    """In-place Linux update: unpack the downloaded Wyrm-linux archive, then a detached helper waits for Wyrm to
    quit, runs the bundled install.sh (installs to ~/.local/opt/wyrm, menu entry, icon) and relaunches.
    Returns False when not running as a packaged build or the archive has no install.sh."""
    import os
    import shlex
    import subprocess
    import tarfile
    import tempfile
    if not getattr(sys, "frozen", False):
        return False
    work = Path(tempfile.mkdtemp(prefix="wyrm-update-"))
    try:
        with tarfile.open(archive) as tf:  # .tar.gz or .tar.xz
            try:
                tf.extractall(work, filter="data")  # no absolute paths / .. / device files
            except TypeError:                       # Python without extraction filters
                for m in tf.getmembers():
                    if m.name.startswith(("/", "..")) or ".." in Path(m.name).parts or not (m.isfile() or m.isdir()
                                                                                          or m.issym()):
                        raise ValueError(f"unsafe path in update archive: {m.name}")
                tf.extractall(work)
    except (OSError, tarfile.TarError, ValueError):
        return False
    inst = next(work.glob("*/install.sh"), None)
    if inst is None:
        return False
    q = shlex.quote
    script = f"""#!/bin/sh
# Wyrm Browser updater helper (generated). Waits for the app to quit, installs the new version, relaunches.
PID={os.getpid()}
i=0
while kill -0 "$PID" 2>/dev/null && [ $i -lt 120 ]; do sleep 0.5; i=$((i+1)); done
bash {q(str(inst))} >/dev/null 2>&1 || {{ xdg-open {q(str(archive))}; exit 1; }}
rm -rf {q(str(work))} {q(str(archive))}
{'nohup "$HOME/.local/opt/wyrm/Wyrm" >/dev/null 2>&1 &' if relaunch else '# installed on quit: not relaunched'}
"""
    fd, helper = tempfile.mkstemp(prefix="wyrm-update-", suffix=".sh")
    with os.fdopen(fd, "w") as fh:
        fh.write(script)
    os.chmod(helper, 0o700)
    subprocess.Popen(["/bin/sh", helper], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True


MAC_APP_NAME = "Wyrm Browser.app"


def _running_bundle() -> Path | None:
    """…/Wyrm Browser.app when running as a packaged macOS app (None when run from source)."""
    if not getattr(sys, "frozen", False):
        return None
    exe = Path(sys.executable).resolve()  # …/X.app/Contents/MacOS/Wyrm
    bundle = exe.parents[2]
    return bundle if bundle.suffix == ".app" else None


def install_macos(dmg: Path, relaunch: bool = True) -> bool:
    """In-place macOS update. Starts a small detached helper that waits for Wyrm to quit, copies the new app
    out of the downloaded .dmg over the installed one (same folder, e.g. /Applications), clears the download
    quarantine flag, and relaunches. Falls back to opening the .dmg if anything goes wrong. Returns False when
    not running as a packaged app (caller then just opens the .dmg)."""
    import os
    import shlex
    import subprocess
    import tempfile
    old = _running_bundle()
    if old is None:
        return False
    dest = old.parent / MAC_APP_NAME          # older installs were named Wyrm.app: replaced by the new name
    q = shlex.quote
    script = f"""#!/bin/sh
# Wyrm Browser updater helper (generated). Waits for the app to quit, swaps in the new version, relaunches.
PID={os.getpid()}
DMG={q(str(dmg))}
DEST={q(str(dest))}
OLD={q(str(old))}
i=0
while kill -0 "$PID" 2>/dev/null && [ $i -lt 120 ]; do sleep 0.5; i=$((i+1)); done
MNT=$(mktemp -d /tmp/wyrm-update.XXXXXX)
fallback() {{ hdiutil detach "$MNT" -quiet 2>/dev/null; open "$DMG"; exit 1; }}
hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$MNT" "$DMG" >/dev/null 2>&1 || fallback
SRC=$(find "$MNT" -maxdepth 1 -name "*.app" -print -quit)
[ -n "$SRC" ] || fallback
rm -rf "$DEST.updating"
ditto "$SRC" "$DEST.updating" || fallback
xattr -dr com.apple.quarantine "$DEST.updating" 2>/dev/null
rm -rf "$DEST" || fallback
[ "$OLD" != "$DEST" ] && rm -rf "$OLD"
mv "$DEST.updating" "$DEST" || fallback
hdiutil detach "$MNT" -quiet 2>/dev/null
rmdir "$MNT" 2>/dev/null
rm -f "$DMG"
{'open "$DEST"' if relaunch else '# installed on quit: not relaunched'}
"""
    fd, helper = tempfile.mkstemp(prefix="wyrm-update-", suffix=".sh")
    with os.fdopen(fd, "w") as fh:
        fh.write(script)
    os.chmod(helper, 0o700)
    subprocess.Popen(["/bin/sh", helper], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True

