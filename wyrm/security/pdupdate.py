#------------------------------------------------------------------------------
# Wyrm — wyrm/security/pdupdate.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Developer: Kwan (ProjectDiscovery tool auto-update)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Keep the bundled ProjectDiscovery tools (and nuclei templates) current.

When Wyrm is online, this checks GitHub for newer releases of each tool and, if one is out, downloads it
(official release zip, SHA-256 verified) into a writable per-user folder that pdtools.find() prefers over the
bundled copy. Tools are checked at every launch and then once a day while Wyrm stays open, and nuclei templates
(where new CVE checks arrive) every 6 hours. Versions and files come from GitHub's download servers, not its rate-limited API, so
checks work on shared networks; a check that couldn't reach GitHub is retried next time instead of waiting a
day. Never downgrades; failures are silent (the bundled copy keeps working).
"""
from __future__ import annotations

import hashlib
import io
import platform
import re
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from . import pdtools

CHECK_EVERY = 86400               # tools: once a day
TEMPLATES_EVERY = 6 * 3600        # nuclei templates (new CVE / exposure checks): every 6 hours
GH = "https://github.com/projectdiscovery"
UA = {"User-Agent": "Wyrm (tool updater)"}
_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _platform_tag() -> str:
    os_ = {"Windows": "windows", "Darwin": "macOS", "Linux": "linux"}.get(platform.system(), "linux")
    m = platform.machine().lower()
    arch = "arm64" if m in ("arm64", "aarch64") else "amd64" if m in ("x86_64", "amd64") else m
    return f"{os_}_{arch}"


def _ver_tuple(s: str):
    m = re.search(r"(?<!\d)(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def _installed_version(key: str) -> tuple:
    exe = pdtools.find(key)
    if not exe:
        return (0, 0, 0)
    try:
        out = subprocess.run([exe, "-version"], capture_output=True, text=True, timeout=20,
                             creationflags=_NO_WINDOW)
        return _ver_tuple((out.stdout or "") + (out.stderr or ""))
    except (OSError, subprocess.SubprocessError):
        return (0, 0, 0)


def _due(stamp: Path, every: float) -> bool:
    try:
        return not stamp.exists() or time.time() - stamp.stat().st_mtime >= every
    except OSError:
        return True


def _touch(stamp: Path) -> None:
    try:
        stamp.write_text(str(time.time()))
    except OSError:
        pass


def check_and_update(user_dir: Path, proxies=None, verify=True, log=lambda *a: None,
                     force_tools: bool = False) -> int:
    """Check every tool (daily) and the nuclei templates (every 6 h); download anything newer. Returns the number
    of tools updated. A run that couldn't reach GitHub at all doesn't count as a check, so it's retried soon.

    ``force_tools`` bypasses the daily throttle for the *tool* check (used once per app launch, so opening Wyrm
    always verifies against the latest release even if a check already ran today). The nuclei-templates refresh is
    heavier (it shells out to ``nuclei -update-templates``), so it is never forced — it keeps its 6-hour cadence."""
    import requests
    tools_stamp, tpl_stamp = user_dir / ".last-check", user_dir / ".last-templates-check"
    tools_due = _due(tools_stamp, CHECK_EVERY) or force_tools
    tpl_due = _due(tpl_stamp, TEMPLATES_EVERY)
    if not (tools_due or tpl_due):
        return 0
    (user_dir / "pdtools").mkdir(parents=True, exist_ok=True)
    updated = 0
    if tools_due:
        tag = _platform_tag()
        reached = False
        with requests.Session() as s:
            s.headers.update(UA)
            s.proxies = proxies or {}
            s.verify = verify
            for tool in pdtools.TOOLS:
                if tool.exe:   # a preset of another tool (nuclei-full): updated with that tool
                    continue
                try:
                    n = _update_one(s, tool.key, tag, user_dir, log)
                    reached = True
                    updated += n
                except Exception as e:  # noqa: BLE001  # NOSONAR - one tool failing must not stop the rest
                    log(f"{tool.key}: update check failed ({type(e).__name__})")
        if reached:
            _touch(tools_stamp)
    if tpl_due and _update_templates(user_dir, proxies, verify, log):
        _touch(tpl_stamp)
    return updated


def _latest_tag(s, key: str) -> str | None:
    """The newest release tag (e.g. 'v2.17.0'), read from where /releases/latest redirects — GitHub's web
    front end, not its API, so it isn't limited to 60 requests an hour per network."""
    r = s.head(f"{GH}/{key}/releases/latest", allow_redirects=False, timeout=30)
    m = re.search(r"/releases/tag/(v?\d+\.\d+\.\d+)", r.headers.get("location", ""))
    if not m:
        raise ConnectionError(f"no release tag for {key} (HTTP {r.status_code})")
    return m.group(1)


def _checksums(s, key: str, tag: str, ver: str) -> str:
    """The release's checksum list. ProjectDiscovery names it a few ways (subfinder_2.17.0_checksums.txt,
    naabu-checksums.txt, katana-1.9.0-checksums.txt), so try each."""
    for name in (f"{key}_{ver}_checksums.txt", f"{key}-{ver}-checksums.txt", f"{key}-checksums.txt",
                 "checksums.txt"):
        r = s.get(f"{GH}/{key}/releases/download/{tag}/{name}", timeout=30)
        if r.ok and r.text.strip():
            return r.text
    return ""


def _update_one(s, key, tag, user_dir, log) -> int:
    rel_tag = _latest_tag(s, key)
    latest = _ver_tuple(rel_tag)
    if latest <= _installed_version(key):
        return 0
    ver = ".".join(map(str, latest))
    zname = f"{key}_{ver}_{tag}.zip"
    expected = None
    for line in _checksums(s, key, rel_tag, ver).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == zname:
            expected = parts[0].lower()
    if not expected:
        return 0   # no build for this OS/CPU, or no checksum published: never install unverified
    data = s.get(f"{GH}/{key}/releases/download/{rel_tag}/{zname}", timeout=300).content
    if hashlib.sha256(data).hexdigest() != expected:
        log(f"{key}: checksum mismatch, skipped")
        return 0
    exe_name = key + (".exe" if sys.platform == "win32" else "")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        inner = {Path(n).name: n for n in z.namelist() if not n.endswith("/")}
        if exe_name not in inner:
            return 0
        out = user_dir / "pdtools" / exe_name
        tmp = out.with_suffix(out.suffix + ".new")
        tmp.write_bytes(z.read(inner[exe_name]))
        if sys.platform != "win32":
            tmp.chmod(0o755)
        try:
            out.unlink()
        except OSError:
            pass
        tmp.rename(out)
    log(f"{key}: updated to {ver}")
    return 1


def _update_templates(user_dir: Path, proxies, verify, log) -> bool:
    """Refresh nuclei templates into the user dir (nuclei manages them itself) and log the result.

    B3: the refreshed set is the latest templates *release* — the bundle is built from the same release, so the
    two match. (An older bundle built from the main branch also had ~200 unreleased templates — exactly those
    in its .new-additions list — which is why the counts differed; nothing was being dropped.) The count is
    logged after every update, and a set that is missing, partial or much smaller than the bundled one is never
    used: pdtools.templates_dir() falls back to the bundled templates."""
    exe = pdtools.find("nuclei")
    if not exe:
        return True   # nothing to refresh; don't keep retrying
    tdir = user_dir / "nuclei-templates"
    before = pdtools.count_templates(tdir)
    bundled = pdtools.count_templates(pdtools.BUNDLED / "nuclei-templates")
    try:
        r = subprocess.run([exe, "-update-templates", "-update-template-dir", str(tdir), "-silent"],
                           capture_output=True, timeout=600, creationflags=_NO_WINDOW)
    except subprocess.TimeoutExpired:
        log(f"nuclei templates: update timed out; using {'previous' if before else 'bundled'} set")
        return False
    except (OSError, subprocess.SubprocessError) as e:
        log(f"nuclei templates: update failed ({type(e).__name__})")
        return False
    after = pdtools.count_templates(tdir)
    ok = pdtools.updated_templates_valid(tdir, bundled)
    log(f"nuclei templates: {after} after update (was {before}, bundled {bundled}, exit {r.returncode})"
        + ("" if ok else " — incomplete, using the bundled set"))
    pdtools._TPL_CACHE.clear()
    return r.returncode == 0 and ok
