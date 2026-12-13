#------------------------------------------------------------------------------
# Wyrm — tests/test_pdupdate_noapi.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Security-tool auto-update: versions/files come from GitHub's download servers (not the rate-limited API),
every checksum naming ProjectDiscovery uses is understood, a check that couldn't reach GitHub is retried soon,
and subdomain tools search the main domain when given a www. address or a full URL."""
import hashlib
import io
import os
import sys
import time
import zipfile

from wyrm.security import pdtools, pdupdate


def _exe(key: str) -> str:
    """The executable name inside a ProjectDiscovery release zip: key.exe on Windows, key elsewhere."""
    return key + (".exe" if sys.platform == "win32" else "")


class _R:
    def __init__(self, status=200, text="", content=b"", location=""):
        self.status_code, self.ok, self.text, self.content = status, status < 400, text, content
        self.headers = {"location": location} if location else {}


def _zip(name, body=b"#!bin"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, body)
    return buf.getvalue()


class _S:
    """Fake session serving one ProjectDiscovery release the way github.com does (no api.github.com)."""
    def __init__(self, key, ver, sums_name, plat):
        self.zname = f"{key}_{ver}_{plat}.zip"
        self.data = _zip(_exe(key))   # the zip holds key.exe on Windows, key elsewhere (as real PD zips do)
        self.key, self.ver, self.sums_name = key, ver, sums_name
        self.urls = []

    def head(self, url, allow_redirects=True, timeout=0):
        self.urls.append(url)
        return _R(302, location=f"https://github.com/projectdiscovery/{self.key}/releases/tag/v{self.ver}")

    def get(self, url, timeout=0):
        self.urls.append(url)
        if url.endswith("/" + self.sums_name):
            return _R(text=f"{hashlib.sha256(self.data).hexdigest()}  {self.zname}\n")
        if url.endswith("/" + self.zname):
            return _R(content=self.data)
        return _R(404)


def _run(monkeypatch, tmp_path, sums_name):
    monkeypatch.setattr(pdupdate, "_installed_version", lambda k: (1, 0, 0))
    plat = pdupdate._platform_tag()
    s = _S("naabu", "2.8.0", sums_name.format(k="naabu", v="2.8.0"), plat)
    (tmp_path / "pdtools").mkdir()
    n = pdupdate._update_one(s, "naabu", plat, tmp_path, lambda *a: None)
    return n, s


def test_updates_without_the_github_api(monkeypatch, tmp_path):
    n, s = _run(monkeypatch, tmp_path, "{k}_{v}_checksums.txt")
    assert n == 1
    assert not any("api.github.com" in u for u in s.urls)
    assert (tmp_path / "pdtools").iterdir()


def test_understands_other_checksum_file_names(monkeypatch, tmp_path):
    for pattern in ("{k}-checksums.txt", "{k}-{v}-checksums.txt"):
        d = tmp_path / pattern.replace("{", "").replace("}", "")
        d.mkdir()
        n, _ = _run(monkeypatch, d, pattern)
        assert n == 1, pattern


def test_never_installs_without_a_checksum(monkeypatch, tmp_path):
    n, _ = _run(monkeypatch, tmp_path, "unknown-name.txt")
    assert n == 0


def test_unreachable_check_is_retried_soon(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise ConnectionError("offline")
    monkeypatch.setattr(pdupdate, "_update_one", boom)
    monkeypatch.setattr(pdupdate, "_update_templates", lambda *a: False)
    assert pdupdate.check_and_update(tmp_path) == 0
    assert not (tmp_path / ".last-check").exists()             # not marked as checked -> tried again next hour
    assert not (tmp_path / ".last-templates-check").exists()


def test_templates_refresh_more_often_than_tools(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(pdupdate, "_update_one", lambda *a: calls.append("tool") or 0)
    monkeypatch.setattr(pdupdate, "_update_templates", lambda *a: calls.append("tpl") or True)
    pdupdate.check_and_update(tmp_path)
    assert "tool" in calls and "tpl" in calls
    calls.clear()
    seven_h = time.time() - 7 * 3600                            # 7 h later: templates due again, tools not
    for f in (".last-check", ".last-templates-check"):
        os.utime(tmp_path / f, (seven_h, seven_h))
    os.utime(tmp_path / ".last-check", (time.time(), time.time()))
    pdupdate.check_and_update(tmp_path)
    assert calls == ["tpl"]


def test_force_tools_checks_even_when_not_due(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(pdupdate, "_update_one", lambda *a: calls.append("tool") or 0)
    monkeypatch.setattr(pdupdate, "_update_templates", lambda *a: calls.append("tpl") or True)
    pdupdate.check_and_update(tmp_path)                 # first run: marks both stamps as just-checked
    assert "tool" in calls
    calls.clear()
    pdupdate.check_and_update(tmp_path)                 # immediately again: nothing due -> no tool check
    assert "tool" not in calls
    calls.clear()
    pdupdate.check_and_update(tmp_path, force_tools=True)  # per-launch force: re-check tools despite fresh stamp
    assert "tool" in calls                             # tools re-checked
    assert "tpl" not in calls                           # the heavier templates refresh is NOT forced


def test_subdomain_tools_use_the_main_domain():
    sf, dnsx = pdtools.TOOLS_BY_KEY["subfinder"], pdtools.TOOLS_BY_KEY["dnsx"]
    assert pdtools.target_for(sf, "https://www.example.com/login?x=1") == "example.com"
    assert pdtools.target_for(sf, "www.example.co.uk") == "example.co.uk"
    assert pdtools.target_for(sf, "https://app.example.com/") == "app.example.com"   # a real subdomain is kept
    assert pdtools.target_for(dnsx, "https://www.example.com") == "www.example.com"  # host tools keep www
