#------------------------------------------------------------------------------
# Wyrm — tests/test_update_hygiene.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Windows update hygiene + performance: installers are cached in a dedicated per-user folder (not %TEMP%, a
Defender/SmartScreen trigger), an already-verified download is reused instead of re-fetched, interrupted downloads
resume via HTTP Range, and the mark-of-the-web is cleared only AFTER the checksum verifies (integrity-gated unblock,
not evasion)."""
import hashlib
import tempfile
from pathlib import Path

import pytest

from wyrm import updater

GH = "https://github.com/o/r/releases/download/v0.6.15"


# ---- cache dir: a stable per-user folder, deliberately not the system temp dir --------------------------------

def test_cache_dir_prefers_app_folder_not_temp(monkeypatch, tmp_path):
    monkeypatch.setattr(updater.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    d = updater.update_cache_dir()
    assert d == tmp_path / "Wyrm" / "Updates"
    assert d.is_dir()
    assert Path(tempfile.gettempdir()) not in d.parents   # NOT run out of %TEMP%


def test_cache_dir_linux_uses_xdg_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(updater.sys, "platform", "linux")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert updater.update_cache_dir() == tmp_path / "Wyrm" / "Updates"


def test_cache_dir_falls_back_to_temp_when_unwritable(monkeypatch, tmp_path):
    monkeypatch.setattr(updater.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    def boom(*a, **k):
        raise OSError("read-only")
    monkeypatch.setattr(updater.Path, "mkdir", boom)
    assert updater.update_cache_dir() == Path(tempfile.gettempdir())


# ---- pruning stale installers --------------------------------------------------------------------------------

def test_prune_keeps_current_and_removes_stale(tmp_path):
    (tmp_path / "Wyrm-Setup-0.6.15.exe").write_bytes(b"current")
    (tmp_path / "Wyrm-Setup-0.6.14.exe").write_bytes(b"old")
    (tmp_path / "Wyrm-Setup-0.6.15.exe.part").write_bytes(b"half")
    (tmp_path / "Wyrm-linux.tar.gz").write_bytes(b"linux")
    (tmp_path / "notes.txt").write_bytes(b"not an installer")
    updater.prune_update_cache(tmp_path, keep="Wyrm-Setup-0.6.15.exe")
    assert (tmp_path / "Wyrm-Setup-0.6.15.exe").exists()      # the one we're about to use
    assert (tmp_path / "notes.txt").exists()                 # non-installer files are left alone
    assert not (tmp_path / "Wyrm-Setup-0.6.14.exe").exists()  # stale build pruned
    assert not (tmp_path / "Wyrm-Setup-0.6.15.exe.part").exists()
    assert not (tmp_path / "Wyrm-linux.tar.gz").exists()


def test_prune_missing_dir_is_safe(tmp_path):
    updater.prune_update_cache(tmp_path / "nope", keep="x")   # must not raise


# ---- reuse an already-downloaded, verified installer (performance) --------------------------------------------

def test_reuses_already_verified_download(monkeypatch, tmp_path):
    body = b"installer build 424"
    dest = tmp_path / "Wyrm-Setup.exe"
    dest.write_bytes(body)
    info = {"asset_url": f"{GH}/Wyrm-Setup.exe", "asset_sha256": hashlib.sha256(body).hexdigest()}
    called = []
    monkeypatch.setattr(updater, "download", lambda *a, **k: called.append(1))
    got = updater.download_verified(info, dest, refresh=lambda: info)
    assert got is info
    assert called == []                       # the matching on-disk file is reused — no re-download


def test_sha256_matches_is_nondestructive(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"xyz")
    good = hashlib.sha256(b"xyz").hexdigest()
    assert updater.sha256_matches(f, good) is True
    assert updater.sha256_matches(f, "0" * 64) is False
    assert f.exists()                         # unlike verify_sha256, a mismatch is NOT deleted
    assert updater.sha256_matches(tmp_path / "missing", good) is False
    assert updater.sha256_matches(f, None) is False


# ---- resumable download --------------------------------------------------------------------------------------

class _Resp:
    def __init__(self, data, status):
        self._d, self.status_code, self.headers = data, status, {"content-length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def raise_for_status(self):
        pass

    def iter_content(self, n):
        for i in range(0, len(self._d), n):
            yield self._d[i:i + n]


def _fake_session(seen, body):
    class _Sess:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None, **k):
            rng = (headers or {}).get("Range")
            seen["range"] = rng
            start = int(rng.split("=")[1].split("-")[0]) if rng else 0
            return _Resp(body[start:], 206 if start else 200)
    return lambda: _Sess()


def test_download_resumes_with_range_and_renames_atomically(monkeypatch, tmp_path):
    body = b"0123456789" * 1000
    dest = tmp_path / "a.exe"
    part = tmp_path / "a.exe.part"
    part.write_bytes(body[:4000])             # an earlier interrupted attempt
    seen = {}
    monkeypatch.setattr(updater.requests, "Session", _fake_session(seen, body))
    out = updater.download(f"{GH}/a.exe", dest)
    assert seen["range"] == "bytes=4000-"     # resumed, not restarted
    assert out == dest
    assert dest.read_bytes() == body          # bytes correctly stitched together
    assert not part.exists()                  # .part renamed into place only when complete


def test_download_fresh_has_no_range_header(monkeypatch, tmp_path):
    body = b"full body"
    seen = {}
    monkeypatch.setattr(updater.requests, "Session", _fake_session(seen, body))
    updater.download(f"{GH}/a.exe", tmp_path / "a.exe")
    assert seen["range"] is None              # nothing partial on disk → a normal full download


def test_download_rejects_non_github_host(tmp_path):
    with pytest.raises(ValueError, match="non-GitHub host"):
        updater.download("https://evil.example/a.exe", tmp_path / "a.exe")


# ---- asset-name hardening: a crafted release name can't steer the writer out of its cache ---------------------

@pytest.mark.parametrize("raw,expected", [
    ("Wyrm-Setup-0.6.15.exe", "Wyrm-Setup-0.6.15.exe"),
    ("../../evil.exe", "evil.exe"),                       # no parent-dir traversal
    (r"..\..\windows\system32\evil.exe", "evil.exe"),    # backslash traversal too
    ("/etc/cron.d/x", "x"),                               # absolute path stripped to basename
    ("Wyrm.exe:Zone.Identifier", "Wyrm.exe"),            # NTFS alternate-data-stream suffix dropped
    ("C:evil.exe", "C"),                                  # truncated at the colon — drive-relative path defused
    ("weird name!$.exe", "weird_name__.exe"),            # conservative allowlist
    ("", "wyrm-update.bin"),                              # empty → default
    (None, "wyrm-update.bin"),                            # missing → default
    ("..", "wyrm-update.bin"),                            # bare dotted name → default
])
def test_safe_asset_name_blocks_traversal_and_ads(raw, expected):
    out = updater.safe_asset_name(raw)
    assert out == expected
    assert "/" not in out and "\\" not in out and ":" not in out
    assert out not in ("", ".", "..")


# ---- mark-of-the-web: integrity-gated, Windows-only ----------------------------------------------------------

def test_clear_motw_is_noop_off_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(updater.sys, "platform", "darwin")
    f = tmp_path / "x.dmg"
    f.write_bytes(b"x")
    updater.clear_mark_of_the_web(f)          # must not raise and must not touch the file
    assert f.exists()


def test_clear_motw_swallows_missing_stream(monkeypatch, tmp_path):
    monkeypatch.setattr(updater.sys, "platform", "win32")
    f = tmp_path / "x.exe"
    f.write_bytes(b"x")
    updater.clear_mark_of_the_web(f)          # no Zone.Identifier here → quietly does nothing
    assert f.exists()
