#------------------------------------------------------------------------------
# Wyrm — tests/test_update_checksum_race.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Every build is published at the same download address, so a newer build released between "found an update"
and "downloaded it" used to fail with a false checksum mismatch. The updater now refreshes the release info right
before downloading and retries once if the release changed — while a real mismatch is still refused."""
import hashlib

import pytest

from wyrm import updater

URL = "https://github.com/o/r/releases/download/v0.5.0/Wyrm-macos-arm64.dmg"


def _info(body: bytes):
    return {"asset_url": URL, "asset_sha256": hashlib.sha256(body).hexdigest()}


def _server(monkeypatch, served):
    """download() writes whatever the 'server' currently serves at URL."""
    calls = []

    def fake_download(url, dest, proxies=None, verify=True, progress=None):
        calls.append(url)
        dest.write_bytes(served[0])
        return dest
    monkeypatch.setattr(updater, "download", fake_download)
    return calls


def test_stale_info_refreshes_before_download(monkeypatch, tmp_path):
    served = [b"build 358"]
    calls = _server(monkeypatch, served)
    got = updater.download_verified(_info(b"build 356"), tmp_path / "u.dmg",
                                    refresh=lambda: _info(served[0]))
    assert got["asset_sha256"] == hashlib.sha256(b"build 358").hexdigest()
    assert len(calls) == 1
    assert (tmp_path / "u.dmg").read_bytes() == b"build 358"


def test_new_build_published_mid_download_retries(monkeypatch, tmp_path):
    served = [b"build 358"]
    calls = []
    seen = [0]

    def fake_download(url, dest, proxies=None, verify=True, progress=None):
        calls.append(url)
        dest.write_bytes(served[0])
        return dest
    monkeypatch.setattr(updater, "download", fake_download)

    def refresh():
        seen[0] += 1
        return _info(b"build 358") if seen[0] == 1 else _info(b"build 359")
    # we refresh to build 358's checksum, but by the time the download starts build 359 is being served:
    served[0] = b"build 359"
    got = updater.download_verified(_info(b"build 357"), tmp_path / "u.dmg", refresh=refresh)
    assert got["asset_sha256"] == hashlib.sha256(b"build 359").hexdigest()
    assert len(calls) == 2


def test_real_mismatch_is_still_refused(monkeypatch, tmp_path):
    served = [b"tampered"]
    calls = _server(monkeypatch, served)
    good = _info(b"genuine build 358")
    with pytest.raises(updater.ChecksumMismatch, match="checksum mismatch"):
        updater.download_verified(good, tmp_path / "u.dmg", refresh=lambda: good)
    assert len(calls) == 1                       # same release: no pointless retry
    assert not (tmp_path / "u.dmg").exists()     # the bad file is deleted


def test_refresh_failure_keeps_original_info(monkeypatch, tmp_path):
    served = [b"build 358"]
    _server(monkeypatch, served)

    def offline():
        raise OSError("offline")
    got = updater.download_verified(_info(b"build 358"), tmp_path / "u.dmg", refresh=offline)
    assert got["asset_sha256"] == hashlib.sha256(b"build 358").hexdigest()
