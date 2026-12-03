#------------------------------------------------------------------------------
# Wyrm — tests/test_mitm_inflate.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""The proxy's response inflate() decompresses normal bodies but caps decompression-bomb output."""
import gzip
import zlib

from wyrm.security import mitm


def test_inflate_gzip_and_deflate_roundtrip():
    payload = b"hello wyrm proxy" * 100
    assert mitm.inflate([("Content-Encoding", "gzip")], gzip.compress(payload)) == payload
    assert mitm.inflate([("content-encoding", "deflate")], zlib.compress(payload)) == payload
    # uncompressed body is returned unchanged
    assert mitm.inflate([("Content-Type", "text/html")], b"<html>") == b"<html>"


def test_inflate_refuses_decompression_bomb():
    # ~150 MB of zeros → a few KB gzip; over the 100 MiB cap, so inflate() must NOT expand it and instead
    # returns the original (still-compressed) body rather than exhausting memory.
    bomb = gzip.compress(b"\x00" * (150 * 1024 * 1024))
    out = mitm.inflate([("Content-Encoding", "gzip")], bomb)
    assert out == bomb                    # fell back to the compressed body, not the 150 MB expansion
    assert len(out) < 1_000_000


def test_decode_body_truncates_display():
    payload = b"A" * 500000
    text = mitm.decode_body([("Content-Encoding", "gzip")], gzip.compress(payload))
    assert len(text) <= 200000            # display is bounded
