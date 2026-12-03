#------------------------------------------------------------------------------
# Wyrm — tests/test_hash.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Hash tool: multi-algorithm digests, HMAC, and the weak-password hint."""
import hashlib
import hmac

from wyrm.security import payloads as p
from wyrm.security import tools as t

WORDS = p.LISTS["Common passwords"] + p.LISTS["Common usernames"]


def test_compute_hashes_covers_algorithms_and_crc():
    h = t.compute_hashes("abc")
    assert h["md5"] == hashlib.md5(b"abc").hexdigest()
    assert h["sha256"] == hashlib.sha256(b"abc").hexdigest()
    for n in ("sha224", "sha384", "sha512", "sha3_256", "blake2b"):
        assert n in h
    assert h["crc32"] == "352441c2"      # known CRC-32 of "abc"


def test_hmac_matches_stdlib_and_empty_key_noop():
    hm = t.hmac_hashes("data", "key")
    assert hm["hmac-sha256"] == hmac.new(b"key", b"data", "sha256").hexdigest()
    assert t.hmac_hashes("data", "") == {}


def test_identify_hash_recognizes_common_formats():
    cases = {
        "$P$Bkl1jQ2mX9pZ0abcdefghijklmnopqr": "phpass",
        "$H$9abcdefghijklmnopqrstuvwxyz0123": "phpass",
        "pbkdf2:sha256:600000$salt$deadbeef": "Werkzeug",
        "$apr1$abcdefgh$ijklmnopqrstuvwxyz01": "Apache apr1",
        "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19": "MySQL 4.1+",
        "{SSHA}abcdefghijklmnopqrstuvwxyz0123456789": "LDAP",
        "$2y$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV": "bcrypt",
    }
    for h, expect in cases.items():
        got = " ".join(t.identify_hash(h))
        assert expect.lower() in got.lower(), f"{h!r} -> {got!r}"


def test_identify_hash_recognizes_more_formats():
    cases = {
        "$6$abcsalt$0123456789abcdefghij": "SHA-512 crypt",
        "$5$abcsalt$0123456789abcdefghij": "SHA-256 crypt",
        "$8$mnbvcxz$aQ3bR7kLpZ9wE2tY6uI0oP": "Cisco IOS type 8",
        "$9$mnbvcxz$aQ3bR7kLpZ9wE2tY6uI0oP": "Cisco IOS type 9",
        "pbkdf2_sha1$260000$salt$deadbeefdeadbeef=": "Django PBKDF2-SHA1",
        "bcrypt_sha256$$2b$12$abcdefghijklmnopqrstuv": "Django bcrypt-SHA256",
    }
    for h, expect in cases.items():
        got = " ".join(t.identify_hash(h))
        assert expect.lower() in got.lower(), f"{h!r} -> {got!r}"


def test_identify_hash_plain_hex_still_works():
    assert "MD5" in t.identify_hash("d41d8cd98f00b204e9800998ecf8427e")   # 32 hex
    assert "SHA-256" in t.identify_hash("e3b0c44298fc1c149afbf4c8996fb924" * 2)  # 64 hex


def test_crack_hint_flags_common_passwords():
    assert t.crack_hint(hashlib.md5(b"password").hexdigest(), WORDS) == ("password", "md5")
    assert t.crack_hint(hashlib.sha1(b"admin").hexdigest(), WORDS) == ("admin", "sha1")
    assert t.crack_hint(hashlib.sha256(b"root").hexdigest(), WORDS) == ("root", "sha256")


def test_crack_hint_returns_none_for_unknown_or_nonhex():
    assert t.crack_hint(hashlib.md5(b"not-in-any-list-xyz").hexdigest(), WORDS) is None
    assert t.crack_hint("deadbeef", WORDS) is None       # not a known digest length
    assert t.crack_hint("zz" * 16, WORDS) is None        # right length, not hex
