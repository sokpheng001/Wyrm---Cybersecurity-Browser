#------------------------------------------------------------------------------
# Wyrm — tests/test_passwords.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Saved-login vault: phishing-resistant exact-origin matching + encrypted-at-rest round trip."""
from wyrm import passwords
from wyrm.passwords import PasswordVault, normalize_origin


def test_origin_normalisation_drops_default_ports_and_path():
    assert normalize_origin("https://Bank.Example.com/login?x=1") == "https://bank.example.com"
    assert normalize_origin("https://bank.example.com:443/") == "https://bank.example.com"
    assert normalize_origin("http://host:8080/a") == "http://host:8080"
    assert normalize_origin("http://bank.example.com") == "http://bank.example.com"


def test_non_web_urls_have_no_origin():
    for u in ("file:///etc/passwd", "data:text/html,x", "about:blank", "ftp://h/f", "javascript:1", ""):
        assert normalize_origin(u) is None


def test_autofill_is_exact_origin_only():
    v = PasswordVault()
    assert v.add("https://bank.example.com/login", "alice", "s3cret")
    # exact origin -> offered
    assert [c["username"] for c in v.matches_for("https://bank.example.com/account")] == ["alice"]
    # scheme downgrade, sibling host, suffix host, other host -> never offered
    assert v.matches_for("http://bank.example.com/login") == []       # https cred not on http
    assert v.matches_for("https://bank.example.com.evil.com/") == []  # suffix attack
    assert v.matches_for("https://evil.com/") == []
    assert v.matches_for("https://sub.bank.example.com/") == []       # different host


def test_add_updates_existing_username_and_dedups():
    v = PasswordVault()
    assert v.add("https://x.test", "u", "p1", now=1)
    assert v.add("https://x.test", "u", "p1", now=2) is False         # identical -> no-op
    assert v.add("https://x.test", "u", "p2", now=3)                  # new password -> update in place
    rows = v.matches_for("https://x.test")
    assert len(rows) == 1 and rows[0]["password"] == "p2"
    assert v.add("https://x.test", "other", "pp", now=4)              # different user -> second entry
    assert v.count() == 2


def test_matches_newest_first_and_returns_copies():
    v = PasswordVault()
    v.add("https://x.test", "old", "a", now=1)
    v.add("https://x.test", "new", "b", now=5)
    rows = v.matches_for("https://x.test")
    assert [r["username"] for r in rows] == ["new", "old"]
    rows[0]["password"] = "MUTATED"                                   # editing the result must not touch the vault
    assert v.matches_for("https://x.test")[0]["password"] == "b"


def test_remove_one_and_all():
    v = PasswordVault()
    v.add("https://x.test", "a", "1"); v.add("https://x.test", "b", "2")
    assert v.remove("https://x.test", "a")
    assert [r["username"] for r in v.matches_for("https://x.test")] == ["b"]
    assert v.remove("https://x.test")                                 # remove the whole origin
    assert v.matches_for("https://x.test") == []
    assert v.remove("https://x.test", "a") is False                   # nothing left


def test_sites_withholds_passwords():
    v = PasswordVault()
    v.add("https://b.test", "u2", "p")
    v.add("https://a.test", "u1", "p")
    rows = v.sites()
    assert [(r["origin"], r["username"]) for r in rows] == [("https://a.test", "u1"), ("https://b.test", "u2")]
    assert all("password" not in r for r in rows)


def test_encrypted_round_trip_and_tamper_resistance():
    v = PasswordVault()
    v.add("https://x.test", "alice", "hunter2")
    key = passwords.new_key()
    blob = passwords.encrypt_vault(v, key)
    assert b"hunter2" not in blob and b"alice" not in blob           # plaintext is not in the ciphertext
    back = passwords.decrypt_vault(blob, key)
    assert back.matches_for("https://x.test")[0]["password"] == "hunter2"
    # wrong key or tampered blob -> empty vault, never a crash or partial plaintext
    assert passwords.decrypt_vault(blob, passwords.new_key()).count() == 0
    assert passwords.decrypt_vault(blob[:-3] + b"xyz", key).count() == 0
    assert passwords.decrypt_vault(b"", key).count() == 0


def test_get_or_create_key_uses_and_persists_keyring():
    store = {}
    k1 = passwords.get_or_create_key(lambda: store.get("k"), lambda v: store.__setitem__("k", v))
    assert k1 and store.get("k")                                     # created and persisted
    k2 = passwords.get_or_create_key(lambda: store.get("k"), lambda v: store.__setitem__("k", v))
    assert k1 == k2                                                  # reused, not regenerated
    # no keyring backend (set raises) -> None, so the caller keeps the vault in memory only
    def boom(_v):
        raise RuntimeError("no backend")
    assert passwords.get_or_create_key(lambda: None, boom) is None
