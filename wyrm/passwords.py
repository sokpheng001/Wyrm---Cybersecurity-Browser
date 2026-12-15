#------------------------------------------------------------------------------
# Wyrm — wyrm/passwords.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Saved logins: a small, encrypted password vault with phishing-resistant autofill — the save/fill behaviour of a
general browser, built to the standard a security browser should hold itself to.

Design (security first):

* **Keyed by exact origin** — ``scheme://host[:port]`` with default ports normalised away. A saved credential is
  offered ONLY on the exact same origin it was saved for. ``https://bank.example`` never fills on
  ``http://bank.example`` (downgrade), on ``https://bank.example.evil.com`` (suffix), or on any other host — so a
  look-alike / MITM page can't harvest a saved password. This is stricter than Chrome's registrable-domain match,
  on purpose.
* **Encrypted at rest** — the vault is serialised to JSON and encrypted with Fernet (AES-128-CBC + HMAC). The key
  is a random 32 bytes kept in the OS keyring (Keychain / Credential Manager / Secret Service), never on disk beside
  the data. With no keyring backend the vault stays in memory only and is never written in the clear.
* **Separable** — the vault logic (:class:`PasswordVault`) is pure and unit-tested with no Qt, keyring or disk; the
  crypto/persistence helpers take injected key/IO so they test without a real keyring.

This module is storage + matching only. Capturing a submitted login, prompting "Save password?", and filling the
fields on the page are wired by the browser layer on top of this.
"""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}
KEYRING_ACCOUNT = "password_vault_key"   # under secretstore.SERVICE ("Wyrm")


def normalize_origin(url: str) -> str | None:
    """``scheme://host[:port]`` for an http/https URL, default port dropped and host lower-cased — or ``None`` when
    the URL has no usable web origin (other scheme, no host). This exact string is the vault key, so two URLs share
    saved logins only when their scheme, host AND non-default port all match."""
    try:
        parts = urlsplit(url.strip())
    except (ValueError, AttributeError):
        return None
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    port = parts.port
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


class PasswordVault:
    """In-memory map of origin -> list of ``{"username", "password", "updated"}`` credentials. Pure logic; call
    :func:`save` to persist. Not thread-safe — drive it from one (the UI) thread."""

    def __init__(self, entries: dict | None = None):
        self._d: dict[str, list[dict]] = {}
        for origin, creds in (entries or {}).items():
            clean = [c for c in creds if isinstance(c, dict) and c.get("username") is not None
                     and c.get("password") is not None]
            if clean:
                self._d[origin] = clean

    # ---- mutate -------------------------------------------------------------
    def add(self, url: str, username: str, password: str, *, now: float | None = None) -> bool:
        """Save (or update) a credential for ``url``'s origin. Returns False when the URL has no web origin or the
        exact username+password is already stored (nothing to do). A new password for an existing username updates
        that entry in place rather than adding a duplicate."""
        origin = normalize_origin(url)
        if origin is None or username is None or password is None or password == "":
            return False
        creds = self._d.setdefault(origin, [])
        for c in creds:
            if c["username"] == username:
                if c["password"] == password:
                    return False                      # identical — don't churn the file
                c["password"] = password
                c["updated"] = now if now is not None else time.time()
                return True
        creds.append({"username": username, "password": password,
                      "updated": now if now is not None else time.time()})
        return True

    def remove(self, origin: str, username: str | None = None) -> bool:
        """Delete one username at ``origin`` (or every credential there when ``username`` is None). True if anything
        was removed."""
        if origin not in self._d:
            return False
        if username is None:
            del self._d[origin]
            return True
        before = len(self._d[origin])
        self._d[origin] = [c for c in self._d[origin] if c["username"] != username]
        if not self._d[origin]:
            del self._d[origin]
        return len(self._d.get(origin, [])) < before

    # ---- query --------------------------------------------------------------
    def matches_for(self, url: str) -> list[dict]:
        """Credentials to offer for autofill on ``url`` — ONLY those saved for the exact same origin. Newest first.
        Returns copies, so a caller can't mutate the vault by editing the result."""
        origin = normalize_origin(url)
        if origin is None:
            return []
        creds = sorted(self._d.get(origin, []), key=lambda c: c.get("updated", 0), reverse=True)
        return [dict(c) for c in creds]

    def sites(self) -> list[dict]:
        """One row per saved credential for the manager UI: ``{origin, username, updated}`` (password withheld),
        sorted by origin then username."""
        rows = [{"origin": o, "username": c["username"], "updated": c.get("updated", 0)}
                for o, creds in self._d.items() for c in creds]
        rows.sort(key=lambda r: (r["origin"], r["username"]))
        return rows

    def count(self) -> int:
        return sum(len(v) for v in self._d.values())

    # ---- serialise ----------------------------------------------------------
    def to_dict(self) -> dict:
        return {o: [dict(c) for c in creds] for o, creds in self._d.items()}

    @classmethod
    def from_dict(cls, d: dict) -> "PasswordVault":
        return cls(d)


# --------------------------------------------------------------------- crypto / persistence
def _fernet(key: bytes):
    from cryptography.fernet import Fernet
    return Fernet(key)


def new_key() -> bytes:
    """A fresh Fernet key (urlsafe-base64 of 32 random bytes)."""
    from cryptography.fernet import Fernet
    return Fernet.generate_key()


def encrypt_vault(vault: PasswordVault, key: bytes) -> bytes:
    """Serialise and encrypt the vault to an opaque blob (Fernet: authenticated, so tampering is detected)."""
    raw = json.dumps(vault.to_dict(), separators=(",", ":")).encode("utf-8")
    return _fernet(key).encrypt(raw)


def decrypt_vault(blob: bytes, key: bytes) -> PasswordVault:
    """Inverse of :func:`encrypt_vault`. A wrong key or tampered/garbage blob yields an EMPTY vault, never a crash
    (a corrupt file must not wedge the browser or leak a partial plaintext)."""
    if not blob:
        return PasswordVault()
    try:
        raw = _fernet(key).decrypt(blob)
        return PasswordVault.from_dict(json.loads(raw.decode("utf-8")))
    except Exception:  # noqa: BLE001 — InvalidToken, bad JSON, etc.
        return PasswordVault()


def get_or_create_key(keyring_get, keyring_set) -> bytes | None:
    """Fetch the vault key from the keyring (``keyring_get() -> str|None``), creating and storing one on first use
    (``keyring_set(str)``). Returns the key bytes, or None when no secure store is available (callers then keep the
    vault in memory only — never written in the clear)."""
    try:
        existing = keyring_get()
    except Exception:  # noqa: BLE001
        existing = None
    if existing:
        return existing.encode("ascii") if isinstance(existing, str) else existing
    key = new_key()
    try:
        keyring_set(key.decode("ascii"))
    except Exception:  # noqa: BLE001
        return None     # couldn't persist the key -> no safe at-rest storage
    return key
