#------------------------------------------------------------------------------
# Wyrm — wyrm/security/tools.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Tester's toolbox: encoders/decoders, JWT inspector, hash identify/compute, HTTP repeater."""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import time
import zlib
from datetime import datetime, timezone
from urllib.parse import quote, unquote

import requests


def _b64d(s: str) -> str:
    return _as_text(_b64_bytes(s))


def _b64_bytes(s: str) -> bytes:
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_"))


def _is_text(raw: bytes) -> bool:
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _as_text(raw: bytes) -> str:
    """Decompressed/binary output as UTF-8 text, falling back to a hex dump so the box never shows mojibake."""
    return raw.decode("utf-8") if _is_text(raw) else "hex: " + raw.hex()


# Decompression-bomb guard: a few KB of gzip/deflate can expand to many GB and exhaust memory. Cap the output and
# refuse anything larger — the Decoder also runs this on attacker-supplied data (and smart_decode auto-applies it).
_MAX_DECOMPRESS = 64 * 1024 * 1024   # 64 MiB


def _bounded_decompress(raw: bytes, wbits: int) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(raw, _MAX_DECOMPRESS)
    if d.unconsumed_tail:            # input left over once the cap was hit → output would exceed the limit
        raise ValueError("decompressed output exceeds 64 MiB (possible decompression bomb)")
    out += d.flush()
    if len(out) > _MAX_DECOMPRESS:
        raise ValueError("decompressed output exceeds 64 MiB (possible decompression bomb)")
    return out


def _gunzip(s: str) -> str:
    return _as_text(_bounded_decompress(_b64_bytes(s), 16 + zlib.MAX_WBITS))   # gzip header


def _inflate(s: str) -> str:
    raw = _b64_bytes(s)
    try:
        return _as_text(_bounded_decompress(raw, zlib.MAX_WBITS))          # zlib/deflate with header
    except zlib.error:
        return _as_text(_bounded_decompress(raw, -zlib.MAX_WBITS))         # raw deflate (no header)


def _url_parse(s: str) -> str:
    """Break a URL into its parts, one per line, with query parameters split out — handy for inspecting a long
    URL with many (often encoded) parameters."""
    from urllib.parse import parse_qsl, urlsplit
    u = urlsplit(s.strip())
    lines = [f"scheme:   {u.scheme}", f"host:     {u.hostname or ''}"]
    if u.port:
        lines.append(f"port:     {u.port}")
    if u.username:
        lines.append(f"user:     {u.username}")
    if u.password:
        lines.append(f"password: {u.password}")
    lines.append(f"path:     {u.path or '/'}")
    q = parse_qsl(u.query, keep_blank_values=True)
    if q:
        lines.append(f"query ({len(q)} param{'s' if len(q) != 1 else ''}):")
        lines += [f"    {k} = {v}" for k, v in q]
    if u.fragment:
        lines.append(f"fragment: {u.fragment}")
    return "\n".join(lines)


def _json_pretty(s: str) -> str:
    return json.dumps(json.loads(s), indent=2, ensure_ascii=False)


def _json_min(s: str) -> str:
    return json.dumps(json.loads(s), separators=(",", ":"), ensure_ascii=False)


def _jwt_decode(s: str) -> str:
    d = decode_jwt(s)
    out = {"header": d["header"], "payload": d["payload"], "signature_present": d["signature_present"]}
    return json.dumps(out, indent=2, ensure_ascii=False) + ("\n\n" + "\n".join(d["notes"]) if d["notes"] else "")


def jwt_forge_none(token: str) -> str:
    """Offensive helper: re-issue a JWT with alg:none and an empty signature, keeping the original payload — to
    test whether a server accepts unsigned tokens (JWT 'none' auth bypass). Returns header.payload. (trailing dot)."""
    parts = token.strip().split(".")
    if len(parts) < 2:
        return "[error] not a JWT (need at least header.payload)"
    try:
        pad = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(pad))
    except ValueError:  # includes binascii.Error, UnicodeDecodeError
        return "[error] payload is not valid base64url JSON"
    h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{h}.{p}."


def _b32_decode(s: str) -> str:
    t = re.sub(r"\s+", "", s).upper()
    t += "=" * (-len(t) % 8)             # base32 is padded to a multiple of 8 chars
    return _as_text(base64.b32decode(t))


# Base58 (Bitcoin alphabet) — common in crypto addresses, IPFS CIDs and some tokens. No stdlib codec, so do it here.
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def _b58_encode(s: str) -> str:
    raw = s.encode()
    n = int.from_bytes(raw, "big") if raw else 0
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = _B58_ALPHABET[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))     # each leading zero byte → a '1'
    return "1" * pad + out


def _b58_decode(s: str) -> str:
    t = re.sub(r"\s+", "", s)
    if not t:
        return ""
    n = 0
    for ch in t:
        if ch not in _B58_INDEX:
            raise ValueError(f"invalid base58 character: {ch!r}")
        n = n * 58 + _B58_INDEX[ch]
    pad = len(t) - len(t.lstrip("1"))             # each leading '1' → a zero byte
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return _as_text(b"\x00" * pad + body)


def _a85_encode(s: str) -> str:
    return base64.a85encode(s.encode()).decode("ascii")


def _a85_decode(s: str) -> str:
    # Ascii85 (Adobe/PostScript/PDF streams); strip whitespace and optional <~ ~> framing first
    t = re.sub(r"\s+", "", s)
    if t.startswith("<~") and t.endswith("~>"):
        t = t[2:-2]
    return _as_text(base64.a85decode(t))


def _b85_encode(s: str) -> str:
    return base64.b85encode(s.encode()).decode("ascii")


def _b85_decode(s: str) -> str:
    # Base85 / RFC1924 (git binary diffs, ZeroMQ Z85-adjacent)
    return _as_text(base64.b85decode(re.sub(r"\s+", "", s)))


def _idn_decode(s: str) -> str:
    """Decode a Punycode/IDNA hostname (xn--… labels) back to Unicode — to reveal homograph/look-alike phishing
    domains (e.g. xn--pple-43d.com → 'аpple.com' with a Cyrillic 'а')."""
    out = []
    for label in s.strip().split("."):
        if label.lower().startswith("xn--"):
            try:
                out.append(label[4:].encode("ascii").decode("punycode"))
            except ValueError:  # includes UnicodeError, binascii.Error
                out.append(label)
        else:
            out.append(label)
    return ".".join(out)


def _idn_encode(s: str) -> str:
    """Encode a Unicode hostname to its Punycode/IDNA (xn--…) ASCII form, label by label."""
    out = []
    for label in s.strip().split("."):
        if not label or label.isascii():
            out.append(label)
        else:
            out.append("xn--" + label.encode("punycode").decode("ascii"))
    return ".".join(out)


def _epoch_to_utc(s: str) -> str:
    """A Unix timestamp (seconds, milliseconds or microseconds, auto-detected by length) as an ISO-8601 UTC time."""
    t = s.strip()
    if not re.fullmatch(r"-?\d+(\.\d+)?", t):
        return "[error] not a numeric Unix timestamp"
    val = float(t)
    digits = len(t.lstrip("-").split(".")[0])
    if digits >= 16:
        val /= 1_000_000                 # microseconds
    elif digits >= 13:
        val /= 1000                      # milliseconds
    try:
        dt = datetime.fromtimestamp(val, timezone.utc)
    except (ValueError, OverflowError, OSError):
        return "[error] timestamp out of range"
    return dt.isoformat().replace("+00:00", "Z")


TRANSFORMS = {
    "Base64 encode": lambda s: base64.b64encode(s.encode()).decode(),
    "Base64 decode": _b64d,
    "Base64 URL-safe encode": lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
    "URL encode": lambda s: quote(s, safe=""),
    "URL decode": unquote,
    "Double URL encode": lambda s: quote(quote(s, safe=""), safe=""),
    "HTML entity encode": lambda s: html.escape(s, quote=True),
    "HTML entity decode": html.unescape,
    "Hex encode": lambda s: s.encode().hex(),
    "Hex decode": lambda s: bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", s)).decode("utf-8", "replace"),
    "Base32 encode": lambda s: base64.b32encode(s.encode()).decode(),
    "Base32 decode": _b32_decode,
    "Base58 encode": _b58_encode,
    "Base58 decode": _b58_decode,
    "Ascii85 encode": _a85_encode,
    "Ascii85 decode": _a85_decode,
    "Base85 encode": _b85_encode,
    "Base85 decode": _b85_decode,
    "Unix time → UTC": _epoch_to_utc,
    "Punycode/IDN decode (xn--)": _idn_decode,
    "Punycode/IDN encode": _idn_encode,
    "Unicode escape (\\uXXXX)": lambda s: "".join(f"\\u{ord(c):04x}" for c in s),
    "Unicode unescape": lambda s: s.encode().decode("unicode_escape"),
    "JS string.fromCharCode": lambda s: "String.fromCharCode(" + ",".join(str(ord(c)) for c in s) + ")",
    "ROT13": lambda s: s.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                                                 "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")),
    "Uppercase": str.upper,
    "Lowercase": str.lower,
    "Reverse": lambda s: s[::-1],
    "URL parse (components)": _url_parse,
    "JSON pretty-print": _json_pretty,
    "JSON minify": _json_min,
    "JWT decode": _jwt_decode,
    "JWT forge alg:none": jwt_forge_none,
    "Gzip decompress (base64 in)": _gunzip,
    "Zlib/Deflate decompress (base64 in)": _inflate,
}


def transform(name: str, s: str) -> str:
    try:
        return TRANSFORMS[name](s)
    except (ValueError, zlib.error, OSError, EOFError, LookupError) as e:
        return f"[error] {e}"


def _looks_like_jwt(s: str) -> bool:
    """True only for a real JWT: header.payload[.signature] where both header and payload are base64url JSON and
    the header is a JSON object carrying alg/typ. Strict enough that 'a.b.c' or a dotted version string won't match,
    and that _jwt_decode (which json.loads both segments) can't raise on what this accepts."""
    parts = s.split(".")
    if len(parts) not in (2, 3) or not all(re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in parts[:2]):
        return False
    try:
        header, payload = json.loads(_b64d(parts[0])), json.loads(_b64d(parts[1]))
    except ValueError:  # includes binascii.Error
        return False
    return isinstance(header, dict) and ("alg" in header or "typ" in header) and isinstance(payload, (dict, list))


def smart_decode(s: str, max_steps: int = 6) -> list[tuple[str, str]]:
    """Repeatedly apply the decoder that seems to fit (JWT → URL → Base64/gzip → HTML → hex → JSON pretty-print)."""
    steps, cur = [], s.strip()
    for _ in range(max_steps):
        nxt = None
        if _looks_like_jwt(cur):
            nxt = ("JWT decode", _jwt_decode(cur))   # terminal: the decoded JSON isn't fed back in
        elif re.search(r"%[0-9a-fA-F]{2}", cur):
            nxt = ("URL decode", unquote(cur))
        elif re.fullmatch(r"(?:[A-Za-z0-9+/_\-]{4})+(?:[A-Za-z0-9+/_\-]{2,3}=?=?)?", cur) and len(cur) >= 8:
            d = _b64d(cur)
            if not d.startswith("hex:") and d.isprintable():
                nxt = ("Base64 decode", d)
            else:   # base64 of binary — is it gzip? (magic 1f 8b) decompress it; high-precision, so safe to auto-apply
                try:
                    raw = _b64_bytes(cur)
                    if raw[:2] == b"\x1f\x8b":
                        dec = _as_text(_bounded_decompress(raw, 16 + zlib.MAX_WBITS))
                        if not dec.startswith("hex:"):
                            nxt = ("Gzip decompress", dec)
                except (OSError, EOFError, zlib.error, ValueError):
                    pass
        elif re.search(r"&(#\d+|#x[0-9a-f]+|[a-z]+);", cur, re.I):
            nxt = ("HTML entity decode", html.unescape(cur))
        elif re.fullmatch(r"(?:[0-9a-fA-F]{2})+", cur) and len(cur) >= 8:
            try:
                nxt = ("Hex decode", bytes.fromhex(cur).decode("utf-8"))
            except UnicodeDecodeError:
                pass
        elif cur[:1] in "{[":   # last: valid-but-compact JSON (often the payload of a base64/url-decoded token)
            try:
                pretty = _json_pretty(cur)
                if pretty != cur:
                    nxt = ("JSON pretty-print", pretty)
            except (ValueError, TypeError):
                pass
        if not nxt or nxt[1] == cur:
            break
        steps.append(nxt)
        cur = nxt[1]
    return steps


# ------------------------------------------------------------------ JWT
def decode_jwt(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) < 2:
        raise ValueError("Not a JWT (expected header.payload.signature)")
    header = json.loads(_b64d(parts[0]))
    payload = json.loads(_b64d(parts[1]))
    notes = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        notes.append("⚠ alg is 'none': if the server accepts this token, signatures aren't checked.")
    if alg.startswith("hs"):
        notes.append("HMAC-signed: if the secret is weak it can be brute-forced offline; test against a wordlist only if in scope.")
    if "kid" in header:
        notes.append("Has 'kid' header: check it isn't used unsafely (path traversal / SQL) by the server.")
    if "jku" in header or "x5u" in header:
        notes.append("Has jku/x5u: check the server doesn't fetch keys from attacker-controlled URLs.")
    now = datetime.now(timezone.utc).timestamp()
    for k in ("iat", "nbf", "exp"):
        if isinstance(payload.get(k), (int, float)):
            payload[f"{k} (UTC)"] = datetime.fromtimestamp(payload[k], timezone.utc).isoformat()
    if isinstance(payload.get("exp"), (int, float)):
        notes.append("Token is EXPIRED." if payload["exp"] < now else
                     f"Expires in {int((payload['exp'] - now) / 60)} minutes.")
    else:
        notes.append("No 'exp' claim: token never expires.")
    return {"header": header, "payload": payload, "signature_present": len(parts) > 2 and bool(parts[2]), "notes": notes}


_JWT_HS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
# A short list of secrets that turn up constantly in tutorials, defaults and copy-pasted config. Offline only.
_COMMON_JWT_SECRETS = [
    "", "secret", "secretkey", "secret_key", "password", "changeme", "admin", "jwt", "jwtsecret", "jwt_secret",
    "token", "key", "private", "supersecret", "s3cr3t", "mysecret", "test", "qwerty", "123456", "root",
    "your-256-bit-secret", "your_jwt_secret", "my-secret", "default", "shhhh",
]


def jwt_weak_secret(token: str, words=None):
    """Offline weak-secret check for an HS256/384/512 JWT: try a built-in list of common secrets (plus any in
    `words`) against the signature and return the one that verifies, or None. Nothing is sent anywhere — use it
    only against tokens you're authorized to test. Non-HMAC (RS/ES/none) tokens return None."""
    import base64
    import hashlib
    import hmac as _hmac
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64d(parts[0]))
    except ValueError:  # includes binascii.Error
        return None
    algo = _JWT_HS.get(str(header.get("alg", "")).upper())
    if not algo:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    try:
        want = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
    except ValueError:  # includes binascii.Error
        return None
    seen = set()
    for w in _COMMON_JWT_SECRETS + list(words or []):
        if w in seen:
            continue
        seen.add(w)
        got = _hmac.new(w.encode(), signing_input, getattr(hashlib, algo)).digest()
        if _hmac.compare_digest(got, want):
            return w
    return None


# ------------------------------------------------------------------ hashes
def identify_hash(h: str) -> list[str]:
    h = h.strip()
    if re.match(r"^\$2[abxy]?\$\d{2}\$", h):
        return ["bcrypt"]
    if h.startswith("$argon2"):
        return ["Argon2"]
    if h.startswith("$6$"):
        return ["SHA-512 crypt (Linux shadow)"]
    if h.startswith("$5$"):
        return ["SHA-256 crypt"]
    if h.startswith("$1$"):
        return ["MD5 crypt"]
    if h.startswith("$8$"):
        return ["Cisco IOS type 8 (PBKDF2-SHA256)"]
    if h.startswith("$9$"):
        return ["Cisco IOS type 9 (scrypt) / Juniper $9$"]
    if h.startswith("pbkdf2_sha256$"):
        return ["Django PBKDF2-SHA256"]
    if h.startswith("pbkdf2_sha1$"):
        return ["Django PBKDF2-SHA1"]
    if h.startswith("bcrypt_sha256$"):
        return ["Django bcrypt-SHA256"]
    if re.match(r"^pbkdf2:sha(1|256|512):", h):
        return ["Werkzeug/Flask PBKDF2"]
    if re.match(r"^\$[PH]\$", h):
        return ["phpass (WordPress / phpBB / Drupal 7)"]
    if h.startswith("$apr1$"):
        return ["Apache apr1 (MD5)"]
    if h.startswith(("$scrypt$", "SCRYPT:", "scrypt:")):
        return ["scrypt"]
    if h.startswith(("{SSHA}", "{SHA}", "{SMD5}", "{MD5}")):
        return ["LDAP salted digest ({SSHA}/{SHA})"]
    if re.fullmatch(r"\*[0-9A-Fa-f]{40}", h):
        return ["MySQL 4.1+ (SHA-1)"]
    if re.fullmatch(r"[0-9a-fA-F]+", h):
        return {32: ["MD5", "NTLM", "MD4"], 40: ["SHA-1", "RIPEMD-160"], 56: ["SHA-224", "SHA3-224"],
                64: ["SHA-256", "SHA3-256"], 96: ["SHA-384", "SHA3-384"], 128: ["SHA-512", "SHA3-512", "Whirlpool"],
                16: ["MySQL323", "CRC-64"], 8: ["CRC-32", "Adler-32"]}.get(len(h), ["Unknown hex digest"])
    if re.fullmatch(r"[A-Za-z0-9+/]{27}=|[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==", h):
        return ["Base64-encoded digest (SHA-1 / SHA-256 / SHA-512)"]
    return ["Unknown format"]


_HASH_ALGOS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b")


def compute_hashes(s: str) -> dict[str, str]:
    b = s.encode()
    out = {}
    for n in _HASH_ALGOS:
        try:
            out[n] = hashlib.new(n, b).hexdigest()
        except (ValueError, TypeError):   # an algorithm this build's OpenSSL doesn't offer
            continue
    out["crc32"] = format(zlib.crc32(b) & 0xFFFFFFFF, "08x")
    return out


def hmac_hashes(s: str, key: str) -> dict[str, str]:
    """HMAC of `s` under `key` for the common algorithms (empty when no key is given)."""
    import hmac as _hmac
    if not key:
        return {}
    kb, b = key.encode(), s.encode()
    out = {}
    for n in ("md5", "sha1", "sha256", "sha512"):
        try:
            out[f"hmac-{n}"] = _hmac.new(kb, b, n).hexdigest()
        except (ValueError, TypeError):
            continue
    return out


# length (hex chars) -> the hashlib algorithm to test a candidate word against
_CRACK_BY_LEN = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}


def crack_hint(h: str, words) -> tuple[str, str] | None:
    """Offline weak-password check: if an unsalted hex digest matches the hash of a common word, return
    (plaintext, algorithm). Not a cracker — just flags obviously weak/known values. `words` is the candidate list."""
    h = h.strip().lower()
    algo = _CRACK_BY_LEN.get(len(h))
    if algo is None or not re.fullmatch(r"[0-9a-f]+", h):
        return None
    for w in words:
        try:
            if hashlib.new(algo, w.encode()).hexdigest() == h:
                return (w, algo)
        except (ValueError, TypeError):
            return None
    return None


# ------------------------------------------------------------------ repeater
def parse_headers(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def send_request(method: str, url: str, headers_text: str, body: str, proxies=None, verify=True,
                 follow_redirects=False) -> dict:
    t = time.perf_counter()
    # Drop a stale Content-Length: the body may have been edited/reformatted in the Repeater, so let requests
    # recompute it from the actual data (otherwise the server reads the wrong number of bytes).
    hdrs = {k: v for k, v in parse_headers(headers_text).items() if k.lower() != "content-length"}
    r = requests.request(method, url, headers=hdrs, data=body.encode() if body else None,
                         timeout=30, proxies=proxies, verify=verify, allow_redirects=follow_redirects)
    ms = int((time.perf_counter() - t) * 1000)
    ctype = r.headers.get("content-type", "")
    text = r.text[:300000] if ("text" in ctype or "json" in ctype or "xml" in ctype or "javascript" in ctype or not ctype) \
        else f"[{len(r.content)} bytes of {ctype}]"
    if "json" in ctype:
        try:
            text = json.dumps(r.json(), indent=2)[:300000]
        except ValueError:
            pass
    head = f"HTTP {r.status_code} {r.reason}  ·  {ms} ms  ·  {len(r.content)} bytes\n" + \
           "\n".join(f"{k}: {v}" for k, v in r.headers.items())
    return {"status": r.status_code, "head": head, "body": text}


def timed_request(method: str, url: str, headers: dict | None = None, body: str | None = None,
                  proxies=None, verify=True, timeout: float = 15) -> dict:
    """A single request measured for time — the oracle primitive for blind exploitation (boolean- or time-based).
    Returns {"ms", "status", "body", "len"}. Redirects are NOT followed (a 3xx is a distinct, usable signal)."""
    t = time.perf_counter()
    hdrs = {k: v for k, v in (headers or {}).items() if k.lower() != "content-length"}
    r = requests.request(method, url, headers=hdrs, data=body.encode() if body else None,
                         timeout=timeout, proxies=proxies, verify=verify, allow_redirects=False)
    ms = (time.perf_counter() - t) * 1000
    ctype = r.headers.get("content-type", "")
    text = r.text[:200000] if ("text" in ctype or "json" in ctype or "xml" in ctype
                               or "javascript" in ctype or not ctype) else ""
    return {"ms": ms, "status": r.status_code, "body": text, "len": len(r.content)}


def to_curl(method: str, url: str, headers: dict | None = None, body: str | None = None) -> str:
    q = lambda s: "'" + s.replace("'", "'\\''") + "'"  # noqa: E731
    parts = ["curl", "-i"]
    if method and method.upper() != "GET":
        parts += ["-X", method.upper()]
    for k, v in (headers or {}).items():
        parts += ["-H", q(f"{k}: {v}")]
    if body:
        parts += ["--data-raw", q(body)]
    parts.append(q(url))
    return " ".join(parts)


# ------------------------------------------------------------------ Comparer (diff two payloads)
def word_diff(a: str, b: str) -> list[tuple[str, str]]:
    """Word/token-level diff. Returns [(op, text)] where op is 'equal' | 'insert' | 'delete' | 'replace'."""
    import difflib
    ta = re.split(r"(\s+)", a)
    tb = re.split(r"(\s+)", b)
    sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
    out = []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            out.append(("equal", "".join(ta[i1:i2])))
        elif op == "delete":
            out.append(("delete", "".join(ta[i1:i2])))
        elif op == "insert":
            out.append(("insert", "".join(tb[j1:j2])))
        else:  # replace
            out.append(("delete", "".join(ta[i1:i2])))
            out.append(("insert", "".join(tb[j1:j2])))
    return out


def diff_stats(a: str, b: str) -> dict:
    import difflib
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return {"ratio": round(sm.ratio() * 100, 1), "len_a": len(a), "len_b": len(b)}


def line_diff(a: str, b: str) -> list[dict]:
    """Aligned, line-level diff for a side-by-side view. Each row is
    {"kind", "lno_a", "left", "lno_b", "right"} where kind is equal | replace | insert | delete and a line
    number is None where that side has no line. Line numbers are 1-based."""
    import difflib
    la, lb = a.splitlines(), b.splitlines()
    sm = difflib.SequenceMatcher(None, la, lb, autojunk=False)
    rows: list[dict] = []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            for k in range(i2 - i1):
                rows.append({"kind": "equal", "lno_a": i1 + k + 1, "left": la[i1 + k],
                             "lno_b": j1 + k + 1, "right": lb[j1 + k]})
        elif op == "replace":
            for k in range(max(i2 - i1, j2 - j1)):   # pair changed lines, padding the shorter side
                has_l, has_r = i1 + k < i2, j1 + k < j2
                rows.append({"kind": "replace",
                             "lno_a": i1 + k + 1 if has_l else None, "left": la[i1 + k] if has_l else None,
                             "lno_b": j1 + k + 1 if has_r else None, "right": lb[j1 + k] if has_r else None})
        elif op == "delete":
            for k in range(i1, i2):
                rows.append({"kind": "delete", "lno_a": k + 1, "left": la[k], "lno_b": None, "right": None})
        else:  # insert
            for k in range(j1, j2):
                rows.append({"kind": "insert", "lno_a": None, "left": None, "lno_b": k + 1, "right": lb[k]})
    return rows


# ------------------------------------------------------------------ Sequencer (token randomness)
def analyze_tokens(tokens: list[str]) -> dict:
    """Estimate the randomness/predictability of a set of session/CSRF/reset tokens.

    Reports Shannon entropy per character position and overall, the effective character set, length
    consistency, duplicate rate, and a plain verdict. Analysis only — nothing is sent anywhere.
    """
    import math
    from collections import Counter

    toks = [t.strip() for t in tokens if t.strip()]
    n = len(toks)
    if n < 2:
        return {"error": "Paste at least 2 tokens (one per line)."}
    lengths = Counter(len(t) for t in toks)
    common_len, _ = lengths.most_common(1)[0]
    same_len = [t for t in toks if len(t) == common_len]
    uniq = len(set(toks))

    def shannon(counter: Counter, total: int) -> float:
        return -sum((c / total) * math.log2(c / total) for c in counter.values() if c)

    # per-position entropy over tokens that share the most common length
    pos_entropy = []
    charset = set()
    for i in range(common_len):
        col = Counter(t[i] for t in same_len)
        charset |= set(col)
        pos_entropy.append(round(shannon(col, len(same_len)), 2))
    total_bits = round(sum(pos_entropy), 1)
    max_bits = round(common_len * math.log2(max(2, len(charset))), 1)
    quality = (total_bits / max_bits) if max_bits else 0
    verdict = ("Strong — looks random" if quality >= 0.85 and total_bits >= 64 else
               "Adequate" if quality >= 0.6 and total_bits >= 40 else
               "Weak — low entropy / predictable")
    return {
        "count": n, "unique": uniq, "duplicates": n - uniq,
        "common_length": common_len, "length_consistent": len(lengths) == 1,
        "charset_size": len(charset),
        "charset_sample": "".join(sorted(charset)[:60]),
        "entropy_bits": total_bits, "max_bits": max_bits, "quality_pct": round(quality * 100),
        "pos_entropy": pos_entropy, "verdict": verdict,
    }
