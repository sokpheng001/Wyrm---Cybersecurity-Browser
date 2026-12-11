#------------------------------------------------------------------------------
# Wyrm — tests/test_decoder.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Decoder transforms, including the new URL-safe Base64, JWT, and gzip/deflate decompress ones."""
import base64
import gzip
import json
import zlib

from wyrm.security import tools as t


def test_urlsafe_base64_roundtrip_no_padding():
    enc = t.transform("Base64 URL-safe encode", "hi>there?&x")
    assert "=" not in enc
    assert "+" not in enc
    assert "/" not in enc
    assert t.transform("Base64 decode", enc) == "hi>there?&x"


def test_gzip_decompress():
    blob = base64.b64encode(gzip.compress(b"hello world")).decode()
    assert t.transform("Gzip decompress (base64 in)", blob) == "hello world"


def test_zlib_and_raw_deflate_decompress():
    assert t.transform("Zlib/Deflate decompress (base64 in)",
                       base64.b64encode(zlib.compress(b"abc")).decode()) == "abc"
    co = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    raw = co.compress(b"raw deflate") + co.flush()
    assert t.transform("Zlib/Deflate decompress (base64 in)",
                       base64.b64encode(raw).decode()) == "raw deflate"


def test_decompression_bomb_is_refused():
    # ~80 MB of zeros compresses to a few KB; it exceeds the 64 MiB cap, so it must be refused, not expanded.
    bomb_zlib = base64.b64encode(zlib.compress(b"\x00" * (80 * 1024 * 1024), 9)).decode()
    out = t.transform("Zlib/Deflate decompress (base64 in)", bomb_zlib)
    assert out.startswith("[error]")
    assert "bomb" in out.lower()

    bomb_gzip = base64.b64encode(gzip.compress(b"\x00" * (80 * 1024 * 1024))).decode()
    out2 = t.transform("Gzip decompress (base64 in)", bomb_gzip)
    assert out2.startswith("[error]")
    assert "bomb" in out2.lower()

    # a normal small payload still round-trips fine
    small = base64.b64encode(gzip.compress(b"hello wyrm")).decode()
    assert t.transform("Gzip decompress (base64 in)", small) == "hello wyrm"


def test_ascii85_and_base85_roundtrip():
    # Ascii85 (Adobe/PDF) round-trips, and tolerates <~ ~> framing
    enc = t.transform("Ascii85 encode", "Hello, Wyrm!")
    assert t.transform("Ascii85 decode", enc) == "Hello, Wyrm!"
    assert t.transform("Ascii85 decode", "<~" + enc + "~>") == "Hello, Wyrm!"
    # Base85 (RFC1924 / git) round-trips
    b85 = t.transform("Base85 encode", "wyrm-browser")
    assert t.transform("Base85 decode", b85) == "wyrm-browser"
    # bad input is reported, not crashed
    assert t.transform("Base85 decode", "~~~ not b85 ~~~").startswith("[error]")


def test_base58_roundtrip_and_known_vector():
    assert t.transform("Base58 encode", "Hello World!") == "2NEpo7TZRRrLZSi2U"
    assert t.transform("Base58 decode", "2NEpo7TZRRrLZSi2U") == "Hello World!"
    # round-trip arbitrary text
    enc = t.transform("Base58 encode", "wyrm-browser")
    assert t.transform("Base58 decode", enc) == "wyrm-browser"
    # an invalid character is reported, not crashed (0, O, I, l are not in the alphabet)
    assert t.transform("Base58 decode", "0OIl").startswith("[error]")


def test_punycode_idn_roundtrip_and_homograph():
    # a full ASCII domain round-trips through decode unchanged
    assert t.transform("Punycode/IDN decode (xn--)", "example.com") == "example.com"
    # a Unicode look-alike domain encodes to xn-- and decodes back
    enc = t.transform("Punycode/IDN encode", "pаypal.com")       # 'а' here is Cyrillic U+0430
    assert enc.startswith("xn--") or "xn--" in enc
    assert t.transform("Punycode/IDN decode (xn--)", enc) == "pаypal.com"
    # a classic IDN example decodes to its Unicode form
    assert t.transform("Punycode/IDN decode (xn--)", "xn--mnchen-3ya.de") == "münchen.de"


def test_jwt_decode_shows_claims_and_alg_none_warning():
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    tok = seg({"alg": "none", "typ": "JWT"}) + "." + seg({"sub": "1", "role": "admin"}) + "."
    out = t.transform("JWT decode", tok)
    assert '"role": "admin"' in out
    assert '"alg": "none"' in out
    assert "signatures aren't checked" in out


def test_binary_output_falls_back_to_hex():
    blob = base64.b64encode(gzip.compress(b"\xff\xfe\x00")).decode()
    assert t.transform("Gzip decompress (base64 in)", blob).startswith("hex: ")


def _jwt(header, payload):
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return seg(header) + "." + seg(payload) + "."


def test_smart_decode_recognizes_a_jwt():
    tok = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "42", "role": "admin"})
    steps = t.smart_decode(tok)
    assert steps
    assert steps[0][0] == "JWT decode"
    assert '"role": "admin"' in steps[0][1]
    assert len(steps) == 1   # terminal: the decoded JSON isn't fed back through another decoder


def test_smart_decode_jwt_does_not_false_match_dotted_text():
    # a dotted, base64url-looking-but-not-JWT string must not be reported as a JWT
    assert all(op != "JWT decode" for op, _ in t.smart_decode("abc.def.ghi"))
    assert all(op != "JWT decode" for op, _ in t.smart_decode("1.2.3"))


def test_smart_decode_decompresses_a_gzip_base64_blob():
    blob = base64.b64encode(gzip.compress(b"compressed secret data")).decode()
    steps = t.smart_decode(blob)
    assert any(op == "Gzip decompress" for op, _ in steps)
    assert steps[-1][1] == "compressed secret data"


def test_smart_decode_chains_base64_then_json_pretty():
    blob = base64.b64encode(b'{"user":"admin","role":1}').decode()
    steps = t.smart_decode(blob)
    ops = [op for op, _ in steps]
    assert "Base64 decode" in ops
    assert "JSON pretty-print" in ops
    assert '"user": "admin"' in steps[-1][1]            # final step is the formatted JSON


def test_smart_decode_still_chains_url_then_base64():
    from urllib.parse import quote
    inner = base64.b64encode(b"hello").decode()      # aGVsbG8=
    steps = t.smart_decode(quote(inner, safe=""))     # URL-encoded base64 → URL decode, then Base64 decode
    ops = [op for op, _ in steps]
    assert "URL decode" in ops
    assert "Base64 decode" in ops
    assert steps[-1][1] == "hello"


def test_url_parse_breaks_out_components_and_params():
    out = t.transform("URL parse (components)", "https://u:p@host.test:8443/a/b?x=1&y=two%20words#frag")
    assert "host:     host.test" in out
    assert "port:     8443" in out
    assert "path:     /a/b" in out
    assert "x = 1" in out
    assert "y = two words" in out      # query split + percent-decoded
    assert "fragment: frag" in out


def test_json_pretty_and_minify_roundtrip():
    minified = '{"b":1,"a":[1,2,{"x":"y"}]}'
    pretty = t.transform("JSON pretty-print", minified)
    assert "\n" in pretty
    assert '  "b": 1' in pretty          # indented, key order preserved
    assert json.loads(pretty) == json.loads(minified)       # same data
    assert t.transform("JSON minify", pretty) == minified    # minify is the inverse (no spaces)


def test_json_pretty_keeps_unicode_and_errors_cleanly():
    assert "café" in t.transform("JSON pretty-print", '{"x":"café"}')   # ensure_ascii=False
    assert t.transform("JSON pretty-print", "not json {").startswith("[error]")


def _hs256(header, payload, secret):
    import hashlib
    import hmac as _hmac
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    si = f"{seg(header)}.{seg(payload)}"
    sig = base64.urlsafe_b64encode(_hmac.new(secret.encode(), si.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return f"{si}.{sig}"


def test_jwt_weak_secret_finds_a_common_secret():
    tok = _hs256({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "secret")
    assert t.jwt_weak_secret(tok) == "secret"


def test_jwt_weak_secret_accepts_extra_wordlist():
    tok = _hs256({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "hunter2-custom")
    assert t.jwt_weak_secret(tok) is None                       # not in the built-in list
    assert t.jwt_weak_secret(tok, ["nope", "hunter2-custom"]) == "hunter2-custom"


def test_jwt_weak_secret_none_for_strong_secret_or_non_hmac():
    strong = _hs256({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "G7!xQ2m-Vb9z_Longrandom-secret-value")
    assert t.jwt_weak_secret(strong) is None
    # non-HMAC alg is out of scope for this offline check
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    rs = f"{seg({'alg': 'RS256'})}.{seg({'sub': '1'})}.sig"
    assert t.jwt_weak_secret(rs) is None


def test_jwt_weak_secret_never_raises_on_junk():
    for bad in ("", "a.b", "notajwt", "x.y.z"):
        assert t.jwt_weak_secret(bad) is None


def test_base32_roundtrip_and_padding_tolerance():
    enc = t.transform("Base32 encode", "Hello, Wyrm!")
    assert enc.isupper() or "=" in enc           # base32 alphabet is upper-case + '='
    assert t.transform("Base32 decode", enc) == "Hello, Wyrm!"
    # tolerates lower-case, whitespace and missing padding
    assert t.transform("Base32 decode", enc.rstrip("=").lower()) == "Hello, Wyrm!"


def test_base32_bad_input_errors_cleanly():
    out = t.transform("Base32 decode", "not valid base32 @@@")
    assert out.startswith("[error]")


def test_unix_time_seconds_millis_micros():
    assert t.transform("Unix time → UTC", "0") == "1970-01-01T00:00:00Z"
    # 1700000000 s = 2023-11-14T22:13:20Z
    assert t.transform("Unix time → UTC", "1700000000") == "2023-11-14T22:13:20Z"
    # same instant in milliseconds and microseconds auto-detected by length
    assert t.transform("Unix time → UTC", "1700000000000") == "2023-11-14T22:13:20Z"
    assert t.transform("Unix time → UTC", "1700000000000000") == "2023-11-14T22:13:20Z"


def test_unix_time_rejects_non_numeric():
    assert t.transform("Unix time → UTC", "not-a-time").startswith("[error]")


def test_jwt_forge_none_keeps_payload_and_strips_signature():
    import base64 as _b64
    import json as _json
    tok = _hs256({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "role": "user"}, "secret")
    forged = t.transform("JWT forge alg:none", tok)
    h, p, sig = forged.split(".")
    assert sig == ""                                   # empty signature
    hdr = _json.loads(_b64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    pay = _json.loads(_b64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    assert hdr["alg"] == "none"
    assert pay["role"] == "user"   # alg downgraded, payload preserved


def test_jwt_forge_none_errors_on_junk():
    assert t.transform("JWT forge alg:none", "notajwt").startswith("[error]")
    assert t.transform("JWT forge alg:none", "a.b.c").startswith("[error]")


def test_bad_input_never_raises():
    for name in ("Gzip decompress (base64 in)", "Zlib/Deflate decompress (base64 in)",
                 "JWT decode", "Base64 decode"):
        for bad in ("", "@@@@", "not base64 !!", "short"):
            assert isinstance(t.transform(name, bad), str)   # returns a string (maybe "[error] …"), no exception
    assert t.transform("JWT decode", "notajwt").startswith("[error]")
