"""Auth engine — JWT crack/forge + OAuth/SAML heuristics, all offline."""
import base64
import hashlib
import hmac
import json

from wyrm.security import authcrack as ac


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _make_hs256(payload: dict, secret: str, header: dict | None = None) -> str:
    header = header or {"alg": "HS256", "typ": "JWT"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64(sig)}"


def test_decode_roundtrip_and_padding():
    tok = _make_hs256({"sub": "alice", "admin": False}, "secret")
    d = ac.decode_jwt(tok)
    assert d["header"]["alg"] == "HS256"
    assert d["payload"]["sub"] == "alice"
    assert d["signing_input"] == tok.rsplit(".", 1)[0]


def test_decode_malformed_raises():
    for bad in ["", "a.b", "notajwt", "a.b.c.d"]:
        try:
            ac.decode_jwt(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad!r}")


def test_crack_finds_weak_secret():
    tok = _make_hs256({"sub": "1"}, "password")
    assert ac.crack_hs(tok) == "password"


def test_crack_returns_none_for_strong_secret():
    tok = _make_hs256({"sub": "1"}, "9f3b1c-UNGUESSABLE-random-888")
    assert ac.crack_hs(tok) is None


def test_crack_custom_wordlist():
    tok = _make_hs256({"sub": "1"}, "hunter2")
    assert ac.crack_hs(tok, ["nope", "hunter2", "other"]) == "hunter2"
    assert ac.crack_hs(tok, ["nope", "other"]) is None


def test_crack_ignores_non_hmac():
    none_tok = ac.forge_alg_none(_make_hs256({"sub": "1"}, "secret"))
    assert ac.crack_hs(none_tok) is None


def test_forge_hs_roundtrips_and_verifies():
    tok = _make_hs256({"sub": "alice", "admin": False}, "secret")
    forged = ac.forge_hs(tok, {"sub": "alice", "admin": True}, "secret")
    d = ac.decode_jwt(forged)
    assert d["payload"]["admin"] is True
    # verifies under the same secret
    want = hmac.new(b"secret", d["signing_input"].encode(), hashlib.sha256).digest()
    assert ac._b64url_decode(d["signature_b64"]) == want
    # and a full crack round-trip confirms it
    assert ac.crack_hs(forged, ["secret"]) == "secret"


def test_forge_hs_rejects_non_hmac():
    none_tok = ac.forge_alg_none(_make_hs256({"sub": "1"}, "secret"))
    try:
        ac.forge_hs(none_tok, {"x": 1}, "secret")
    except ValueError:
        return
    raise AssertionError("expected ValueError forging a non-HMAC token")


def test_forge_alg_none():
    tok = _make_hs256({"sub": "alice", "admin": False}, "secret")
    forged = ac.forge_alg_none(tok, {"sub": "alice", "admin": True})
    assert forged.endswith(".")              # empty signature
    d = ac.decode_jwt(forged)
    assert d["header"]["alg"] == "none"
    assert d["payload"]["admin"] is True
    assert d["signature_b64"] == ""


def test_analyze_jwt_flags_none_and_missing_exp():
    tok = ac.forge_alg_none(_make_hs256({"sub": "1"}, "secret"))
    a = ac.analyze_jwt(tok)
    assert a["alg"] == "none"
    assert any("none" in i.lower() for i in a["issues"])
    assert any("never expires" in i for i in a["issues"])


def test_analyze_jwt_flags_expired():
    tok = _make_hs256({"sub": "1", "exp": 1000}, "secret")
    a = ac.analyze_jwt(tok, now=2000)
    assert any("expired" in i.lower() for i in a["issues"])
    # not expired when now is before exp
    a2 = ac.analyze_jwt(tok, now=500)
    assert not any("expired" in i.lower() for i in a2["issues"])


def test_analyze_jwt_flags_hmac_crackable():
    tok = _make_hs256({"sub": "1", "exp": 9999999999}, "secret")
    a = ac.analyze_jwt(tok, now=1000)
    assert any("HMAC" in i or "crack" in i.lower() for i in a["issues"])


def test_default_secrets_nonempty():
    assert len(ac.DEFAULT_SECRETS) >= 25
    assert "secret" in ac.DEFAULT_SECRETS


def test_oauth_implicit_token_in_fragment():
    url = ("https://idp.example.com/authorize?response_type=token&client_id=abc"
           "&redirect_uri=https://app.example.com/cb#access_token=AAA&token_type=bearer")
    r = ac.analyze_oauth(url)
    assert r["flow"] == "implicit"
    ids = {i["id"] for i in r["issues"]}
    assert "oauth-implicit" in ids
    assert "oauth-token-in-url" in ids


def test_oauth_code_missing_state_and_pkce():
    url = "https://idp.example.com/authorize?response_type=code&client_id=abc&redirect_uri=https://app/cb"
    r = ac.analyze_oauth(url)
    assert r["flow"] == "authorization_code"
    ids = {i["id"] for i in r["issues"]}
    assert "oauth-no-state" in ids
    assert "oauth-no-pkce" in ids


def test_oauth_code_with_state_and_pkce_clean():
    url = ("https://idp/authorize?response_type=code&client_id=abc&state=xyz"
           "&code_challenge=abc&code_challenge_method=S256&redirect_uri=https://app/cb")
    r = ac.analyze_oauth(url)
    ids = {i["id"] for i in r["issues"]}
    assert "oauth-no-state" not in ids and "oauth-no-pkce" not in ids


def test_oauth_http_redirect():
    url = "https://idp/authorize?response_type=code&state=x&code_challenge=y&redirect_uri=http://app/cb"
    r = ac.analyze_oauth(url)
    assert any(i["id"] == "oauth-redirect-http" for i in r["issues"])


def test_saml_unsigned_and_no_expiry():
    xml = ('<samlp:Response xmlns:samlp="urn:..."><saml:Assertion>'
           '<saml:Subject>bob</saml:Subject></saml:Assertion></samlp:Response>')
    r = ac.analyze_saml(xml)
    ids = {i["id"] for i in r["issues"]}
    assert "saml-unsigned" in ids
    assert "saml-no-expiry" in ids


def test_saml_signed_no_unsigned_flag():
    xml = ('<samlp:Response><saml:Assertion><ds:Signature>sig</ds:Signature>'
           '<saml:Conditions NotOnOrAfter="2030-01-01T00:00:00Z"/></saml:Assertion></samlp:Response>')
    r = ac.analyze_saml(xml)
    ids = {i["id"] for i in r["issues"]}
    assert "saml-unsigned" not in ids
    assert "saml-no-expiry" not in ids


def test_saml_get_binding_flag():
    xml = "<samlp:Response><saml:Assertion><ds:Signature/></saml:Assertion></samlp:Response>"
    r = ac.analyze_saml(xml, via_get=True)
    assert any(i["id"] == "saml-get-binding" for i in r["issues"])


def test_saml_non_saml_input():
    r = ac.analyze_saml("<html>not saml</html>")
    assert any(i["id"] == "saml-not-saml" for i in r["issues"])


# --------------------------------------------------------------------------- JWT: alg-confusion (RS/ES -> HS)
def _make_rs256(payload: dict) -> str:
    # the original RSA signature is irrelevant to the forge (it is discarded and re-signed), so a placeholder
    # third segment is fine for exercising the confusion forgery.
    header = {"alg": "RS256", "typ": "JWT"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{h}.{p}.{_b64(b'placeholder-rsa-signature')}"


_PUBKEY = ("-----BEGIN PUBLIC KEY-----\n"
           "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKexamplepublickeymaterialforthetest==\n"
           "-----END PUBLIC KEY-----\n")


def test_alg_confusion_forges_hs_signed_with_public_key():
    tok = _make_rs256({"sub": "guest", "admin": False})
    forged = ac.forge_alg_confusion(tok, {"sub": "admin", "admin": True}, _PUBKEY)
    d = ac.decode_jwt(forged)
    assert d["header"]["alg"] == "HS256"          # switched to HMAC
    assert d["payload"]["admin"] is True          # attacker-chosen claims
    # a server that HMAC-verifies with the public-key bytes it published accepts the forged token
    want = hmac.new(_PUBKEY.encode(), d["signing_input"].encode(), hashlib.sha256).digest()
    assert ac._b64url_decode(d["signature_b64"]) == want


def test_alg_confusion_defaults_to_original_claims():
    tok = _make_rs256({"sub": "guest", "role": "user"})
    d = ac.decode_jwt(ac.forge_alg_confusion(tok, None, _PUBKEY))
    assert d["payload"] == {"sub": "guest", "role": "user"}


def test_alg_confusion_rejects_non_asymmetric_token():
    hs = _make_hs256({"sub": "1"}, "secret")
    try:
        ac.forge_alg_confusion(hs, {"x": 1}, _PUBKEY)
        assert False, "expected ValueError for a non-asymmetric token"
    except ValueError:
        pass


def test_alg_confusion_rejects_bad_target_alg():
    tok = _make_rs256({"sub": "1"})
    try:
        ac.forge_alg_confusion(tok, {"x": 1}, _PUBKEY, alg="none")
        assert False, "expected ValueError for a non-HS target alg"
    except ValueError:
        pass


def test_alg_confusion_variants_are_distinct_and_valid():
    tok = _make_rs256({"sub": "guest"})
    variants = ac.alg_confusion_variants(tok, {"admin": True}, _PUBKEY)
    labels = [lbl for lbl, _ in variants]
    assert len(set(labels)) == len(labels)        # no duplicate labels
    assert len({t for _, t in variants}) == len(variants)  # each key encoding yields a distinct signature
    for _lbl, t in variants:                       # every variant is a well-formed HS256 token
        assert ac.decode_jwt(t)["header"]["alg"] == "HS256"


# --------------------------------------------------------------------------- OAuth redirect_uri allow-list bypass
def test_oauth_redirect_variants_cover_classic_tricks():
    v = ac.oauth_redirect_variants("https://app.example.com/callback", attacker="evil.example")
    labels = " ".join(x["label"].lower() for x in v)
    assert "userinfo" in labels and "subdomain" in labels and "traversal" in labels
    assert all(x["redirect_uri"] for x in v)
    # the @-confusion sends the browser to the attacker host despite the legit prefix
    assert any("@evil.example" in x["redirect_uri"] for x in v)


def test_oauth_redirect_bypasses_flags_only_accepted_attacker_uris():
    legit = "https://app.example.com/callback"
    variants = ac.oauth_redirect_variants(legit, attacker="evil.example")
    # the server accepts the @-confusion one, rejects the rest
    atk = next(x["redirect_uri"] for x in variants if "@evil.example" in x["redirect_uri"])
    accepted = {atk: True}
    hits = ac.oauth_redirect_bypasses(legit, accepted, attacker="evil.example")
    assert len(hits) == 1 and hits[0]["redirect_uri"] == atk
    # nothing accepted -> no findings
    assert ac.oauth_redirect_bypasses(legit, {}, attacker="evil.example") == []


# --------------------------------------------------------------------------- SAML active transforms
_SAML = ('<samlp:Response><saml:Assertion>'
         '<ds:Signature>SIGDATA</ds:Signature>'
         '<saml:Subject><saml:NameID>user@test</saml:NameID></saml:Subject>'
         '</saml:Assertion></samlp:Response>')


def test_saml_strip_signature_removes_signature():
    out = ac.saml_strip_signature(_SAML)
    assert "<ds:Signature>" not in out and "SIGDATA" not in out
    assert "<saml:NameID>" in out                     # the rest of the assertion is intact


def test_saml_set_nameid_swaps_identity():
    out = ac.saml_set_nameid(_SAML, "admin")
    assert "<saml:NameID>admin</saml:NameID>" in out
    assert "user@test" not in out


def test_saml_forge_identity_strips_and_swaps():
    out = ac.saml_forge_identity(_SAML, "admin")
    assert "Signature" not in out and "admin" in out
    # a special-char identity is XML-escaped, not injected raw
    out2 = ac.saml_set_nameid(_SAML, "a<b")
    assert "a&lt;b" in out2
