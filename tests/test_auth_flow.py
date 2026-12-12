"""Passive OAuth/OIDC/SAML review wired into the analyzer (engine itself covered by test_authcrack)."""
import base64

from wyrm.security import analyzer


def test_implicit_flow_url_flagged():
    u = ("https://idp.example/authorize?response_type=token&client_id=abc"
         "&redirect_uri=http://app.example/cb#access_token=xyz")
    titles = [i["title"] for i in analyzer.check_auth_flow(u, {})]
    assert any("Implicit" in t or "token" in t.lower() for t in titles)
    assert any("state" in t.lower() for t in titles)


def test_clean_page_url_has_no_auth_findings():
    assert analyzer.check_auth_flow("https://example.com/dashboard", {}) == []


def test_auth_code_without_pkce_flagged():
    u = "https://idp.example/oauth/authorize?response_type=code&client_id=x&redirect_uri=https://app.example/cb&state=s"
    titles = " ".join(i["title"].lower() for i in analyzer.check_auth_flow(u, {}))
    assert "pkce" in titles or "code_challenge" in titles


def test_saml_in_url_decoded_and_checked():
    xml = '<samlp:Response><saml:Assertion>no signature here</saml:Assertion></samlp:Response>'
    enc = base64.b64encode(xml.encode()).decode()
    u = f"https://sp.example/acs?SAMLResponse={enc}"
    iss = analyzer.check_auth_flow(u, {})
    assert any("sign" in i["title"].lower() for i in iss)
