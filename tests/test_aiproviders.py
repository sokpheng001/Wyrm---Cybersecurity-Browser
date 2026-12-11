#------------------------------------------------------------------------------
# Wyrm — tests/test_aiproviders.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Any AI model: Anthropic, OpenAI-compatible and Gemini request shapes, extra headers/params, and errors."""
import json

import pytest

from wyrm.security import aiproviders as A, triage


class Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.text = status, body, json.dumps(body)

    def json(self):
        return self._body


@pytest.fixture
def sent(monkeypatch):
    calls = []

    def install(body, status=200):
        def post(url, headers=None, data=None, timeout=None):
            calls.append({"url": url, "headers": headers, "body": json.loads(data)})
            return Resp(status, body)
        monkeypatch.setattr(A.requests, "post", post)
        return calls
    return install


def test_openai_compatible_shape_and_extras(sent):
    calls = sent({"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}]})
    cfg = A.AIConfig("openrouter", "k", "vendor/model", headers={"X-Title": "Wyrm"}, params={"temperature": 0.2})
    assert A.complete(cfg, "sys", "user") == "hi"
    c = calls[0]
    assert c["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert c["headers"]["authorization"] == "Bearer k"
    assert c["headers"]["X-Title"] == "Wyrm"
    assert c["body"]["messages"][0] == {"role": "system", "content": "sys"}
    assert c["body"]["temperature"] == 0.2
    assert c["body"]["max_tokens"] == 4096
    assert "max_completion_tokens" not in c["body"]


def test_openai_official_uses_max_completion_tokens(sent):
    calls = sent({"choices": [{"message": {"content": "ok"}, "finish_reason": "length"}]})
    out = A.complete(A.AIConfig("openai", "k", "m"), "", "u", max_tokens=99)
    assert calls[0]["body"]["max_completion_tokens"] == 99
    assert "truncated" in out


def test_local_ollama_needs_no_key_and_custom_base_url(sent):
    calls = sent({"choices": [{"message": {"content": "local"}}]})
    assert A.complete(A.AIConfig("ollama", "", "llama3.1"), "", "u") == "local"
    assert calls[0]["url"] == "http://localhost:11434/v1/chat/completions"
    assert "authorization" not in calls[0]["headers"]
    A.complete(A.AIConfig("custom", "", "m", base_url="http://10.0.0.5:8000/v1/"), "", "u")
    assert calls[1]["url"] == "http://10.0.0.5:8000/v1/chat/completions"


def test_gemini_shape(sent):
    calls = sent({"candidates": [{"content": {"parts": [{"text": "gem"}]}, "finishReason": "STOP"}]})
    assert A.complete(A.AIConfig("gemini", "gk", "gemini-x"), "sys", "u") == "gem"
    c = calls[0]
    assert c["url"].endswith("/models/gemini-x:generateContent")
    assert c["headers"]["x-goog-api-key"] == "gk"
    assert c["body"]["systemInstruction"]["parts"][0]["text"] == "sys"
    sent({"candidates": [{"content": {"parts": []}, "finishReason": "SAFETY"}]})
    assert "declined" in A.complete(A.AIConfig("gemini", "gk", "g"), "", "u")


def test_anthropic_default_model_and_extras(sent):
    calls = sent({"content": [{"type": "text", "text": "claude"}], "stop_reason": "end_turn"})
    assert A.complete(A.AIConfig("anthropic", "ak", params={"top_k": 5}), "s", "u") == "claude"
    assert calls[0]["body"]["model"] == A.ANTHROPIC_DEFAULT_MODEL
    assert calls[0]["body"]["top_k"] == 5
    assert calls[0]["headers"]["x-api-key"] == "ak"


def test_validation_before_network(monkeypatch):
    monkeypatch.setattr(A.requests, "post", lambda *a, **k: pytest.fail("no request expected"))
    for cfg, needle in ((A.AIConfig("openai", "", "m"), "No API key"),
                        (A.AIConfig("groq", "k", ""), "model id"),
                        (A.AIConfig("custom", "", "m"), "base URL")):
        with pytest.raises(A.AIError) as ei:
            A.complete(cfg, "", "u")
        assert needle in ei.value.reason


def test_errors_are_clear_for_any_provider(sent):
    sent({"error": {"message": "Incorrect API key provided", "type": "invalid_request_error"}}, status=401)
    with pytest.raises(A.AIError) as ei:
        A.complete(A.AIConfig("openai", "bad", "m"), "", "u")
    assert ei.value.status == 401
    assert "Incorrect API key" in ei.value.reason


def test_connection_ok_when_test_budget_is_used_up(sent):
    sent({"choices": [{"message": {"content": ""}, "finish_reason": "length"}]})
    assert "Connected" in A.test_connection(A.AIConfig("openai", "k", "reasoner"))


def test_json_fields():
    assert A.parse_json_object("", "x") == {}
    assert A.parse_json_object('{"a": 1}', "x") == {"a": 1}
    for bad in ("[1]", "{nope"):
        with pytest.raises(A.AIError):
            A.parse_json_object(bad, "Extra parameters")


def test_triage_with_any_provider(sent):
    calls = sent({"choices": [{"message": {"content": "finding"}}]})
    assert triage.triage_with(A.AIConfig("deepseek", "k", "m"), "GET / HTTP/1.1", "example.com") == "finding"
    assert "AUTHORIZED_SCOPE: example.com" in calls[0]["body"]["messages"][0]["content"]


_FINDING = {"check": "web-cache-poisoning", "title": "Web cache poisoning", "severity": "high",
            "confidence": "firm", "url": "https://shop.example.com/page", "loc": "request",
            "param": "X-Forwarded-Scheme", "payload": "X-Forwarded-Scheme: wyrm1cache.example",
            "status": 200, "evidence": "The unkeyed header was reflected into a cacheable response."}


def test_explain_finding_in_scope_sends_the_finding(sent):
    calls = sent({"choices": [{"message": {"content": "## What it is\nCWE-444 ..."}}]})
    out = triage.explain_finding(A.AIConfig("deepseek", "k", "m"), _FINDING, ["*.example.com"])
    assert out.startswith("## What it is")
    body = calls[0]["body"]["messages"]
    # the finding fields are rendered into the user message
    user_msg = body[-1]["content"]
    assert "Web cache poisoning" in user_msg
    assert "X-Forwarded-Scheme" in user_msg
    assert "https://shop.example.com/page" in user_msg


def test_explain_finding_out_of_scope_refuses_without_network(monkeypatch):
    monkeypatch.setattr(A.requests, "post", lambda *a, **k: pytest.fail("out-of-scope finding must not be sent"))
    with pytest.raises(triage.TriageError) as e:
        triage.explain_finding(A.AIConfig("deepseek", "k", "m"), _FINDING, ["only-this.test"])
    assert "scope" in str(e.value).lower()


def test_explain_finding_requires_a_finding(monkeypatch):
    monkeypatch.setattr(A.requests, "post", lambda *a, **k: pytest.fail("no request for an empty finding"))
    with pytest.raises(triage.TriageError):
        triage.explain_finding(A.AIConfig("deepseek", "k", "m"), {}, ["*.example.com"])


def test_finding_to_prompt_lists_fields_and_skips_empties():
    text = triage.finding_to_prompt({"title": "X", "severity": "low", "param": "", "evidence": "because"})
    assert "Title: X" in text
    assert "Severity: low" in text
    assert "Evidence: because" in text
    assert "Parameter:" not in text   # empty field omitted


class FakeSettings:
    def __init__(self, d):
        self.d = d

    def value(self, k, default=None, type=None):
        return self.d.get(k, default)

    def setValue(self, k, v):
        self.d[k] = v


def test_config_from_settings_keeps_keys_per_provider(monkeypatch):
    from wyrm import secretstore
    store = {"ai/api_key": "anthropic-key", "ai/api_key_gemini": "gemini-key"}
    monkeypatch.setattr(secretstore, "get", lambda s, k: store.get(k, ""))
    store["ai/headers"] = "bad json"
    s = FakeSettings({"ai/provider": "gemini", "ai/model": "g", "ai/params": '{"x": 1}', "ai/headers": "bad json"})
    cfg = A.config_from_settings(s)
    assert cfg.provider == "gemini"
    assert cfg.api_key == "gemini-key"
    assert cfg.params == {}
    assert cfg.headers == {}
    s.d.update(provider="x", **{"ai/provider": "anthropic", "ai/headers": ""})
    assert A.config_from_settings(s).api_key == "anthropic-key"


def test_errors_never_show_the_key(sent):
    key = "sk-test-1234567890abcdefWXYZ"
    sent({"error": {"message": f"Incorrect API key provided: {key[:8]}****{key[-4:]} ({key})"}}, status=401)
    with pytest.raises(A.AIError) as ei:
        A.complete(A.AIConfig("openai", key, "m"), "", "u")
    assert key not in ei.value.reason
    assert key[:8] not in ei.value.reason
    assert "•••" in ei.value.reason


def test_header_secrets_are_redacted_too(sent):
    sent({"error": "bad gateway key gw-secret-ABCDEFGH123"}, status=403)
    with pytest.raises(A.AIError) as ei:
        A.complete(A.AIConfig("custom", "", "m", base_url="https://gw.example/v1",
                              headers={"api-key": "gw-secret-ABCDEFGH123"}), "", "u")
    assert "gw-secret-ABCDEFGH123" not in ei.value.reason


def test_key_never_sent_over_plain_http_to_another_host(monkeypatch):
    monkeypatch.setattr(A.requests, "post", lambda *a, **k: pytest.fail("must not send"))
    for cfg in (A.AIConfig("custom", "k", "m", base_url="http://10.0.0.5:8000/v1"),
                A.AIConfig("custom", "", "m", base_url="http://gw.example/v1", headers={"api-key": "x"})):
        with pytest.raises(A.AIError) as ei:
            A.complete(cfg, "", "u")
        assert "https" in ei.value.reason


def test_plain_http_is_fine_for_localhost_and_keyless(sent):
    sent({"choices": [{"message": {"content": "ok"}}]})
    assert A.complete(A.AIConfig("custom", "k", "m", base_url="http://127.0.0.1:8080/v1"), "", "u") == "ok"
    assert A.complete(A.AIConfig("custom", "", "m", base_url="http://10.0.0.5:8000/v1"), "", "u") == "ok"


def test_secret_settings_are_keyring_managed():
    from wyrm import secretstore
    for k in ("ai/api_key", "ai/api_key_openai", "ai/api_key_gemini", "ai/headers", "mcp/token"):
        assert k in secretstore.KEYRING_ACCOUNTS
    for prov in A.PROVIDERS:
        assert A.key_setting(prov) in secretstore.KEYRING_ACCOUNTS
