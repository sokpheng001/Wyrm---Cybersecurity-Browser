#------------------------------------------------------------------------------
# Wyrm — wyrm/security/aiproviders.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Any AI model, not only Claude: one `complete(cfg, system, user)` call over the three API shapes almost every
provider speaks — Anthropic Messages, OpenAI-compatible Chat Completions (OpenAI, OpenRouter, Groq, Mistral,
DeepSeek, xAI, Together, Azure-style gateways, Ollama, LM Studio, vLLM, llama.cpp…) and Google Gemini.

Everything is a parameter (Settings → General → AI model): provider, base URL, API key, model, extra headers and
extra request fields (JSON merged into the request body), so a new or self-hosted model needs no code change."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

import requests

# key -> (label, API style, default base URL, needs an API key, model placeholder)
PROVIDERS: dict[str, tuple[str, str, str, bool, str]] = {
    "anthropic":  ("Anthropic (Claude)", "anthropic", "https://api.anthropic.com/v1", True, "claude-sonnet-5-5"),
    "openai":     ("OpenAI", "openai", "https://api.openai.com/v1", True, "model id from your OpenAI account"),
    "gemini":     ("Google Gemini", "gemini", "https://generativelanguage.googleapis.com/v1beta", True,
                   "e.g. a gemini-… model id"),
    "openrouter": ("OpenRouter (many models)", "openai", "https://openrouter.ai/api/v1", True, "vendor/model"),
    "groq":       ("Groq", "openai", "https://api.groq.com/openai/v1", True, "model id"),
    "mistral":    ("Mistral", "openai", "https://api.mistral.ai/v1", True, "model id"),
    "deepseek":   ("DeepSeek", "openai", "https://api.deepseek.com/v1", True, "model id"),
    "xai":        ("xAI", "openai", "https://api.x.ai/v1", True, "model id"),
    "ollama":     ("Ollama (local)", "openai", "http://localhost:11434/v1", False, "a pulled model, e.g. llama3.1"),
    "lmstudio":   ("LM Studio (local)", "openai", "http://localhost:1234/v1", False, "loaded model id"),
    "custom":     ("Custom (OpenAI-compatible)", "openai", "", False, "model id"),
}
DEFAULT_PROVIDER = "anthropic"
ANTHROPIC_DEFAULT_MODEL = "claude-sonnet-5-5"


class AIError(RuntimeError):
    """A failed AI call, carrying the HTTP status (0 = never reached the server) for the UI."""

    def __init__(self, status: int, reason: str):
        self.status = status
        self.reason = reason
        super().__init__(f"HTTP {status}: {reason}" if status else reason)


@dataclass
class AIConfig:
    provider: str = DEFAULT_PROVIDER
    api_key: str = ""
    model: str = ""
    base_url: str = ""                                   # blank = the provider's default
    headers: dict = field(default_factory=dict)          # extra HTTP headers
    params: dict = field(default_factory=dict)           # extra JSON body fields (temperature, top_p, …)

    @property
    def style(self) -> str:
        return PROVIDERS.get(self.provider, PROVIDERS["custom"])[1]

    @property
    def url(self) -> str:
        return (self.base_url.strip() or PROVIDERS.get(self.provider, PROVIDERS["custom"])[2]).rstrip("/")

    @property
    def model_id(self) -> str:
        return self.model.strip() or (ANTHROPIC_DEFAULT_MODEL if self.provider == "anthropic" else "")

    def label(self) -> str:
        return f"{PROVIDERS.get(self.provider, ('Custom',))[0]} · {self.model_id or '(no model)'}"


def parse_json_object(text: str, what: str) -> dict:
    """Settings fields for extra headers / parameters: blank = {}, otherwise a JSON object."""
    text = (text or "").strip()
    if not text:
        return {}
    try:
        val = json.loads(text)
    except ValueError as e:
        raise AIError(0, f"{what} must be valid JSON ({e.msg} at character {e.pos})") from None
    if not isinstance(val, dict):
        raise AIError(0, f"{what} must be a JSON object like {{\"key\": \"value\"}}")
    return val


def config_from_settings(settings) -> AIConfig:
    from .. import secretstore
    provider = settings.value("ai/provider", DEFAULT_PROVIDER, type=str) or DEFAULT_PROVIDER
    if provider not in PROVIDERS:
        provider = "custom"
    try:   # extra headers can hold a gateway key, so they live in the keyring like API keys
        headers = parse_json_object(secretstore.get(settings, "ai/headers"), "Extra headers")
        params = parse_json_object(settings.value("ai/params", "", type=str), "Extra parameters")
    except AIError:
        headers, params = {}, {}
    return AIConfig(provider, secretstore.get(settings, key_setting(provider)),
                    settings.value("ai/model", "", type=str) or "", settings.value("ai/base_url", "", type=str) or "",
                    headers, params)


def key_setting(provider: str) -> str:
    """Each provider keeps its own key (the Anthropic one stays where older versions saved it)."""
    return "ai/api_key" if provider == "anthropic" else f"ai/api_key_{provider}"


def validate(cfg: AIConfig) -> None:
    if cfg.provider not in PROVIDERS:
        raise AIError(0, f"Unknown provider '{cfg.provider}'.")
    if not cfg.url.startswith(("http://", "https://")):
        raise AIError(0, "Set a base URL (http:// or https://) for this provider in Settings → AI model.")
    if PROVIDERS[cfg.provider][3] and not cfg.api_key:
        raise AIError(0, f"No API key set for {PROVIDERS[cfg.provider][0]}. Add one in Settings → AI model.")
    if not cfg.model_id:
        raise AIError(0, "Set a model id in Settings → AI model.")
    if (cfg.api_key or cfg.headers) and cfg.url.startswith("http://") and not _is_loopback(cfg.url):
        raise AIError(0, "Refusing to send your API key over plain http:// to another machine — anyone on the "
                         "network could read it. Use an https:// base URL (http:// is fine for localhost).")


def _is_loopback(url: str) -> bool:
    from urllib.parse import urlsplit
    host = (urlsplit(url).hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1") or host.startswith("127.")


def _redact(text: str, cfg: AIConfig) -> str:
    """Never show a secret in an error: providers sometimes echo (part of) the key back."""
    secrets = [cfg.api_key] + [str(v) for v in cfg.headers.values()]
    for sec in secrets:
        sec = (sec or "").strip()
        if len(sec) >= 8:
            text = text.replace(sec, "•••")
            for n in (12, 8):   # masked echoes like "sk-abc1…wxyz" still reveal the start/end
                text = text.replace(sec[:n], "•••").replace(sec[-n:], "•••")
    return text


# ====================================================================== the three wire formats
def _post(url: str, headers: dict, body: dict, timeout: int):
    try:
        r = requests.post(url, headers=headers, data=json.dumps(body), timeout=timeout)
    except requests.Timeout:
        raise AIError(0, f"no response from {url} within {timeout}s (timed out)") from None
    except requests.RequestException as e:
        raise AIError(0, f"can't reach {url}: {type(e).__name__}") from None
    if r.status_code >= 400:
        raise _http_error(r)
    try:
        return r.json()
    except ValueError:
        raise AIError(r.status_code, "the endpoint returned a non-JSON response") from None


def _http_error(r) -> AIError:
    msg = ""
    try:
        data = r.json() or {}
        err = data.get("error") if isinstance(data, dict) else None
        if isinstance(err, dict):
            msg = " ".join(str(err.get(k, "")) for k in ("type", "status", "message") if err.get(k)).strip()
        elif isinstance(err, str):
            msg = err
        elif isinstance(data, list) and data and isinstance(data[0], dict):   # Gemini sometimes wraps in a list
            msg = str((data[0].get("error") or {}).get("message", ""))
    except ValueError:
        msg = (r.text or "").strip()[:200]
    hint = {400: "the request was rejected", 401: "the API key was rejected — check Settings → AI model",
            403: "this key isn't allowed to use that model", 404: "unknown model or endpoint — check the model id and base URL",
            413: "the input is too large — trim it", 429: "rate limited or out of quota — wait and retry",
            529: "the API is overloaded — retry shortly"}.get(r.status_code,
                                                              "server error — retry later" if r.status_code >= 500
                                                              else "request failed")
    return AIError(r.status_code, (hint + (f" ({msg})" if msg else ""))[:400])


def _anthropic(cfg, system, user, max_tokens, timeout) -> str:
    headers = {"x-api-key": cfg.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    body = {"model": cfg.model_id, "max_tokens": max_tokens, "messages": [{"role": "user", "content": user}]}
    if system:
        body["system"] = system
    data = _post(cfg.url + "/messages", {**headers, **cfg.headers}, {**body, **cfg.params}, timeout)
    text = "\n".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text").strip()
    stop = data.get("stop_reason")
    if stop == "refusal":
        why = ((data.get("stop_details") or {}).get("explanation") or "").strip()
        return (text + "\n\n" if text else "") + "[The model declined this request" + (f": {why}" if why else "") + "]"
    if not text:
        raise AIError(200, f"the model returned no text (stop_reason: {stop or 'unknown'})")
    return text + ("\n\n[output truncated at the token limit]" if stop == "max_tokens" else "")


def _openai(cfg, system, user, max_tokens, timeout) -> str:
    headers = {"content-type": "application/json"}
    if cfg.api_key:
        headers["authorization"] = f"Bearer {cfg.api_key}"
    msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": user}]
    body = {"model": cfg.model_id, "messages": msgs}
    # OpenAI's own API wants max_completion_tokens; compatible servers (Ollama, vLLM, Groq…) take max_tokens
    body["max_completion_tokens" if cfg.provider == "openai" else "max_tokens"] = max_tokens
    data = _post(cfg.url + "/chat/completions", {**headers, **cfg.headers}, {**body, **cfg.params}, timeout)
    choices = data.get("choices") or []
    if not choices:
        raise AIError(200, "the model returned no choices")
    msg = choices[0].get("message") or {}
    content = msg.get("content")
    if isinstance(content, list):   # some gateways return content parts
        content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
    text = (content or "").strip()
    reason = choices[0].get("finish_reason")
    if not text and msg.get("refusal"):
        return f"[The model declined this request: {msg['refusal']}]"
    if not text:
        raise AIError(200, f"the model returned no text (finish_reason: {reason or 'unknown'})")
    if reason == "content_filter":
        text += "\n\n[stopped by the provider's content filter]"
    return text + ("\n\n[output truncated at the token limit]" if reason == "length" else "")


def _gemini(cfg, system, user, max_tokens, timeout) -> str:
    headers = {"content-type": "application/json", "x-goog-api-key": cfg.api_key}
    body = {"contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"maxOutputTokens": max_tokens}}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    model = cfg.model_id if cfg.model_id.startswith("models/") else f"models/{cfg.model_id}"
    data = _post(f"{cfg.url}/{model}:generateContent", {**headers, **cfg.headers}, {**body, **cfg.params}, timeout)
    cands = data.get("candidates") or []
    if not cands:
        block = (data.get("promptFeedback") or {}).get("blockReason")
        if block:
            return f"[The model declined this request: {block}]"
        raise AIError(200, "the model returned no candidates")
    parts = (cands[0].get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if not p.get("thought")).strip()
    reason = cands[0].get("finishReason")
    if not text:
        if reason in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "RECITATION"):
            return f"[The model declined this request: {reason}]"
        raise AIError(200, f"the model returned no text (finishReason: {reason or 'unknown'})")
    return text + ("\n\n[output truncated at the token limit]" if reason == "MAX_TOKENS" else "")


_STYLES = {"anthropic": _anthropic, "openai": _openai, "gemini": _gemini}


def complete(cfg: AIConfig, system: str, user: str, max_tokens: int = 4096, timeout: int = 90) -> str:
    """One system + user turn to the configured model; returns its text. Raises AIError."""
    validate(cfg)
    try:
        return _STYLES[cfg.style](cfg, system, user, max_tokens, timeout)
    except AIError as e:
        raise AIError(e.status, _redact(e.reason, cfg)) from None


def test_connection(cfg: AIConfig, timeout: int = 20) -> str:
    try:
        complete(cfg, "", "Reply with the word OK.", max_tokens=16, timeout=timeout)
    except AIError as e:
        if e.status != 200:   # 200 = it answered but used the tiny test budget up (e.g. reasoning models): fine
            raise
    return f"Connected — {cfg.label()} responded."
