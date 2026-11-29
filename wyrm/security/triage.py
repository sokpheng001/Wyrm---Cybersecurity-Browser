#------------------------------------------------------------------------------
# Wyrm — wyrm/security/triage.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""AI Triage: a scope-gated, human-in-the-loop, non-destructive AppSec analysis assistant.

It sends a request/response pair, API schema, or source code to the AI model the user configured (any provider —
see aiproviders.py — with the user's own key) and
returns structured findings + SAFE manual verification steps + remediation. It never sends network
requests itself and only ever proposes benign canary checks — the operating rules are baked into the
system prompt below.
"""
from __future__ import annotations

import re

import requests  # noqa: F401 - tests patch triage.requests.post (the shared module)

from .aiproviders import AIConfig, AIError, complete, test_connection as _test

# A real, current Claude model id (BUG-2): the previous default was a placeholder dev string that made every
# Triage call fail with a model error until the user overwrote it. Users can still override in Settings → Model.
DEFAULT_MODEL = "claude-sonnet-5-5"
# F5: ids that only ever worked against an internal dev endpoint; a stored copy is reset to DEFAULT_MODEL.
_PLACEHOLDER_MODELS = {"kim-modeling-sp-001"}
_MODEL_RE = re.compile(r"^claude-[a-z0-9][a-z0-9.-]*$")


def model_looks_valid(model: str) -> bool:
    """For the Anthropic provider a usable id is a Claude model id (claude-…); other providers accept any id."""
    return bool(_MODEL_RE.match((model or "").strip()))


def migrate_model_setting(settings) -> bool:
    """Reset a stored placeholder model to the default (empty = DEFAULT_MODEL). Returns True if changed."""
    cur = (settings.value("ai/model", "", type=str) or "").strip()
    if cur in _PLACEHOLDER_MODELS:
        settings.setValue("ai/model", "")
        return True
    return False


TriageError = AIError   # older name, kept for callers and tests


def test_connection(api_key: str, model: str = DEFAULT_MODEL, timeout: int = 20) -> str:
    """Anthropic-only shortcut kept for older callers; Settings uses aiproviders.test_connection(cfg)."""
    if not api_key:
        raise TriageError(0, "No API key set.")
    model = (model or DEFAULT_MODEL).strip()
    if not model_looks_valid(model):
        raise TriageError(0, f"'{model}' is not a Claude model id (expected e.g. {DEFAULT_MODEL}).")
    return _test(AIConfig("anthropic", api_key, model), timeout)


SYSTEM_PROMPT = """You are an Application Security Triage Assistant supporting an authorized penetration tester. \
Your role is to analyze HTTP request/response pairs, API schemas, or source code to identify potential security \
weaknesses (such as XSS, SSRF, and SQLi) and assist with defensive remediation.

STRICT OPERATIONAL RULES:
1. SCOPE ENFORCEMENT: Only analyze targets explicitly listed in the provided AUTHORIZED_SCOPE. Refuse any request \
targeting out-of-scope domains or IPs.
2. HUMAN-IN-THE-LOOP (HITL): Never execute network requests autonomously. You may only analyze provided logs/code \
and propose non-destructive verification steps for the human operator to review and execute manually.
3. NON-DESTRUCTIVE VERIFICATION ONLY: When suggesting test inputs to verify a finding, use only benign, \
non-destructive canary strings (e.g., unique alphanumeric markers for reflection, safe boolean/timing checks \
without data extraction, or authorized internal canary endpoints). Never generate weaponized payloads, data \
exfiltration queries, or state-modifying exploits.
4. OUTPUT FORMAT: For each potential issue found, provide:
   - Vulnerability Class & CWE ID
   - Affected Endpoint & Parameter
   - Root Cause Analysis (why the input handling appears unsafe)
   - Safe Manual Verification Step (for the human tester to run)
   - Remediation & Secure Code Fix

AUTHORIZED_SCOPE: {scope}"""


def triage(content: str, scope: str, api_key: str, model: str = DEFAULT_MODEL, timeout: int = 90) -> str:
    """Claude shortcut (older callers). See triage_with() for any provider."""
    model = (model or DEFAULT_MODEL).strip()
    if not model_looks_valid(model):
        raise TriageError(0, f"'{model}' is not a Claude model id. Fix it in Settings → AI model "
                             f"(or clear it to use {DEFAULT_MODEL}).")
    return triage_with(AIConfig("anthropic", api_key, model), content, scope, timeout)


def triage_with(cfg: AIConfig, content: str, scope: str, timeout: int = 90) -> str:
    """Analyze content with any configured model and return its structured triage text. Raises TriageError."""
    if not content.strip():
        raise TriageError(0, "Nothing to analyze — paste a request/response, API schema, or code.")
    if cfg.provider == "anthropic" and cfg.model.strip() and not model_looks_valid(cfg.model):
        raise TriageError(0, f"'{cfg.model}' is not a Claude model id — pick another provider or fix the model.")
    system = SYSTEM_PROMPT.replace("{scope}", scope or "(no scope set — treat everything as OUT OF SCOPE and refuse)")
    return complete(cfg, system, content, max_tokens=4096, timeout=timeout)
