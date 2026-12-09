#------------------------------------------------------------------------------
# Wyrm — wyrm/security/severity.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Canonical severity levels and the default severities for the checks that several tools share (QA-M1).

Overview (analyzer), Scanner (webchecks) and Audit (passive) each used to pick their own severity for the same
weakness — a missing CSP was medium in one and low in another, and labels were shown as 'medium' / 'MEDIUM' /
'WARNING'. This module is the single source of truth: DEFAULTS for the shared header/cookie checks, and title()
for consistent display.
"""
from __future__ import annotations

LEVELS = ("critical", "high", "medium", "low", "info")

# Default severities for the header/cookie weaknesses reported by more than one tool.
DEFAULTS = {
    "missing-csp": "medium",
    "missing-clickjacking": "medium",
    "missing-hsts": "medium",
    "missing-nosniff": "low",
    "cookie-no-secure": "medium",
    "cookie-no-httponly": "low",
    "cookie-no-samesite": "low",
    "cookie-samesite-none-insecure": "medium",
    "missing-referrer-policy": "info",
    "weak-referrer-policy": "low",
    "missing-permissions-policy": "info",
    "missing-coop": "info",
    "cors-null-credentialed": "high",
    "cors-wildcard-credentials": "medium",
    "cors-null": "low",
    "private-ip-disclosure": "low",
    "cacheable-sensitive": "medium",
    "debug-endpoint": "medium",
    "source-map": "low",
    "path-disclosure": "low",
    "sql-error": "medium",
    "sensitive-url-param": "low",
    "llm-surface": "info",
    "baas-firebase": "low",
    "baas-supabase": "info",
    "open-bucket": "medium",
    "oauth-implicit": "medium",
    "oauth-no-state": "low",
    "oauth-no-pkce": "low",
    "graphql-endpoint": "info",
    "graphql-introspection-exposed": "medium",
    "insecure-deserialization": "high",
    "vulnerable-js-library": "medium",
    "sri-missing": "low",
    "mcp-endpoint": "info",
    "api-docs-exposed": "low",
    "insecure-websocket": "medium",
    "websql-token-in-storage": "low",
    "metrics-exposed": "low",
    "csp-report-only": "low",
    "weak-csp": "medium",
    "csp-no-base-uri": "low",
    "csp-bypassable-host": "medium",
    "csp-no-object-src": "low",
    "weak-hsts": "low",
    "hsts-no-subdomains": "low",
    "cookie-prefix": "low",
    "server-version": "info",
    "powered-by": "info",
    "reverse-tabnabbing": "low",
    "password-autocomplete": "low",
    "html-comment-sensitive": "medium",
    "cookie-broad-domain": "low",
    "cors-no-vary": "low",
    "tech-stack": "info",
    "framework-dev-mode": "medium",
}


def default(key: str) -> str:
    return DEFAULTS.get(key, "info")


def title(sev: str) -> str:
    """Display form of a severity in Title case: 'medium' -> 'Medium'. Unknown values are returned unchanged."""
    s = (sev or "").lower()
    return s.title() if s in LEVELS else (sev or "")


def rank(sev: str) -> int:
    """Sort key: critical=0 … info=4, unknown last."""
    s = (sev or "").lower()
    return LEVELS.index(s) if s in LEVELS else len(LEVELS)
