#------------------------------------------------------------------------------
# Wyrm — wyrm/security/secrets.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""One shared secret detector for every tool (QA-H4).

Overview, Scanner/JS recon and the Audit passive checks all used to carry their own, drifting secret lists — the
same leak was reported with different names and severities, and the "generic secret" rule missed any identifier
that wasn't *exactly* the keyword (so SECRET_TOKEN / DB_PASSWORD / API_SECRET_KEY slipped through). This module
is the single source of truth: one PATTERNS list plus find_secrets(text), returning (name, matched, severity,
start, end). Callers keep their own output shape and redaction.
"""
from __future__ import annotations

import re

# Specific, high-signal brand patterns: (name, regex, severity, value_group). value_group is the regex group
# holding the secret itself (0 = the whole match), used for redaction and overlap de-duplication.
PATTERNS: list[tuple[str, "re.Pattern[str]", str, int]] = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high", 0),
    ("AWS secret access key", re.compile(r"(?i)aws.{0,20}['\"]([0-9a-z/+]{40})['\"]"), "high", 1),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high", 0),
    ("Google OAuth client secret", re.compile(r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b"), "high", 0),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"), "high", 0),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b"), "high", 0),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "high", 0),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"), "medium", 0),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"), "high", 0),
    ("Twilio API key", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "high", 0),
    ("SendGrid API key", re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b"), "high", 0),
    ("Mailgun API key", re.compile(r"\bkey-[0-9a-f]{32}\b"), "medium", 0),
    ("GitLab personal access token", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20}\b"), "high", 0),
    ("npm access token", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b"), "high", 0),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-[0-9A-Za-z_\-]{20,}|[0-9A-Za-z]{48})\b"), "high", 0),
    ("Shopify access token", re.compile(r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b"), "high", 0),
    ("Square access token", re.compile(r"\bsq0(?:atp|csp)-[0-9A-Za-z_\-]{22,}\b"), "high", 0),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[0-9A-Za-z_\-]{32,33}\b"), "medium", 0),
    ("Anthropic API key", re.compile(r"\bsk-ant-(?:api\d{2}-)?[0-9A-Za-z_\-]{80,}\b"), "high", 0),
    ("Hugging Face token", re.compile(r"\bhf_[0-9A-Za-z]{34,}\b"), "high", 0),
    ("Postman API key", re.compile(r"\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b"), "high", 0),
    ("Databricks token", re.compile(r"\bdapi[0-9a-f]{32}\b"), "high", 0),
    ("DigitalOcean token", re.compile(r"\bdop_v1_[0-9a-f]{64}\b"), "high", 0),
    ("PyPI upload token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}\b"), "high", 0),
    ("Groq API key", re.compile(r"\bgsk_[0-9A-Za-z]{52}\b"), "high", 0),
    ("xAI (Grok) API key", re.compile(r"\bxai-[0-9A-Za-z]{40,}\b"), "high", 0),
    ("Perplexity API key", re.compile(r"\bpplx-[0-9A-Za-z]{40,}\b"), "high", 0),
    ("Replicate API token", re.compile(r"\br8_[0-9A-Za-z]{37,40}\b"), "high", 0),
    ("LangSmith API key", re.compile(r"\blsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}\b"), "high", 0),
    ("Stripe restricted key", re.compile(r"\brk_(?:live|test)_[0-9A-Za-z]{20,}\b"), "high", 0),
    ("Slack app-level token", re.compile(r"\bxapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-f0-9]+\b"), "high", 0),
    ("Figma personal access token", re.compile(r"\bfigd_[0-9A-Za-z_\-]{40,}\b"), "high", 0),
    ("Linear API key", re.compile(r"\blin_api_[0-9A-Za-z]{40,}\b"), "high", 0),
    ("Doppler token", re.compile(r"\bdp\.(?:pt|st|ct|sa|scim|audit)\.[0-9A-Za-z]{40,44}\b"), "high", 0),
    ("Grafana service-account token", re.compile(r"\bglsa_[0-9A-Za-z]{32}_[0-9A-Fa-f]{8}\b"), "high", 0),
    ("Sentry DSN", re.compile(r"https://[0-9a-f]{32}@(?:o\d+\.ingest\.)?(?:[a-z0-9\-]+\.)?sentry\.io/\d+"), "medium", 0),
    # Discord bot token: three base64url parts; first starts M/N/O (a base64 snowflake), so it can't collide with a
    # JWT (those start 'eyJ') — the leading-char + segment lengths keep this from matching ordinary dotted tokens.
    ("Discord bot token", re.compile(r"\b[MNO][A-Za-z\d_\-]{23}\.[A-Za-z\d_\-]{6}\.[A-Za-z\d_\-]{27,38}\b"), "medium", 0),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "high", 0),
    # Crypto / web3 wallet secrets. These formats are self-delimiting enough to avoid matching ordinary hashes.
    ("Bitcoin WIF private key", re.compile(r"\b5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b"), "high", 0),          # uncompressed WIF (51 chars)
    ("Extended private key (xprv)", re.compile(r"\bxprv[0-9A-Za-z]{107,112}\b"), "high", 0),            # BIP32 master priv
    # EVM/Ethereum private key — only when a 'private key' label is right next to a 64-hex value (bare 64-hex is a
    # SHA-256 digest far more often than a key, so the label is required to keep this high-confidence).
    ("Ethereum private key",
     re.compile(r"(?i)priv(?:ate)?[_-]?key\W{0,4}(?:0x)?([a-f0-9]{64})\b"), "high", 1),
]

# Generic rule: an identifier that CONTAINS a secret keyword (with any prefix/suffix word chars — the bug that
# QA-H4 fixes), then an optional quote, an assignment, and a quoted value of 8+ non-space chars.
# To stay linear-time on hostile input (no ReDoS), the regex only takes the whole identifier-ish run (word chars
# and '-', starting where the run starts) plus the assignment; _has_secret_keyword() then checks the run the way
# the old `[A-Za-z0-9_]*KEYWORD[A-Za-z0-9_]*` prefix/suffix did. Only the value (group 2) is reported.
_GENERIC = re.compile(
    r"""(?ix)
    (?<![a-z0-9_-])([a-z0-9_-]+)                    # identifier run (group 1), e.g. PREFIX_SECRET_SUFFIX
    ["']?\s*[:=]\s*["']([^"'\s]{8,})["']            # = "value" (group 2)
    """)
_KEYWORD = re.compile(r"(?i)secret|token|passw(?:or)?d|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret")
_DASHED_KEYWORD = re.compile(r"(?i)(?:api|access|private)-key|client-secret")


def _has_secret_keyword(ident: str) -> bool:
    """True if `ident` ends in `KEYWORD[A-Za-z0-9_]*`, i.e. it holds a keyword with no '-' after it (word chars
    may come before it: the old regex could start anywhere inside the run)."""
    dash = ident.rfind("-")
    if _KEYWORD.search(ident, dash + 1):
        return True   # a keyword after the last '-' (or anywhere, when there is no '-')
    # …or a dashed keyword ("api-key", "client-secret", …) whose '-' is that last one
    return dash > 0 and any(k.start() < dash < k.end() for k in _DASHED_KEYWORD.finditer(ident, max(0, dash - 7)))


# Obvious placeholders that aren't real secrets.
_PLACEHOLDER = re.compile(
    r"(?ix)^(?:x+|changeme\d*|placeholder|example[\w-]*|your[_-][\w-]*|[\w-]*_here|<.*>|\$\{.*\}"
    r"|process\.env[\w.]*|null|none|undefined|true|false)$")

_GENERIC_SEVERITY = "medium"
_GENERIC_NAME = "Hard-coded secret"


def find_secrets(text: str):
    """[(name, matched, severity, start, end)] for secrets in `text`, de-duplicated and position-sorted."""
    if not text:
        return []
    out: list[tuple[str, str, str, int, int]] = []
    taken: list[tuple[int, int]] = []

    def overlaps(s: int, e: int) -> bool:
        return any(s < te and e > ts for ts, te in taken)

    for name, rx, sev, grp in PATTERNS:
        for m in rx.finditer(text):
            s, e = m.span(grp)
            if overlaps(s, e):
                continue
            taken.append((s, e))
            out.append((name, m.group(grp), sev, s, e))
    pos = 0
    while m := _GENERIC.search(text, pos):
        if not _has_secret_keyword(m.group(1)):
            pos = m.end(1)   # not a secret name; the next match can't start inside this identifier run
            continue
        pos = m.end()
        s, e = m.span(2)
        val = m.group(2)
        if overlaps(s, e) or _PLACEHOLDER.match(val):
            continue
        taken.append((s, e))
        out.append((_GENERIC_NAME, val, _GENERIC_SEVERITY, s, e))
    out.sort(key=lambda t: t[3])
    return out
