#------------------------------------------------------------------------------
# Wyrm — wyrm/security/secretlive.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Opt-in, read-only liveness validation for a detected secret.

A leak report is far stronger when it separates a *live* key from a dead string. For the providers below, Wyrm can
make ONE read-only identity call — the key's own "who am I" endpoint — and read the result:

  * **live**   — the provider accepted the key (it still works: a real, exploitable leak).
  * **dead**   — the provider rejected it (revoked/invalid: note it, lower the severity).
  * **unknown**— couldn't tell (network error, rate limit, unexpected status).
  * **unsupported** — no safe validation endpoint wired for this secret type.

SECURITY / PRIVACY: the key is sent ONLY to its own provider's API (e.g. a GitHub token to api.github.com), never
to any third party, and the call is read-only (it reads identity/scope, it never spends, writes or deletes). This
is opt-in — the UI asks before validating, because it does send the key over the network, to its owner.

Pure of I/O: :func:`liveness_request` builds the request and :func:`interpret` reads the status; :func:`check`
wires them to a caller-supplied ``http`` callback so the logic is fully unit-tested without network access.
"""
from __future__ import annotations

# method, url, headers (values may contain the literal "{key}"), and the statuses that mean the key works/was
# rejected. Where the provider always returns 200 and signals validity in the body (Slack), a live_body/dead_body
# substring is used instead. Every url is the provider's OWN domain — the key never goes anywhere else.
PROVIDERS = {
    "GitHub token": {"method": "GET", "url": "https://api.github.com/user",
                     "headers": {"Authorization": "Bearer {key}", "User-Agent": "Wyrm", "Accept": "application/vnd.github+json"},
                     "live": (200,), "dead": (401,)},
    "GitLab personal access token": {"method": "GET", "url": "https://gitlab.com/api/v4/user",
                                     "headers": {"PRIVATE-TOKEN": "{key}"}, "live": (200,), "dead": (401,)},
    "Stripe secret key": {"method": "GET", "url": "https://api.stripe.com/v1/account",
                          "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "OpenAI API key": {"method": "GET", "url": "https://api.openai.com/v1/models",
                       "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "Anthropic API key": {"method": "GET", "url": "https://api.anthropic.com/v1/models",
                          "headers": {"x-api-key": "{key}", "anthropic-version": "2023-06-01"},
                          "live": (200,), "dead": (401,)},
    "Groq API key": {"method": "GET", "url": "https://api.groq.com/openai/v1/models",
                     "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "Hugging Face token": {"method": "GET", "url": "https://huggingface.co/api/whoami-v2",
                           "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "SendGrid API key": {"method": "GET", "url": "https://api.sendgrid.com/v3/scopes",
                         "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "DigitalOcean token": {"method": "GET", "url": "https://api.digitalocean.com/v2/account",
                           "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "npm access token": {"method": "GET", "url": "https://registry.npmjs.org/-/whoami",
                         "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "Postman API key": {"method": "GET", "url": "https://api.getpostman.com/me",
                        "headers": {"X-Api-Key": "{key}"}, "live": (200,), "dead": (401,)},
    "Replicate API token": {"method": "GET", "url": "https://api.replicate.com/v1/account",
                            "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "Slack token": {"method": "POST", "url": "https://slack.com/api/auth.test",
                    "headers": {"Authorization": "Bearer {key}"}, "live": (200,),
                    "live_body": '"ok":true', "dead_body": '"ok":false'},
    "Figma personal access token": {"method": "GET", "url": "https://api.figma.com/v1/me",
                                    "headers": {"X-Figma-Token": "{key}"}, "live": (200,), "dead": (401, 403)},
    "Discord bot token": {"method": "GET", "url": "https://discord.com/api/v10/users/@me",
                          "headers": {"Authorization": "Bot {key}"}, "live": (200,), "dead": (401,)},
    "Doppler token": {"method": "GET", "url": "https://api.doppler.com/v3/me",
                      "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
    "xAI (Grok) API key": {"method": "GET", "url": "https://api.x.ai/v1/api-key",
                           "headers": {"Authorization": "Bearer {key}"}, "live": (200,), "dead": (401,)},
}

# Several detector labels share one provider endpoint.
_ALIASES = {
    "GitHub fine-grained token": "GitHub token",
    "Stripe restricted key": "Stripe secret key",   # same /v1/account identity call (a valid but narrowly-scoped
    #                                                  restricted key may return 403 -> 'unknown', never a false dead)
}


def _spec(label: str):
    return PROVIDERS.get(_ALIASES.get(label, label))


def supported() -> list[str]:
    """Secret labels that can be validated (plus the aliases that map onto them), sorted."""
    return sorted(set(PROVIDERS) | set(_ALIASES))


def liveness_request(label: str, key: str) -> dict | None:
    """The read-only identity request to validate a key of this type: ``{method, url, headers}`` — or None if no
    safe endpoint is wired. The key is substituted into the headers; the url is always the provider's own domain."""
    spec = _spec(label)
    if spec is None:
        return None
    headers = {k: v.replace("{key}", key) for k, v in spec["headers"].items()}
    return {"method": spec["method"], "url": spec["url"], "headers": headers}


def interpret(label: str, status, text: str = "") -> str:
    """Read a validation response into 'live' / 'dead' / 'unknown' (or 'unsupported' for an unknown label)."""
    spec = _spec(label)
    if spec is None:
        return "unsupported"
    text = text or ""
    if "live_body" in spec:                       # provider signals validity in the body, not the status
        if status in spec["live"] and spec["live_body"] in text:
            return "live"
        if spec.get("dead_body") and spec["dead_body"] in text:
            return "dead"
        return "unknown"
    if status in spec["live"]:
        return "live"
    if status in spec.get("dead", ()):
        return "dead"
    return "unknown"


def check(label: str, key: str, http) -> str:
    """Validate a key via ``http(method, url, headers) -> {"status", "text"}`` (or None). Returns
    'live' / 'dead' / 'unknown' / 'unsupported'. The caller gates this behind an explicit opt-in."""
    req = liveness_request(label, key)
    if req is None:
        return "unsupported"
    try:
        r = http(req["method"], req["url"], req["headers"])
    except Exception:  # noqa: BLE001 - a transport error is just 'unknown', never a crash
        return "unknown"
    if not r:
        return "unknown"
    return interpret(label, r.get("status"), r.get("text", ""))
