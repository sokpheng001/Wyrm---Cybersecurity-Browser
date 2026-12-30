#------------------------------------------------------------------------------
# Wyrm — wyrm/edition.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Product editions — a single source of truth for Standard vs Enterprise.

Info/positioning only: nothing here gates a feature. Every tool in this build
ships in the Standard edition. Enterprise rows describe team/org capabilities
that are planned, and the comparison marks them honestly as such so the in-app
Editions page never implies a feature exists before it does.
"""
from __future__ import annotations

# The edition this build identifies as. Standard is the open, single-user
# edition every hunter gets. (CI/packaging may override this for an Enterprise
# build once those capabilities exist.)
EDITION = "Standard"

ENTERPRISE = "Enterprise"
STANDARD = "Standard"

# One-line positioning for each edition, shown on the Editions page and badge.
TAGLINES = {
    STANDARD: "Everything one hunter needs — every tool, every report, no account.",
    ENTERPRISE: "Standard, plus team collaboration, governance and support for organizations.",
}

# Cell values: True = included, False = not included, or a short string such as
# "Planned" / "Basic" that is shown verbatim.
INCLUDED = True
NONE = False

# Comparison groups. Keep Standard honest (it really does include all tools) and
# mark Enterprise-only items that aren't built yet as "Planned".
_GROUPS: list[dict] = [
    {
        "name": "Testing toolkit",
        "rows": [
            {"cap": "All Security-panel tools (Repeater, proof tools, decoders…)",
             "std": INCLUDED, "ent": INCLUDED},
            {"cap": "Scanner suite (TLS, mail, takeover, content discovery, desync)",
             "std": INCLUDED, "ent": INCLUDED},
            {"cap": "Exploitation proof tools (Deserialize→RCE, File→RCE, CVE, spray)",
             "std": INCLUDED, "ent": INCLUDED},
            {"cap": "AI triage of findings",
             "std": INCLUDED, "ent": INCLUDED},
        ],
    },
    {
        "name": "Engagements & reporting",
        "rows": [
            {"cap": "Engagements, scope gating & findings", "std": INCLUDED, "ent": INCLUDED},
            {"cap": "Report export (PDF / HTML / Markdown) with PoC + retest checklist",
             "std": INCLUDED, "ent": INCLUDED},
            {"cap": "Custom report branding / templates", "std": NONE, "ent": "Planned"},
        ],
    },
    {
        "name": "Collaboration",
        "rows": [
            {"cap": "Shared team engagements", "std": NONE, "ent": "Planned"},
            {"cap": "Centralized findings across the team", "std": NONE, "ent": "Planned"},
            {"cap": "Role-based access control", "std": NONE, "ent": "Planned"},
        ],
    },
    {
        "name": "Governance & support",
        "rows": [
            {"cap": "Scope / authorization enforcement", "std": "Basic", "ent": "Planned (advanced)"},
            {"cap": "Audit log", "std": NONE, "ent": "Planned"},
            {"cap": "SSO / SAML", "std": NONE, "ent": "Planned"},
            {"cap": "Software updates", "std": INCLUDED, "ent": INCLUDED},
            {"cap": "Priority support", "std": NONE, "ent": "Planned"},
        ],
    },
]


def current() -> str:
    """The edition this build identifies as."""
    return EDITION


def is_enterprise() -> bool:
    return EDITION == ENTERPRISE


def badge() -> dict:
    """Short, fits-in-a-pill label + hover title for the edition badge."""
    return {
        "label": EDITION,
        "title": TAGLINES.get(EDITION, ""),
    }


def tagline(edition: str | None = None) -> str:
    return TAGLINES.get(edition or EDITION, "")


def comparison() -> list[dict]:
    """The Standard-vs-Enterprise capability groups (a fresh copy each call)."""
    return [{"name": g["name"], "rows": [dict(r) for r in g["rows"]]} for g in _GROUPS]


def cell_text(value) -> str:
    """Render a comparison cell value as display text ('Yes' / '—' / a string)."""
    if value is True:
        return "Yes"
    if value is False or value is None:
        return "\u2014"  # em dash
    return str(value)


def cell_kind(value) -> str:
    """A CSS-friendly class for a cell: 'yes', 'no', or 'soon'."""
    if value is True:
        return "yes"
    if value is False or value is None:
        return "no"
    return "soon"


if __name__ == "__main__":  # pragma: no cover
    import subprocess
    import sys
    raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q",
                                      "tests/test_edition.py"]))
