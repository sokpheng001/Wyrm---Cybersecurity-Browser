#------------------------------------------------------------------------------
# Wyrm — wyrm/security/safexml.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Safe XML parsing for untrusted documents (RSS/Atom feeds, sitemaps, API responses, scanner output).

Wyrm fetches and parses XML from targets and third-party sources that an attacker may control. The stdlib
``xml.etree.ElementTree`` parser accepts a DOCTYPE/DTD, which is the gateway to two classic attacks:

* **Entity-expansion / "billion laughs" DoS** — nested internal entities expand to gigabytes and exhaust CPU/RAM.
* **XXE (XML external entity)** — a ``SYSTEM``/``PUBLIC`` entity pulls in local files or triggers SSRF.

Both attacks *require* a DOCTYPE declaration to define the entities, so rejecting any document that contains one
blocks them completely. Legitimate RSS, Atom, sitemap and nmap XML never carry a DOCTYPE, so this costs nothing in
practice while removing the attack surface — and it needs no third-party dependency (defusedxml is not bundled).

Use :func:`fromstring` in place of ``ET.fromstring`` for anything that did not originate inside Wyrm itself.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

# A DOCTYPE may only appear in the prolog, but scan the whole document to be safe. XML spec spells the keyword in
# upper case; we match case-insensitively so an odd-cased variant can't slip past.
_DOCTYPE = re.compile(rb"<!DOCTYPE", re.IGNORECASE)


class XMLSecurityError(ValueError):
    """Raised when untrusted XML carries a DOCTYPE/DTD (potential billion-laughs / XXE payload)."""


def _reject_doctype(raw: bytes) -> None:
    if _DOCTYPE.search(raw):
        raise XMLSecurityError("XML DOCTYPE/DTD is not allowed from an untrusted source")


def fromstring(data: str | bytes) -> ET.Element:
    """Parse ``data`` like ``ET.fromstring``, but refuse any document that declares a DOCTYPE/DTD.

    Raises :class:`XMLSecurityError` for a DTD-bearing document and ``ET.ParseError`` for malformed XML, so
    existing callers that already guard XML parsing keep working unchanged.
    """
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else bytes(data)
    _reject_doctype(raw)
    return ET.fromstring(data)
