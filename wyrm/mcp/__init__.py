#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/__init__.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Wyrm MCP server: lets any MCP-capable AI client (Claude Code, Claude Desktop, Cursor, VS Code, local models
through an MCP client…) work alongside the tester inside an authorized engagement.

What the AI may do is decided by Wyrm, not by the model. Every tool has a tier:

    read    look at what the browser already has: engagement + scope, tabs, traffic, proxy history, site map,
            findings, page structure; local helpers (decode, JWT, hash id). No network traffic.
    probe   light, passive requests to IN-SCOPE hosts only (security headers/TLS grade, robots/sitemap, CORS and
            clickjacking checks, open a page) plus OSINT lookups for in-scope domains (crt.sh, Wayback, CVEs).
    draft   write into Wyrm for the human to review: findings marked "[AI draft]", a request pre-filled in
            Repeater. Nothing is sent to the target.
    active  send traffic the AI composed (replay a request, run an Audit scan). Off unless the user turns it on
            in Settings, IN-SCOPE only, rate limited, and every call needs the user's approval in the browser.

Never available, at any tier: out-of-scope targets, brute force / credential attacks, denial of service,
destructive or data-exfiltrating payloads, or anything in Tor and private windows.
"""
