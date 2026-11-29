#------------------------------------------------------------------------------
# Wyrm — wyrm/mcp/prompts.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""MCP prompts: step-by-step ethical-hacking playbooks an AI client can load (prompts/list → prompts/get).
They make any model use Wyrm's tools in a sensible order: context → captured data → passive probes → one
verified hypothesis at a time → honest draft findings → report."""
from __future__ import annotations

_RULES = ("Stay inside the engagement scope, use benign canaries only, never brute force or run destructive / "
          "exfiltrating payloads, and give active tools a clear `reason` for the tester.")

PROMPTS = [
    {
        "name": "kickoff",
        "title": "Engagement kickoff & recon plan",
        "description": "Confirm scope, gather what Wyrm already knows, run passive recon and propose a test plan.",
        "arguments": [{"name": "focus", "description": "Optional focus, e.g. 'the API' or 'auth flows'",
                       "required": False}],
        "template": f"""Act as my web penetration-testing co-pilot in Wyrm. {_RULES}

1. Call wyrm_get_context. If there is no engagement scope, stop and tell me how to create one.
2. Summarize the scope in one line, and list in-scope tabs.
3. Call wyrm_site_map and wyrm_list_findings to see what is already known.
4. For each in-scope apex domain: wyrm_recon_subdomains, then wyrm_recon_wayback (limit 300). Point out
   interesting hosts (admin, api, dev, staging, legacy) and URLs (old API versions, file params, debug pages).
5. For the main in-scope URL(s): wyrm_analyze_page and wyrm_discover.
6. Produce a prioritized test plan as a table: area, hypothesis (vulnerability class + why), evidence so far,
   next Wyrm tool to use. Focus: {{focus}}.
Keep it concise. Do not send active requests yet.""",
    },
    {
        "name": "triage_traffic",
        "title": "Find attack surface in captured traffic",
        "description": "Go through proxy history and rank the requests most worth manual testing.",
        "arguments": [{"name": "host", "description": "Optional host to focus on", "required": False}],
        "template": f"""Review the traffic Wyrm captured and find where to test. {_RULES}

1. wyrm_get_context, then wyrm_list_proxy_history (host: "{{host}}", limit 200). If the proxy is off, tell me
   to turn it on in Security panel → Proxy and to browse the app (log in, use every feature) first.
2. Use the tags to shortlist: object-id (IDOR?), url/redirect param, reflects input, verbose error, file upload,
   auth header, state-changing method, graphql. Open the best 10-15 with wyrm_get_flow.
3. For each, state the concrete hypothesis (e.g. "orderId is sequential and the response has no ownership
   check → BOLA/IDOR, CWE-639"), what in the flow supports it, and the smallest safe check to confirm it.
4. Output a ranked table (likelihood × impact). Ask before running any active check.""",
    },
    {
        "name": "verify_finding",
        "title": "Safely verify one hypothesis",
        "description": "Confirm or rule out one suspected vulnerability with the minimum, benign traffic.",
        "arguments": [{"name": "hypothesis", "description": "What you suspect, e.g. 'XSS in q on /search'",
                       "required": True},
                      {"name": "flow_id", "description": "Captured flow to start from (optional)", "required": False}],
        "template": f"""Verify this hypothesis: {{hypothesis}} (starting flow id: {{flow_id}}). {_RULES}

1. Read the baseline with wyrm_get_flow (or find it with wyrm_list_proxy_history).
2. Design the smallest benign test: a unique canary like wyrm{{random}} for reflection (then check the exact
   context: HTML body, attribute, script, URL), arithmetic for template injection (e.g. {{{{7*7}}}} → 49), a
   harmless boolean pair or a delay of at most 5 s for injection, another user's id that I own for IDOR.
3. Send it with wyrm_send_request (flow_id + only the changed field) and a specific reason. Compare with the
   baseline: status, length, the canary's context, timing. One request at a time; stop after 5 attempts.
4. Optionally run wyrm_run_audit (intensity fast) on the same flow and poll wyrm_get_job.
5. Conclude: confirmed / not reproducible / needs the tester (and why). If confirmed, file it with
   wyrm_add_finding: CWE, affected URL + parameter, reproduction steps, request/response evidence, impact,
   confidence, remediation.""",
    },
    {
        "name": "page_review",
        "title": "Security review of the open page",
        "description": "Passive review of the page in the current tab: headers, forms, scripts, client-side risks.",
        "arguments": [],
        "template": f"""Review the page open in my current Wyrm tab. {_RULES}

1. wyrm_get_page (include_html true, max_html 15000). If it's not in scope, say so and stop.
2. wyrm_analyze_page on its URL; wyrm_clickjacking_test; wyrm_cors_test on any API endpoints it calls.
3. Look at forms (CSRF tokens, autocomplete on secrets, methods), inline scripts and script URLs (DOM-XSS sinks
   like innerHTML/document.write/eval fed by location/postMessage, secrets, hidden endpoints), third-party
   scripts without SRI, and storage keys holding tokens.
4. Report each issue with severity, evidence and a fix. File only well-supported ones with wyrm_add_finding.""",
    },
    {
        "name": "write_report",
        "title": "Draft the engagement report",
        "description": "Turn the engagement's findings into a clear report with an executive summary.",
        "arguments": [{"name": "audience", "description": "e.g. 'developers' or 'management'", "required": False,
                       "default": "a technical team"}],
        "template": f"""Write the penetration-test report for this Wyrm engagement, for {{audience}}. {_RULES}

1. wyrm_get_context and wyrm_list_findings. Flag [AI draft] findings the tester hasn't accepted yet, and list
   them separately as "to review" rather than in the main report.
2. Executive summary (scope, dates if known, overall risk, top 3 issues in plain language).
3. Findings table sorted by severity, then one section per finding: title, severity with a one-line
   justification, CWE, affected URL/parameter, description, reproduction steps, evidence, impact, remediation.
4. Positive observations and recommended next steps. Don't invent findings or evidence.""",
    },
]
