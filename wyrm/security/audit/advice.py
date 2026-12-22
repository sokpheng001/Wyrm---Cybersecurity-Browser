#------------------------------------------------------------------------------
# Wyrm — wyrm/security/audit/advice.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Remediation guidance and references per check, so scanner findings export as an actionable report."""
from __future__ import annotations

ADVICE = {
    "xss": ("Contextually output-encode all user-supplied data (HTML, attribute, JS, URL contexts); prefer a "
            "template engine with automatic escaping and add a strong Content-Security-Policy.",
            ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
             "https://owasp.org/www-community/attacks/xss/"]),
    "sqli": ("Use parameterised queries / prepared statements — never build SQL by string concatenation — and run "
             "the database with a least-privilege account.",
             ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"]),
    "nosqli": ("Don't build NoSQL queries from raw user input: validate/cast types (reject objects where a string "
               "is expected, so operators like $ne/$gt can't be injected), use the driver's parameterised query "
               "APIs, and never pass user data into $where or server-side JavaScript.",
               ["https://owasp.org/www-community/Injection_Flaws",
                "https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html"]),
    "csrf": ("Enforce an anti-CSRF token on every state-changing request (synchronizer-token or double-submit), "
             "reject requests whose token is missing or wrong, and set session cookies to SameSite=Lax/Strict.",
             ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"]),
    "jwt-none": ("Reject tokens whose header alg is 'none' and pin the expected algorithm server-side; verify every "
                 "JWT's signature with the correct key before trusting any claim. Never let the token choose the "
                 "algorithm.",
                 ["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"]),
    "jwt-weak-secret": ("Sign JWTs with a long, high-entropy random secret (or switch to asymmetric RS256/ES256 and "
                        "keep the private key off the verifier), rotate the key and invalidate old tokens, and never "
                        "ship a framework-default or example secret to production.",
                        ["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
                         "https://portswigger.net/web-security/jwt"]),
    "exposed-file": ("Don't deploy VCS metadata (.git/.svn), environment files (.env), editor/OS files (.DS_Store) "
                     "or backups to the web root; block them at the server and remove them from the document root. "
                     "Rotate any credentials that were exposed.",
                     ["https://owasp.org/www-community/attacks/Forced_browsing"]),
    "http-methods": ("Disable HTTP methods the app doesn't need (especially TRACE and WebDAV verbs like PUT/DELETE) "
                     "at the web server, and require authentication/authorization for any that stay.",
                     ["https://owasp.org/www-community/attacks/Cross_Site_Tracing"]),
    "xpathi": ("Don't build XPath expressions from raw input: use parameterised/precompiled XPath with variable "
               "binding, and validate/escape input. Prefer querying by a safe, typed key.",
               ["https://owasp.org/www-community/attacks/XPATH_Injection"]),
    "ldapi": ("Escape LDAP special characters in user input per RFC 4515 (use the platform's LDAP encoding helper), "
              "validate input against an allowlist, and bind/search with a least-privilege service account.",
              ["https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html"]),
    "ssti": ("Never pass user input into template source; use a logic-less/sandboxed template engine and pass user "
             "data only as context variables.",
             ["https://portswigger.net/web-security/server-side-template-injection"]),
    "llm-injection": ("Treat all model input as untrusted and never let it override system instructions: separate the "
                      "system prompt from user content, constrain the model with strict output schemas/allow-lists, "
                      "validate and sandbox any tool/agent actions it can trigger, and never render or execute model "
                      "output without encoding it. Keep a human in the loop for high-impact actions.",
                      ["https://genai.owasp.org/llm-top-10/",
                       "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html"]),
    "llm-output": ("Treat model output as untrusted data, exactly like user input: contextually HTML/JS-encode it "
                   "before rendering, never pass it to innerHTML/eval/a template without escaping, and constrain it "
                   "with an output schema or allow-list. A strong Content-Security-Policy limits the blast radius if "
                   "unsafe output slips through.",
                   ["https://genai.owasp.org/llmrisk/llm02-insecure-output-handling/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"]),
    "llm-system-prompt-leak": ("Don't rely on the system prompt staying secret: put no credentials, keys or hidden "
                               "business rules in it, enforce authorization server-side rather than in prompt text, "
                               "and add output filtering that refuses to echo the system/developer instructions.",
                               ["https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/"]),
    "traversal": ("Resolve requested paths against a fixed base directory and reject traversal sequences; prefer an "
                  "allow-list of permitted filenames rather than taking a path from the user.",
                  ["https://owasp.org/www-community/attacks/Path_Traversal"]),
    "open-redirect": ("Do not redirect to user-supplied URLs. Use an allow-list of destinations, or only relative "
                      "paths, and reject absolute/scheme-relative targets.",
                      ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"]),
    "crlf": ("Strip CR/LF characters from any value written into a response header; use the framework's header API "
             "(which rejects control characters) rather than building headers by hand.",
             ["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"]),
    "ssrf": ("Allow-list the outbound hosts the server may reach, block internal/link-local ranges (including cloud "
             "metadata 169.254.169.254), and re-validate after DNS resolution.",
             ["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"]),
    "cmdi": ("Avoid invoking a shell. Call programs with an argument array (no shell string), and strictly "
             "validate/allow-list any user input that reaches a command.",
             ["https://owasp.org/www-community/attacks/Command_Injection"]),
    "graphql-introspection": ("Disable GraphQL introspection in production, and enforce query depth/complexity "
                              "limits and field-level authorization so the schema and data aren't freely mapped.",
                              ["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"]),
    "graphql-batching": ("Enforce rate limiting on the number of operations and aliases per request, not just per "
                         "HTTP request: cap query depth/complexity and alias/batch count, disable array batching if "
                         "unused, and apply account-protection (lockout/throttling) on authentication and OTP "
                         "mutations so batched or aliased attempts can't bypass it.",
                         ["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
                          "https://portswigger.net/web-security/graphql"]),
    "graphql-suggestions": ("Disable field suggestions / \"Did you mean\" hints in the production GraphQL server "
                            "(most libraries have a flag to turn them off), alongside disabling introspection and "
                            "enforcing field-level authorization, so the schema can't be reconstructed from errors.",
                            ["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
                             "https://portswigger.net/web-security/graphql"]),
    "host-header": ("Don't build absolute URLs from the incoming Host / X-Forwarded-Host. Use a configured "
                    "canonical hostname, and validate the Host header against an allow-list of expected domains.",
                    ["https://portswigger.net/web-security/host-header"]),
    "web-cache-poisoning": ("Don't reflect unkeyed request headers (X-Forwarded-Scheme/Proto/Host, X-Original-URL, "
                            "etc.) into responses. Add every header that affects the response to the cache key, "
                            "strip unexpected forwarding headers at the edge, and mark user-influenced responses "
                            "Cache-Control: no-store / private.",
                            ["https://portswigger.net/web-security/web-cache-poisoning"]),
    "xxe": ("Disable external entities and DTDs in the XML parser (set a no-DTD / no-external-entities secure "
            "configuration for your language's parser) and don't echo parsed XML content back to the user.",
            ["https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"]),
    "cors": ("Don't reflect the request Origin. Validate it against a strict allow-list of trusted origins, never "
             "echo an arbitrary Origin or 'null', and only send Access-Control-Allow-Credentials: true for exact, "
             "explicitly allowed origins.",
             ["https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing",
              "https://portswigger.net/web-security/cors"]),
    "cache-deception": ("Make the cache key match what the origin actually serves: don't let a static file extension "
                        "(.css/.js/.png) in the path override Cache-Control, cache only genuinely static responses, "
                        "and mark authenticated/user-specific responses Cache-Control: private, no-store. Reject or "
                        "normalise bogus path suffixes at the origin so they don't return dynamic pages.",
                        ["https://portswigger.net/web-security/web-cache-deception",
                         "https://owasp.org/www-community/attacks/Cache_Deception"]),
    "mcp-tools-exposed": ("Require authentication on the MCP endpoint before tools/list or tools/call. Apply least "
                          "privilege to the tools the agent exposes, add human-in-the-loop confirmation for "
                          "state-changing or sensitive tools, and treat tool/resource results as untrusted input to "
                          "guard against prompt injection (OWASP LLM08 Excessive Agency, LLM01 Prompt Injection).",
                          ["https://genai.owasp.org/llmrisk/llm08-excessive-agency/",
                           "https://modelcontextprotocol.io/specification/basic/authorization"]),
    "cookie-injection": ("Never reflect user input into a Set-Cookie header. If a value must drive a cookie, "
                         "allow-list it and strip cookie metacharacters (; , = CR LF); set security-relevant cookies "
                         "server-side only, with Secure/HttpOnly/SameSite and __Host- prefixes.",
                         ["https://owasp.org/www-community/attacks/HTTP_Response_Splitting",
                          "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"]),
    "verbose-error": ("Return generic error pages to clients and log the details server-side; disable debug mode "
                      "and stack traces in production, and validate/normalise input so malformed values don't reach "
                      "an unhandled code path.",
                      ["https://owasp.org/www-community/Improper_Error_Handling"]),
    "ip-auth-bypass": ("Don't trust client-supplied forwarding headers (X-Forwarded-For, X-Real-IP, True-Client-IP) "
                       "for authentication or access control. Enforce auth server-side; only honour forwarding "
                       "headers from a known, trusted proxy and strip them at the edge otherwise.",
                       ["https://owasp.org/www-community/attacks/Spoofing",
                        "https://portswigger.net/web-security/access-control"]),
    "graphql-csrf": ("Only accept GraphQL operations over POST with an application/json content-type (not GET or "
                     "form-encoded), reject mutations sent over GET, and protect the endpoint with an anti-CSRF "
                     "token and SameSite cookies.",
                     ["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
                      "https://portswigger.net/web-security/csrf"]),
    "jsonp-xssi": ("Avoid JSONP: serve data as application/json via CORS with a strict origin allow-list instead of "
                   "wrapping it in a caller-supplied callback. If JSONP must stay, don't expose sensitive/"
                   "authenticated data through it and require an anti-CSRF token.",
                   ["https://owasp.org/www-community/attacks/Cross_Site_Scripting_Flaw",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"]),
    "nextjs-middleware-bypass": ("Upgrade Next.js to a patched release (15.2.3 / 14.2.25 / 13.5.9 / 12.3.5 or later) "
                                 "which rejects the internal x-middleware-subrequest header from clients. As defence "
                                 "in depth, strip x-middleware-subrequest at the edge/CDN, and don't rely on "
                                 "middleware alone for authorization — enforce access control in the route/handler "
                                 "too.",
                                 ["https://nvd.nist.gov/vuln/detail/CVE-2025-29927",
                                  "https://github.com/advisories/GHSA-f82v-jwr5-mffw"]),
    "passive": ("Harden the response: set the missing security headers, mark cookies Secure/HttpOnly, and avoid "
                "returning verbose errors or stack traces to clients.",
                ["https://owasp.org/www-project-secure-headers/"]),
}


def advice(check_key: str):
    """(remediation_text, [reference_urls]) for a check key; empty strings/list if unknown."""
    return ADVICE.get(check_key, ("", []))
