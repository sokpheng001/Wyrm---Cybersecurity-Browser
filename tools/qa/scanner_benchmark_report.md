# Wyrm scanner benchmark

Target: deliberately-vulnerable + safe local fixture (benchlab). Cases: 29.

- **Detected (TP):** 29/29
- **Missed (FN):** 0
- **False positives (FP):** 0

| Case | Check | Detected (vuln) | False positive (safe) |
|---|---|:--:|:--:|
| reflected XSS | `xss` | yes | none |
| SQL injection (error) | `sqli` | yes | none |
| SSTI | `ssti` | yes | none |
| path traversal | `traversal` | yes | none |
| open redirect | `open-redirect` | yes | none |
| CRLF / header injection | `crlf` | yes | none |
| CORS misconfiguration | `cors` | yes | none |
| host-header injection | `host-header` | yes | none |
| cookie injection | `cookie-injection` | yes | none |
| verbose error (induced) | `verbose-error` | yes | none |
| IP-based ACL bypass | `ip-auth-bypass` | yes | none |
| JSONP / XSSI | `jsonp-xssi` | yes | none |
| GraphQL introspection | `graphql-introspection` | yes | none |
| GraphQL batching | `graphql-batching` | yes | none |
| GraphQL suggestions | `graphql-suggestions` | yes | none |
| GraphQL CSRF (GET) | `graphql-csrf` | yes | none |
| JWT alg:none | `jwt-none` | yes | none |
| JWT weak secret | `jwt-weak-secret` | yes | none |
| sensitive file (.git) | `exposed-file` | yes | none |
| dangerous HTTP method (TRACE) | `http-methods` | yes | none |
| LLM prompt injection | `llm-injection` | yes | none |
| LLM insecure output (LLM02) | `llm-output` | yes | none |
| LLM system-prompt leak (LLM07) | `llm-system-prompt-leak` | yes | none |
| passive: missing security headers | `Missing` | yes | none |
| passive: version disclosure | `version disclosure` | yes | none |
| passive: weak cookie flags | `without` | yes | none |
| passive: CSP bypassable host | `gadget host` | yes | none |
| passive: secrets in HTML comment | `comment` | yes | none |
| passive: reverse tabnabbing | `tabnabbing` | yes | none |
