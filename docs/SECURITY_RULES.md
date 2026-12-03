# BATATS Python Security Rules — Advanced SAST 2.0

Detection is local and deterministic through Semgrep. A finding indicates a configured pattern match, not proof of exploitability. No findings is not proof of security.

| Rule | CWE | Severity | Confidence | Coverage |
|---|---|---|---|---|
| SQL injection | CWE-89 | Error | High | SQL execution |
| OS command injection | CWE-78 | Error | High | shell execution |
| Dynamic code execution | CWE-95 | Error | High | eval / exec |
| Path traversal | CWE-22 | Error | Medium | filesystem access |
| Unsafe deserialization | CWE-502 | Error | High | pickle / YAML |
| Disabled TLS verification | CWE-295 | Warning | High | Requests |
| Weak MD5/SHA-1 | CWE-328 | Warning | Medium | hashlib |
| Unsafe HTML marking / XSS | CWE-79 | Error | Medium | MarkupSafe |
| SSRF | CWE-918 | Error | Medium | Requests / HTTPX |
| SSTI | CWE-1336 | Error | High | Flask / Jinja |
| XXE parser review | CWE-611 | Warning | Medium | lxml |
| Open redirect | CWE-601 | Warning | Medium | Flask / Django |
| ECB cipher mode | CWE-327 | Error | High | PyCryptodome |
| Hard-coded auth secret | CWE-798 | Error | Medium | request headers |
| Django direct object lookup / IDOR review | CWE-639 | Warning | Low | Django ORM |
| Flask debug enabled | CWE-489 | Warning | High | Flask |
| Insecure token randomness | CWE-330 | Warning | Medium | random calls assigned to token/secret/session-like identifiers |

## Framework-aware coverage

Targeted sources and sinks include Flask request objects, Django request.GET/POST and ORM lookups, FastAPI request.query_params, SQLAlchemy-style execute sinks, Requests, HTTPX, Jinja, MarkupSafe, lxml, and PyCryptodome. This is pattern-based coverage, not full framework semantic analysis.

## Confidence and triage

High confidence means a direct dangerous API or configuration was matched. Medium confidence requires context review. Low confidence is a heuristic and must never be presented as a confirmed vulnerability. In particular, a direct Django object lookup is only an authorization review signal: the rule cannot see all permission checks or custom queryset managers.

## Validation and known limitations

Run `npm run test:rules` with Semgrep installed. The regression corpus asserts rule ID, severity, and CWE for vulnerable samples and requires zero findings in the paired secure corpus. This is a regression benchmark, not a universal precision/recall measurement. Token-randomness detection is identifier-based and can miss values whose variable names do not indicate security use; ordinary random values are intentionally excluded. Custom wrappers, framework versions, dynamic dispatch, and validation outside the matched function can produce false negatives or false positives.
