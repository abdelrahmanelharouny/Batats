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
| Framework HTML response XSS | CWE-79 | Error | Medium | Django HttpResponse / Starlette HTMLResponse |
| Framework template compilation / SSTI | CWE-1336 | Error | High | Jinja2 / Django dynamic template constructors |
| Permissive CORS | CWE-942 | Warning | Medium | Django / Flask-CORS / Starlette middleware |

## Framework-aware coverage

Taint sources for the core injection rules include common Flask request accessors, Django GET/POST, FastAPI query/path parameters, request headers/body/cookies, and direct input calls. Covered sinks include DB-API/SQLAlchemy/Django raw SQL execution, shell execution, dynamic evaluation, filesystem and framework file responses, and pickle/YAML/JSONPickle/Dill deserialization. SSRF includes direct Requests/HTTPX calls and common client/session constructors. Redirect sinks cover Flask, Django, and Starlette/FastAPI. Template sinks cover Flask render_template_string and dynamic Jinja/Django compilation.

Framework response XSS rules model Django HttpResponse and Starlette HTMLResponse. Escaping calls such as html.escape, MarkupSafe escape, and Django escape are modeled as sanitizers for HTML contexts. Path traversal rules model secure_filename and safe_join; command injection rules model shlex.quote. Sanitization is context-specific: an HTML escape does not make a value safe for SQL, shell, URL, or template-source contexts.

This remains a deliberately bounded pattern set. It is not full framework semantic or whole-program analysis, does not model every alias, wrapper, dependency-injection path, middleware, ORM abstraction, HTTP client session, or custom sanitizer, and does not claim exhaustive coverage.

## Confidence and triage

High confidence means a direct dangerous API or configuration was matched. Medium confidence requires context review. Low confidence is a heuristic and must never be presented as a confirmed vulnerability. In particular, a direct Django object lookup is only an authorization review signal: the rule cannot see all permission checks or custom queryset managers.

## Validation and known limitations

Run `npm run test:rules` with Semgrep installed. The validator checks that all 20 rules have unique IDs and required metadata, asserts expected rule ID, severity, and CWE on vulnerable samples, and requires zero findings in the secure corpus. Framework fixtures exercise Flask/Django/FastAPI/Starlette-style sources and sinks, safe parameterized SQL, HTML escaping, safe path construction, and restrictive CORS settings. This is a regression benchmark, not a universal precision/recall measurement. Token-randomness detection is identifier-based and can miss values whose variable names do not indicate security use; ordinary random values are intentionally excluded. CORS findings are configuration review signals and do not, by themselves, prove that an application exposes sensitive data. Custom wrappers, framework versions, dynamic dispatch, and validation outside the matched function can produce false negatives or false positives.
