# Advanced Security Intelligence & False-Positive Reduction

Phase 9 improves evidence quality and context for selected high-risk flows. BATATS still combines pattern checks and bounded taint analysis; it does not claim whole-program verification.

## Analysis modes

Every Semgrep finding is labelled as one of:

- **Taint** — Semgrep reported a path from a configured source to a configured sink. BATATS keeps source, sink and bounded intermediate line/column coordinates.
- **Pattern** — a rule matched a configured API or configuration pattern without a source-to-sink trace. The developer should review the result in context.

Confidence is carried independently from severity and analysis mode. HIGH, MEDIUM and LOW express rule/model confidence, not exploitability or business impact. Pattern-only findings for context-sensitive APIs such as weak hashes or server timeout configuration use reduced confidence where the surrounding application context can change the interpretation.

## Modeled dataflow coverage

| Language | Sources | Sinks / checks | Sanitizer or trust model |
|---|---|---|---|
| Python | User input and supported Flask, Django, FastAPI and Starlette request values | SQL, shell, dynamic evaluation, file access, deserialization, HTML/template output, outbound HTTP requests and redirects | Rule-specific SQL parameter, shell quoting, safe path, HTML escape and framework models |
| JavaScript / TypeScript | Express-style request query, route and body parameters | child_process shell execution, DOM `innerHTML`, Express redirects | `DOMPurify.sanitize(...)` is recognized by the DOM XSS rule; redirects require explicit allow-list review |
| Java | Servlet request parameters and headers; request body/reader for XML flows | `Runtime.exec`, shell-backed `ProcessBuilder`, JDBC SQL argument, DOM XML parser input | Request-to-sink taint model; parser hardening must still be reviewed on the factory/builder |
| Go | HTTP URL query and form values | shell-backed `exec.Command`, `database/sql` query string, filesystem open/read/create path | SQL placeholders and fixed non-shell paths are represented in the secure fixture; custom path validators require application review |

These source/sink models are intentionally explicit. The rules do not automatically understand arbitrary custom request wrappers, project-specific sanitizers, all framework APIs, generated code, reflection or every indirect trust boundary.

## Dataflow trace privacy

Local Semgrep scans request `--dataflow-traces`. Semgrep's JSON trace field is optional and may be omitted by the active engine. When emitted, the raw trace can contain source-code snippets in addition to locations. BATATS extracts only the location coordinates and discards attached code text before the finding enters the Findings Store. When no trace is emitted for a taint match, BATATS records `dataflowTraceStatus: not-emitted`, retains taint mode and modeled source/sink types, and never creates synthetic line coordinates.

When available, the same coordinate-only evidence is used in:
- editor diagnostics and related locations;
- finding tree tooltips and dashboard details;
- confidence and analysis-mode filters;
- Copilot finding metadata and security coverage summaries;
- JSON, Markdown and self-contained HTML reports;
- SARIF 2.1.0 `codeFlows`.

The source excerpt tool remains separately confirmed and secret-checked, and its current revalidation scope is Python SAST only. Other language findings expose their metadata and any available trace coordinates without silently sending their source excerpt to Copilot.

## False-positive reduction

Phase 9 reduces context-free matches for selected high-risk APIs by requiring tainted request data to reach the relevant sink:
- Java Runtime and ProcessBuilder command execution;
- Java JDBC SQL execution;
- Java request-controlled XML parser input;
- Go shell commands, SQL strings and filesystem paths;
- JavaScript/TypeScript shell execution, DOM XSS and Express redirects.

It also recognizes DOMPurify sanitization in the DOM XSS rule and lowers confidence for context-sensitive weak-hash warnings. API/configuration checks remain pattern-based where a meaningful source-to-sink model is not available.

This is false-positive reduction, not elimination. A rule can still report a value that is validated elsewhere, and a source can be missed when it enters through an unmodelled wrapper, alias, framework or external boundary.

## Validation and regression policy

The vulnerable fixtures must produce all expected rule IDs, and configured taint findings must remain taint-mode matches. If the active Semgrep engine emits any line-level traces, the regression suite requires complete source/sink trace evidence for the configured taint rules. If the engine emits no trace payloads (as observed with the CI OSS engine), tests record that limitation without inventing coordinates. The secure fixtures must produce zero findings for the tested cases.

GitHub Actions runs the JavaScript/TypeScript and Java/Go vulnerable-versus-secure checks, then runs Python, JavaScript/TypeScript, Java and Go SAST with dataflow traces and the existing SARIF policy gate. The extension-host tests validate coordinate-only parsing, explicit `available` versus `not-emitted` trace status, source/sink metadata, SARIF code flows when coordinates exist, and report serialization.

A green fixture suite proves behavior for the cases in that suite; it does not prove that every real-world source, sink, sanitizer or language construct has been modelled.

## Known limitations

- Taint detection depends on configured source, sink and sanitizer patterns.
- Indirect aliases, custom wrappers, reflection, generated code, framework-specific request abstractions and unsupported APIs can be missed.
- Sanitizer behavior depends on the exact rule model; application-specific validation and allow-lists need review.
- Some rules remain pattern/configuration checks because a generic taint model would not improve their precision.
- Confidence is a rule-level review aid, not an exploitability score.
- A clean scan is not proof that the application is secure.
