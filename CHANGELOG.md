# Change Log

All notable changes to the "batats" extension will be documented in this file.

Check [Keep a Changelog](http://keepachangelog.com/) for recommendations on how to structure this file.

## [Unreleased]\n\n### Phase 9 — Advanced Security Intelligence & False-Positive Reduction\n- Added bounded source-to-sink taint rules for JavaScript/TypeScript request-to-shell, DOM XSS and Express redirect flows; Java Servlet request-to-Runtime/ProcessBuilder, JDBC SQL and XML parser input; and Go HTTP request-to-shell, SQL and filesystem paths.\n- Added modeled DOMPurify sanitization and reduced generic API-presence alerts by requiring a configured request source for selected execution, XML and path sinks.\n- Enabled Semgrep dataflow trace output, parsed source/intermediate/sink coordinates only, and discarded raw code snippets before storing findings.\n- Added source/sink classifications, analysis-mode and confidence filters, editor related locations, finding details, Copilot metadata, JSON/Markdown/HTML exports and SARIF codeFlows.\n- Expanded Copilot coverage metadata across shipped language packs and prevented Python-only Copilot source revalidation from being used for findings in other languages.\n- Added regression tests requiring vulnerable fixtures to trigger expected rules and taint traces while secure fixtures produce no findings.\n- Documented the bounded source/sink/sanitizer models, confidence semantics and remaining false-positive/false-negative limitations. Website files remain unchanged for the final release stage.\n\n
### Phase 8 — Java, Go and Deeper Security Analysis
- Added independent Java and Go Semgrep security packs, VS Code commands/settings, changed-file rescanning and vulnerable/secure regression fixtures.
- Added Java rules for command execution, JDBC SQL concatenation, unsafe deserialization, XML parser hardening review, permissive trust managers and Spring redirects.
- Added Go rules for shell execution, SQL concatenation, TLS verification bypass, filesystem path handling, weak hashes and HTTP server timeouts.
- Expanded local Secret Detection with additional provider token formats and entropy-aware credential assignment checks; findings remain masked and local.
- Added block-aware infrastructure checks for Docker final-stage users, multi-line Terraform ingress, Kubernetes workload hardening defaults and GitHub Actions immutable action references.
- Extended the GitHub Security Gate and SARIF reporting to Java and Go; documented limits and false-positive/false-negative boundaries.


### Phase 6 — Expand Security Coverage
- Added independent, versioned Secret Detection, SCA, Infrastructure Security and JavaScript/TypeScript security packs.
- Added local, masked secret findings and blocked secret-bearing findings/context from BATATS AI and Copilot source sharing.
- Added exact-pinned PyPI/npm dependency analysis for requirements, Pipfile.lock, Poetry, uv, npm package-lock and shrinkwrap manifests via OSV after explicit consent.
- Added Dockerfile, Terraform, Kubernetes and GitHub Actions configuration checks.
- Added a six-rule JavaScript/TypeScript Semgrep pack with vulnerable and secure regression corpora in CI. Java and Go remain planned until dedicated rule packs and regression suites are available.

### Phase 7 — Reporting & DevSecOps Integration
- Added self-contained escaped HTML reports alongside JSON, Markdown and SARIF 2.1.0.
- Added workspace-persistent baseline snapshots and multiset fingerprint comparison for new, resolved and unchanged findings.
- Added timestamped historical JSON/Markdown/HTML/SARIF archives under .batats/reports.
- Added the BATATS Security Gate GitHub Actions workflow with configurable severity threshold, SARIF upload to GitHub Code Scanning and a 90-day SARIF artifact.


### Phase 4 — SARIF Reporting & CI Policy
- Added SARIF 2.1.0 export with workspace-relative artifact locations, CWE/severity metadata, and deterministic fingerprints without source snippets.
- Added a dependency-free CI policy gate with configurable severity thresholds and fail-closed handling for invalid or incomplete scans.
- Added automated policy-gate tests, CI validation, and GitHub Code Scanning integration guidance.


### AI Security Copilot v2 — Product Phase 4
- Expanded AI analysis with context-aware root-cause reasoning, attacker-controlled inputs, attack preconditions, conditional impact, framework-specific guidance, secure alternatives, and explicit limitations.
- Added Groq/OpenRouter provider adapters, bounded cancellation-aware retries for transient HTTP responses, provider-reported token usage, and session latency/failure metrics.
- Added configurable bounded context, best-effort source redaction, prompt-injection resistance framing/tests, and a guard for likely secrets in fix source.
- Hardened the developer-approved patch lifecycle with Python AST syntax validation, post-validation stale-buffer checks, stable finding fingerprints, and before/after Semgrep verification. No AI-generated code or commands are executed or applied automatically.

### Phase 5 — VS Code Experience Redesign
- Added the native Security Dashboard and Findings Explorer with severity metrics, a documented heuristic score, category insights, search, filters, grouping, details, and workspace suppression management.
- Added scan progress/history, active-file/workspace/arbitrary-folder scans, scan profiles, changed-file tracking and re-scan, Python Code Actions, and CodeLens.
- Added restrained BATATS mascot states while keeping website changes, site tests, and Vercel Production deployment for the final release stage.


### AI Copilot v2
- Exposed local Semgrep scanning, finding inventory, source-context review, and rule coverage as native VS Code Language Model Tools for Copilot Agent mode.
- Added explicit source-context confirmation, bounded excerpts with common credential redaction, read-only tool behavior, and multi-root/cancellation-safe workspace scans.


### Phase 3 — Advanced Framework-Aware Analysis
- Expanded framework request sources and SQL/HTTP/file/template sinks across Flask, Django, FastAPI, Starlette, SQLAlchemy, and related Python APIs.
- Added contextual HTML sanitizers, safe path and shell-quoting models, framework HTML response XSS, template-compilation SSTI, and permissive CORS review.
- Added paired framework-aware vulnerable/secure fixtures and aligned website coverage with the shipped SAST rules.


### Engineering foundation
- Added cancellable Semgrep scans and correct multi-root workspace scanning.
- Added Windows, Linux, and macOS CI for extension-host and Semgrep rule regression tests.
- Added extension-host tests to release validation.

### Brand identity
- Added the BATATS potato mascot, Marketplace icon, monochrome Activity Bar mark, and website potato-pattern artwork.
- Updated the product website to use the new potato identity.

- Initial release