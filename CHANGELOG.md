# Change Log

All notable changes to the "batats" extension will be documented in this file.

Check [Keep a Changelog](http://keepachangelog.com/) for recommendations on how to structure this file.

## [Unreleased]

### Phase 4 — AI Security Copilot v2
- Expanded AI finding analysis with context-aware root-cause reasoning, attack preconditions, conditional impact assessment, framework-specific guidance, secure alternatives, and explicit limitations.
- Added provider-adapter configuration for Groq/OpenRouter, bounded and cancellable retries for transient HTTP responses, provider-reported token usage, and session latency/failure metrics.
- Added bounded context controls, best-effort source-secret redaction, prompt-injection resistance framing/tests, and a proposal guard for likely secrets.
- Hardened the human-approved patch lifecycle with Python AST syntax validation, post-validation stale-document checks, stable finding fingerprints, and before/after verification reports. AI does not execute workspace code or automatically apply changes.

### Phase 5 — VS Code Experience Redesign
- Added a native Security Dashboard and Findings Explorer with severity metrics, rule-weighted score explanation, category insights, search, filters, grouping, details, and suppression management.
- Added workspace scan progress/history, quick/file/folder/workspace scan commands, scan profiles, changed-file tracking and re-scan, Python Code Actions, and CodeLens.
- Added low-key potato mascot states in the dashboard and scan activity while keeping all website and deployment work deferred to the final release stage.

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