# Change Log

All notable changes to the "batats" extension will be documented in this file.

Check [Keep a Changelog](http://keepachangelog.com/) for recommendations on how to structure this file.

## [Unreleased]

### Phase 4 — SARIF Reporting & CI Policy
- Added SARIF 2.1.0 export with workspace-relative artifact locations, CWE/severity metadata, and deterministic fingerprints without source snippets.
- Added a dependency-free CI policy gate with configurable severity thresholds and fail-closed handling for invalid or incomplete scans.
- Added automated policy-gate tests, CI validation, and GitHub Code Scanning integration guidance.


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