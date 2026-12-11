# Change Log

All notable changes to the "batats" extension will be documented in this file.

Check [Keep a Changelog](http://keepachangelog.com/) for recommendations on how to structure this file.

## [Unreleased]

## [2.1.0] - 2026-12-12

### Pre-Release Deep Review & Usability Improvements
- Bind KEV/EPSS risk review and dependency remediation planning to a fingerprint of the exact dependency-manifest set used by the last successful OSV scan; block stale results and request a fresh, consented OSV query after manifest changes.
- Align changed-file SCA invalidation with supported manifest discovery, including arbitrary `.gradle` build scripts, and reject oversized or binary manifests before processing.
- Show secure-fix actions only for non-sensitive findings from supported source-language packs; align the Dashboard, Quick Fix, CodeLens and Findings tree context menu.
- Refresh the Dashboard with language-neutral scan labels, grouped supply-chain and reporting actions, plus direct SBOM export and license review.
- Reject whitespace-only AI model identifiers and API keys, and remove retired AI settings that were exposed but never used by the provider implementation.
- Fix Clear Security History so it clears the Findings Store's recent-scan timeline, last-scan summary and stale new/resolved delta without deleting findings.
- Add a complete extension user guide covering installation, every scanner pack, consent and data flows, AI/Copilot, supply-chain intelligence, SBOM, reports, settings and troubleshooting.
- Correct README and VS Code experience documentation, including the current CycloneDX 1.7 output and the distinction between CISA KEV catalog download and FIRST EPSS CVE queries.


### Supply-Chain Assurance Closure (Phase 16.6)
- Validate generated CycloneDX 1.7 SBOMs against the vendored official Draft-07 JSON Schema with format checks in CI, Security Gate, tag-release and version-publication workflows.
- Declare BOM graph completeness through standard CycloneDX compositions and preserve `complete`, `incomplete` or `unknown` inventory semantics.
- Retain NuGet package target-framework scopes, exclude Composer local path packages from public registry lookup, and validate malformed cached KEV/EPSS records before reuse.
- Keep positive KEV evidence positive when the requested CVE batch is partial; persist the last risk summary per workspace and show independent source coverage and P0–P3 totals in the Dashboard.
- Prevent package-wide remediation targets when any current vulnerability for the same dependency has no exact package-matched fixed version or when findings disagree.
- Expand regression tests for official SBOM schema rejection, parser edge cases, corrupted caches, KEV partial results, dashboard summaries and remediation coverage.

### Risk-Based Supply Chain Intelligence & Safe Remediation (Phase 16)
- Preserve structured OSV vulnerability IDs, aliases, CVSS vectors, package-matched fixed versions, dependency identity, source manifest, scope, observed directness and dependency paths.
- Expand exact-version local inventory to pnpm, Yarn, NuGet and Packagist formats while keeping ambiguous root/relationship information explicitly unknown.
- Add consent-gated CISA KEV public-catalog download and FIRST EPSS lookups using CVE identifiers, with independent source status, data dates, local TTL caching and response limits.
- Add explainable P0/P1/P2/P3 dependency risk reports and inventory-completeness summaries; scores are triage aids, not probabilities or reachability proofs.
- Export CycloneDX 1.7 SBOMs with observed graph metadata and bounded structural reference validation.
- Add offline safe-remediation plans that reject missing/conflicting source fixes and never modify manifests or execute package-manager scripts.
- Add mocked acceptance coverage for privacy, cache behavior, source failures, lockfile parsers, OSV chunking, risk scoring, SBOM integrity and remediation conflicts.

### Final Security & Release Hardening (Phase 15.1)
- Increase the bounded default AI-fix syntax validation process timeout to 20 seconds after a cold Windows JDK startup exceeded the former 10-second budget.
- Patch vulnerable npm transitive dependencies, refresh the lockfile, and enforce a clean npm audit gate (zero advisories in the final hardening lockfile).
- Refresh vulnerable npm transitive dependencies and enforce an `npm audit` CI gate for high and critical advisories.
- Keep TypeScript on the supported 6.x line; update Node.js type definitions and compatible ESLint tooling without adopting unsupported TypeScript 7.
- Upgrade GitHub Actions to supported Node 24 action generations and stabilize the slow cross-platform secure-fix host test.
- Add explicit release-readiness checks for dependency auditing and current Java/Go validator setup; defer the next VSIX package and tag until development is complete.

### Supply Chain Security & Dependency Intelligence
- Extend exact-version OSV SCA parsing to Maven, Gradle, Go and Cargo alongside existing Python/npm formats without executing package managers.
- Preserve npm and Cargo dependency edges and Go direct/indirect markers; keep Gradle lockfile relationship status explicitly unknown.
- Export local CycloneDX 1.5 SBOMs with package URLs and observed dependency metadata.
- Add offline dependency license review with configurable manual-review identifiers and explicit unknown-license reporting.
- Add parser, graph, PURL, SBOM and license regression tests to CI, Security Gate and release acceptance.

### Reliability, Coverage & Security Assurance
- Detect incomplete file enumeration with a sentinel result and fail closed without committing partial security-pack results.
- Make the primary workspace scan aggregate every enabled local SAST and configuration pack, with per-pack completion reporting; keep OSV separate behind explicit consent.
- Gate the Dashboard's rule-weighted signal on a successful unified scan and count only findings from packs completed in that run; preserve pending-file freshness until all applicable packs complete.
- Revalidate findings against the saved source before AI fix generation and use exact Semgrep source ranges for patch previews and edits.
- Improve final-stage Docker root identity analysis and Kubernetes multi-document YAML line coordinates.
- Bound OSV requests with configurable timeouts and synchronize JSON/SARIF report versions with package metadata.
- Add Phase 13 acceptance checks, responsible disclosure guidance and Dependabot updates.


### Advanced Detection Benchmarking & Security Intelligence
- Add a versioned labelled benchmark corpus for all 40 Semgrep SAST rules across Python, JavaScript/TypeScript, Java and Go.
- Add offline positive/negative regression scenarios for all 18 Secret Detection identifiers and all 19 Infrastructure checks.
- Calculate per-pack and per-rule TP/FP/FN/TN, precision, recall, F1, specificity, accuracy and positive-fixture rule coverage.
- Fail CI when labelled false positives/negatives, severity/CWE metadata drift, missing rule coverage or unregistered detector IDs are found.
- Generate JSON and Markdown reports with Semgrep version plus manifest/corpus SHA-256 provenance, and publish benchmark artifacts from CI.
- Document that curated regression metrics are not real-world scanner accuracy or security certification.

## [2.0.0] - 2026-12-04

### Added
- Shipped 40 local Semgrep SAST rules across Python (20), JavaScript/TypeScript (6), Java (7) and Go (7), with separate packs and vulnerable/secure regression corpora.
- Added local best-effort Secret Detection, opt-in exact-pinned PyPI/npm SCA through OSV, and local Dockerfile, Terraform, Kubernetes and GitHub Actions infrastructure checks.
- Added the native BATATS Security Dashboard and Findings Explorer, scan profiles, changed-file rescans, local baselines, report history, suppression notes, and JSON, Markdown, self-contained HTML and SARIF 2.1.0 exports.
- Added Copilot Agent Mode tools for multi-language current-file/workspace scans, finding inventory, security coverage and separately confirmed, bounded source-context review.
- Added the multi-language AI Fix Engine with language-aware prompts, syntax-only validators, explicit diff approval, matching post-fix SAST, regression detection and guarded rollback.
- Expanded GitHub Actions CI and the BATATS Security Gate across the shipped rule packs, SARIF policy and release-readiness checks.
- Refreshed the product website for the V2 scope, privacy boundaries, four-language support and versioned VSIX distribution.

### Security and privacy
- Local SAST, secret and infrastructure analysis do not upload workspace source code.
- OSV checks disclose supported package coordinates and exact versions only after a separate user confirmation.
- Optional AI analysis and source excerpts require explicit per-request consent; provider keys stay in VS Code SecretStorage.
- AI-generated patches are never executed and cannot be applied without developer review. Syntax validation is not type checking or proof of security.
- Security scores, rule matches and regression fixtures are bounded signals, not security certification.

### Validation
- CI runs compile, lint, extension-host tests, language-pack regression tests, SARIF policy tests, website acceptance checks and release-readiness validation.
- The release workflow packages the VSIX only after the acceptance gates pass.


### Phase 12 — Multi-Language AI Fix Engine
- Replaced the Python-only patch parser with a language adapter registry for Python, JavaScript, TypeScript, Java and Go.
- Added isolated Python AST, bundled TypeScript parser, JDK compiler front-end parse-only, and Go gofmt syntax validators; missing tools, unsupported languages, parser errors, timeouts and oversized candidate files fail closed.
- Made AI fix prompts language-aware and reject findings whose security pack does not match the active document.
- Enabled editor Code Actions and CodeLens for all four SAST language families and switched post-fix verification to the matching Semgrep pack.
- Added complete-file preflight validation, explicit diff approval, a second pre-apply validation and stale-document checks.
- Added patch receipts and conditional automatic rollback for persistent findings, new SAST findings or scanner failures; rollback refuses to overwrite newer developer edits.
- Added multi-language validator, prompt, pack mismatch, successful apply/rollback and rollback-conflict tests; provisioned JDK and Go in the cross-platform CI matrix.
- Documented syntax-only guarantees, failure behavior, recovery boundaries and Phase 11 website/release exit criteria.

### Phase 10 — Final Hardening & V2 Acceptance
- Expanded native Copilot Agent current-file and workspace scanning to Python, JavaScript/TypeScript, Java and Go using the matching local Semgrep pack.
- Added staged multi-pack workspace updates so failed or cancelled language scans do not partially replace prior SAST findings.
- Expanded confirmed source-context revalidation to all four SAST languages; Secret Detection, SCA and Infrastructure findings remain ineligible for source-code sharing.
- Kept AI-generated patch validation and application explicitly Python-only rather than applying Python AST validation to other languages.
- Added tests for language-profile selection and removed the default VS Code Hello World scaffold command.
- Strengthened JavaScript/TypeScript, Java and Go regression validation for unique IDs, severity, CWE, confidence, category, remediation and taint source/sink metadata; vulnerable fixtures assert severity/CWE and secure fixtures remain finding-free.
- Added a release-readiness validator for package metadata, tag/version consistency, the 40-rule inventory, documentation, CI gates and VSIX packaging boundaries.
- Updated CI and tagged release automation so all language regression suites, SARIF policy and release-readiness checks pass before VSIX packaging.
- Documented V2 acceptance evidence and the Phase 12 multi-language patch lifecycle. Phase 11 subsequently completed the V2 website refresh and v2.0.0 publication.

### Phase 9 — Advanced Security Intelligence & False-Positive Reduction
- Added bounded source-to-sink taint rules for JavaScript/TypeScript request-to-shell, DOM XSS and Express redirect flows; Java Servlet request-to-Runtime/ProcessBuilder, JDBC SQL and XML parser input; and Go HTTP request-to-shell, SQL and filesystem paths.
- Added modeled DOMPurify sanitization and reduced generic API-presence alerts by requiring a configured request source for selected execution, XML and path sinks.
- Enabled Semgrep dataflow trace output, parsed source/intermediate/sink coordinates only, and discarded raw code snippets before storing findings.
- Added source/sink classifications, analysis-mode and confidence filters, editor related locations, finding details, Copilot metadata, JSON/Markdown/HTML exports and SARIF codeFlows.
- Expanded Copilot coverage metadata across shipped language packs and prevented Python-only Copilot source revalidation from being used for findings in other languages.
- Added regression tests requiring vulnerable fixtures to trigger expected rules and taint traces while secure fixtures produce no findings.
- Documented the bounded source/sink/sanitizer models, confidence semantics and remaining false-positive/false-negative limitations. Website files remain unchanged for the final release stage.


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