# BATATS Security Packs

BATATS keeps security scanners independently versioned and independently replaceable. Each pack writes findings with a `packId` so rescanning one pack does not remove another pack's findings.

## Implemented packs

| Pack | Engine | Coverage | Network |
|---|---|---|---|
| Secret Detection | Local patterns + entropy heuristics | AWS, GitHub, GitLab, Slack, Google, Groq, OpenRouter, Stripe, npm, Discord, SendGrid, Twilio, PyPI and Azure key formats; private-key blocks; credential assignments; high-entropy values in credential contexts | No |
| Software Composition Analysis (SCA) | Exact-version parsers + OSV API; local CycloneDX and license inventory | PyPI, npm, Maven/Gradle, Go and crates.io inputs; dependency edges retained only where represented in source manifests | OSV: yes, only after explicit confirmation; SBOM/license review: offline |
| Infrastructure Security | Local line and block-aware checks | Docker final-stage user, Docker risky build commands/tags, multi-line Terraform ingress blocks, Kubernetes pod/container hardening, GitHub Actions permissions and immutable action references | No |
| JavaScript / TypeScript SAST | Pattern + taint-mode Semgrep rules | Dynamic eval/Function and disabled TLS patterns; HTTP request-to-shell execution, innerHTML and Express redirect flows; DOMPurify sanitizer model | No |
| Java SAST | Pattern + taint-mode Semgrep rules | Servlet request-to-Runtime.exec/ProcessBuilder and JDBC SQL flows; request-controlled XML parser input; native deserialization, trust managers and Spring redirects | No |
| Go SAST | Pattern + taint-mode Semgrep rules | HTTP request-to-shell/SQL/filesystem path flows; TLS verification, weak hash construction and HTTP server timeout review | No |

### Secret Detection

The scanner runs locally. Raw credential values are not copied into finding messages or metadata. Findings include a masked preview, source coordinates, a pack identifier and CWE metadata. Secret-bearing findings are excluded from BATATS AI explanations and fixes; Copilot source-context retrieval also refuses to return secret findings or excerpts in which the local detector identifies a secret.

Detection is best-effort and combines provider-specific patterns with entropy checks only when values occur in credential-like assignment contexts. It does not validate a credential against the provider, discover every secret format, search all Git history, rotate or revoke credentials, or prove that no secrets remain. Entropy is a heuristic: generated identifiers and encoded values can be false positives, while low-entropy or unrecognized secrets can be missed. False positives and false negatives are possible. Treat a confirmed exposed secret as compromised and rotate/revoke it using the issuing provider's process.

### Software Composition Analysis

SCA supports exact pinned dependency records from:

- Python: requirements.txt and *.requirements.txt (`==` / `===`), Pipfile.lock, poetry.lock and uv.lock. Lockfiles provide exact component inventories, but BATATS does not infer Python lockfile directness or dependency edges when the inspected format does not unambiguously provide the root graph.
- npm: package-lock.json and npm-shrinkwrap.json (lockfile v1/v2/v3), including nested packages and recorded dependency edges.
- Maven: direct dependencies in pom.xml with literal versions or properties resolved within the same POM. Dependency management without an explicit effective version, parent-POM inheritance and plugin dependencies are not resolved.
- Gradle: literal declarations in build.gradle/build.gradle.kts are direct declarations. gradle.lockfile entries expose resolved coordinates but not parent-child edges; directness is unknown. libs.versions.toml catalog aliases are inventoried with unknown directness because BATATS does not evaluate whether a catalog alias is used by a build script.
- Go: exact require entries in go.mod, preserving `// indirect` markers. BATATS does not execute `go mod graph` or download modules.
- Rust: registry-sourced packages and dependency edges represented in Cargo.lock. Git and local packages are excluded from public crates.io queries.

Floating constraints, unresolved version properties, unpinned declarations, unsupported package managers and unresolved local/git/URL dependencies are not guessed. BATATS parses the files locally and never invokes Maven, Gradle, Go, Cargo or npm package-manager commands. Only exact name + ecosystem + version triples are sent to OSV after an explicit confirmation dialog. No source code, dependency manifest contents, API keys or workspace paths are sent to OSV. Queries are bounded to 500 dependencies per run and batched; API errors/cancellation preserve the previous SCA results.

The pack maps OSV severity into BATATS ERROR/WARNING/INFO labels. Where OSV does not provide a recognized severity, BATATS uses WARNING rather than inferring a CVSS score. Fixed versions and upstream references are shown when supplied by OSV. SCA is a point-in-time database lookup; it does not perform license policy analysis, malware detection, reachable-code analysis, exploitability proof or remediation.

### SBOM and license metadata

**BATATS: Export CycloneDX SBOM** creates a CycloneDX 1.5 JSON document locally. It includes package URLs, exact versions, ecosystem and directness metadata, and dependency edges only when they can be read from a package lock or manifest. Relationships are not fabricated for flat lockfiles that do not encode them. The exporter does not claim the full dependency graph was resolved when source manifests provide only partial data.

**BATATS: Review Dependency Licenses** reports license expressions embedded in locally inspected metadata (currently npm lockfile license fields and explicit dependency metadata). Many Maven, Gradle, Go and Cargo lockfiles do not carry license details, so unknown results are expected. The configurable `batats.securityPacks.sca.licenseReviewList` defaults to GPL-3.0-only, GPL-3.0-or-later, AGPL-3.0-only, AGPL-3.0-or-later and SSPL-1.0 as manual-review signals. This is not SPDX validation, legal advice or a compatibility decision.

### Infrastructure Security

The local configuration pack now combines line checks with bounded structural context: Docker final-stage USER evaluation, brace-balanced Terraform ingress blocks, YAML document-level Kubernetes workload hardening checks, and GitHub Actions action-reference pinning. It is still not a full HCL/YAML parser, Docker build graph, Kubernetes admission engine, GitHub Actions expression evaluator, provider policy engine, or runtime network-reachability analyzer. It cannot resolve Terraform modules, variables, remote state, YAML anchors, aliases, or all inheritance/override behavior. Review each finding in context.

### JavaScript / TypeScript SAST

The six-rule Semgrep pack combines pattern checks for dynamic `eval`/Function construction and disabled TLS verification with taint-mode rules for request-controlled shell commands, `innerHTML` assignments and Express redirect destinations. The DOM XSS rule recognizes `DOMPurify.sanitize(...)` as a sanitizer model. A vulnerable/secure regression corpus verifies all six rule IDs, taint-mode matches, and zero findings in the secure corpus. It also verifies trace evidence when the active Semgrep engine emits optional line-level dataflow payloads.

### Dataflow evidence and precision

BATATS requests Semgrep's `--dataflow-traces` output for local scans and the CI SARIF gate. When emitted, taint findings record the source, sink and up to 12 intermediate locations as line/column coordinates; raw trace code snippets are discarded before the finding is stored. Semgrep's trace field is optional and the CI OSS engine may omit it. BATATS then records `dataflowTraceStatus: not-emitted`, displays the modeled source/sink types without claiming an observed path, and does not create synthetic source/sink coordinates. When evidence exists, the dashboard, finding tree, diagnostics, Copilot metadata, JSON/Markdown/HTML reports and SARIF can show the observed path without carrying source snippets.

Taint rules only reason about the sources, sinks and sanitizers explicitly modelled in each rule. They reduce context-free pattern matches for selected risky operations, but are not full application-wide trust-boundary analysis. Custom wrappers, aliases, framework-specific request types, reflection, dynamic code, unsupported APIs and application-specific sanitizers can still cause false negatives or false positives. Pattern-only findings remain labelled as pattern analysis and may need contextual review. See [Advanced Security Intelligence](ADVANCED_SECURITY_INTELLIGENCE.md).

### Java and Go SAST

Java and Go use independent Semgrep rule packs and CI fixtures. Selected command injection, SQL injection, XML parser input and file path rules now use taint mode with configured request sources and execution/parse/query/file sinks; other rules remain pattern-based configuration or API review checks. CI requires the vulnerable examples to produce all expected rule IDs and taint-mode matches, validates source-to-sink trace evidence when the active engine emits trace payloads, and requires the secure examples to produce zero findings.

See [Java and Go Security](JAVA_GO_SECURITY.md) for the source/sink inventory and limitations. A clean scan is not proof of safety.

## Independent settings and scan commands

Each pack can be enabled/disabled separately:

- BATATS › Security Packs › Secrets › Enabled.
- BATATS › Security Packs › SCA › Enabled.
- BATATS › Security Packs › Infrastructure › Enabled.
- BATATS › Security Packs › Javascript › Enabled.
- BATATS › Security Packs › Java › Enabled.
- BATATS › Security Packs › Go › Enabled.

Commands:

- BATATS: Scan for Secrets.
- BATATS: Scan Dependency Vulnerabilities (OSV).
- BATATS: Scan Infrastructure Security.
- BATATS: Scan JavaScript / TypeScript.
- BATATS: Scan Java Security.
- BATATS: Scan Go Security.
- BATATS: Scan Enabled Security Packs.

SCA always asks for separate consent even when its setting is enabled. A cancelled, failed or incomplete pack scan keeps that pack's last successful results. Updating one pack does not erase results from other packs.

BATATS limits local text scans by configurable maximum file count and bytes per file. Large or binary files cause the pack scan to fail closed rather than silently replacing the previous result set with incomplete findings. Adjust the settings or the project's exclude list deliberately.

## Adding future packs

Java and Go are now implemented as dedicated, independently enabled Semgrep packs. Their rule coverage is intentionally bounded and documented in [Java and Go Security](JAVA_GO_SECURITY.md). New language support should only be marked implemented after rule validation, secure/vulnerable fixtures and CI integration pass.
