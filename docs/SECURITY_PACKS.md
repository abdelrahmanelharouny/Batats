# BATATS Security Packs

BATATS keeps security scanners independently versioned and independently replaceable. Each pack writes findings with a `packId` so rescanning one pack does not remove another pack's findings.

## Implemented packs

| Pack | Engine | Coverage | Network |
|---|---|---|---|
| Secret Detection | Local patterns + entropy heuristics | AWS, GitHub, GitLab, Slack, Google, Groq, OpenRouter, Stripe, npm, Discord, SendGrid, Twilio, PyPI and Azure key formats; private-key blocks; credential assignments; high-entropy values in credential contexts | No |
| Software Composition Analysis (SCA) | Exact-version parsers + OSV API | PyPI and npm package versions from supported requirements/lockfiles | Yes, only after explicit confirmation |
| Infrastructure Security | Local line and block-aware checks | Docker final-stage user, Docker risky build commands/tags, multi-line Terraform ingress blocks, Kubernetes pod/container hardening, GitHub Actions permissions and immutable action references | No |
| JavaScript / TypeScript SAST | Separate Semgrep rule pack | Dynamic eval/Function, command execution, DOM XSS, Express open redirects and disabled TLS verification | No |\n| Java SAST | Separate Semgrep rule pack | Runtime/process execution, JDBC SQL concatenation, native deserialization, XML parser hardening, trust managers and Spring redirects | No |\n| Go SAST | Separate Semgrep rule pack | Shell execution, SQL concatenation, TLS verification, filesystem paths, weak hashes and HTTP server timeouts | No |

### Secret Detection

The scanner runs locally. Raw credential values are not copied into finding messages or metadata. Findings include a masked preview, source coordinates, a pack identifier and CWE metadata. Secret-bearing findings are excluded from BATATS AI explanations and fixes; Copilot source-context retrieval also refuses to return secret findings or excerpts in which the local detector identifies a secret.

Detection is best-effort and combines provider-specific patterns with entropy checks only when values occur in credential-like assignment contexts. It does not validate a credential against the provider, discover every secret format, search all Git history, rotate or revoke credentials, or prove that no secrets remain. Entropy is a heuristic: generated identifiers and encoded values can be false positives, while low-entropy or unrecognized secrets can be missed. False positives and false negatives are possible. Treat a confirmed exposed secret as compromised and rotate/revoke it using the issuing provider's process.

### Software Composition Analysis

SCA supports exact pinned dependency records from:

- requirements.txt and *.requirements.txt using == or ===.
- Pipfile.lock.
- poetry.lock.
- uv.lock.
- package-lock.json and npm-shrinkwrap.json (npm lockfile v1/v2/v3 formats).

Floating constraints, unpinned declarations, unsupported package managers and unresolved local/git/URL dependencies are not guessed; lockfile entries explicitly sourced from Git, URLs, editable projects or local directories are skipped rather than queried as public registry packages. Only exact name + ecosystem + version triples are sent to OSV after an explicit confirmation dialog. No source code, dependency manifest contents, API keys or workspace paths are sent to OSV. Queries are bounded to 500 dependencies per run and batched; API errors/cancellation preserve the previous SCA results.

The pack maps OSV severity into BATATS ERROR/WARNING/INFO labels. Where OSV does not provide a recognized severity, BATATS uses WARNING rather than inferring a CVSS score. Fixed versions and upstream references are shown when supplied by OSV. SCA is a point-in-time database lookup; it does not perform license policy analysis, malware detection, reachable-code analysis, exploitability proof or remediation.

### Infrastructure Security

The local configuration pack now combines line checks with bounded structural context: Docker final-stage USER evaluation, brace-balanced Terraform ingress blocks, YAML document-level Kubernetes workload hardening checks, and GitHub Actions action-reference pinning. It is still not a full HCL/YAML parser, Docker build graph, Kubernetes admission engine, GitHub Actions expression evaluator, provider policy engine, or runtime network-reachability analyzer. It cannot resolve Terraform modules, variables, remote state, YAML anchors, aliases, or all inheritance/override behavior. Review each finding in context.

### JavaScript / TypeScript SAST

The six-rule Semgrep pack is separate from the shipped Python rule pack. CI regression tests run a vulnerable corpus that must trigger the expected rules and a secure corpus that must produce zero findings. The current rule set covers a deliberately bounded set of high-signal patterns; it is not a full JavaScript/TypeScript taint engine or framework inventory. The scan uses Semgrep installed on PATH or the configured Semgrep executable.

### Java and Go SAST\n\nJava and Go now have independent Semgrep rule packs, settings, commands, CI regression fixtures and Code Scanning/SARIF coverage. Java rules cover common Runtime/ProcessBuilder command execution, JDBC SQL concatenation, ObjectInputStream deserialization, XML parser hardening, permissive X509TrustManager implementations and Spring redirect concatenation. Go rules cover shell execution, database/sql query concatenation, InsecureSkipVerify, direct filesystem paths, MD5/SHA-1 use and HTTP server timeout omissions.\n\nThese are static pattern rules, not full interprocedural taint analysis or whole-program verification. Aliases, wrappers, indirect data flows, framework-specific sinks, generated code, reflection and build-tag-specific paths may be missed. Some rules deliberately produce review findings that depend on application context. A clean scan is not proof of safety. See [Java and Go Security](JAVA_GO_SECURITY.md).\n\n## Independent settings and scan commands

Each pack can be enabled/disabled separately:

- BATATS › Security Packs › Secrets › Enabled.
- BATATS › Security Packs › SCA › Enabled.
- BATATS › Security Packs › Infrastructure › Enabled.
- BATATS › Security Packs › Javascript › Enabled.\n- BATATS › Security Packs › Java › Enabled.\n- BATATS › Security Packs › Go › Enabled.

Commands:

- BATATS: Scan for Secrets.
- BATATS: Scan Dependency Vulnerabilities (OSV).
- BATATS: Scan Infrastructure Security.
- BATATS: Scan JavaScript / TypeScript.\n- BATATS: Scan Java Security.\n- BATATS: Scan Go Security.
- BATATS: Scan Enabled Security Packs.

SCA always asks for separate consent even when its setting is enabled. A cancelled, failed or incomplete pack scan keeps that pack's last successful results. Updating one pack does not erase results from other packs.

BATATS limits local text scans by configurable maximum file count and bytes per file. Large or binary files cause the pack scan to fail closed rather than silently replacing the previous result set with incomplete findings. Adjust the settings or the project's exclude list deliberately.

## Coverage roadmap\n\nJava and Go are now implemented as dedicated, independently enabled Semgrep packs. Their rule coverage is intentionally bounded and documented in [Java and Go Security](JAVA_GO_SECURITY.md). New language support should only be marked implemented after rule validation, secure/vulnerable fixtures and CI integration pass.\n