# BATATS Security Packs

BATATS keeps security scanners independently versioned and independently replaceable. Each pack writes findings with a `packId` so rescanning one pack does not remove another pack's findings.

## Implemented packs

| Pack | Engine | Coverage | Network |
|---|---|---|---|
| Secret Detection | Local regular-expression patterns | AWS access key IDs, GitHub/GitLab/Slack tokens, Google API keys, Groq/OpenRouter keys, Stripe keys, JWT-like values, private-key blocks, and quoted credential assignments | No |
| Software Composition Analysis (SCA) | Exact-version parsers + OSV API | PyPI and npm package versions from supported requirements/lockfiles | Yes, only after explicit confirmation |
| Infrastructure Security | Local line-oriented configuration rules | Dockerfiles, Terraform, Kubernetes YAML and GitHub Actions workflows | No |
| JavaScript / TypeScript SAST | Separate Semgrep rule pack | Dynamic eval/Function, command execution, DOM XSS, Express open redirects and disabled TLS verification | No |

### Secret Detection

The scanner runs locally. Raw credential values are not copied into finding messages or metadata. Findings include a masked preview, source coordinates, a pack identifier and CWE metadata. Secret-bearing findings are excluded from BATATS AI explanations and fixes; Copilot source-context retrieval also refuses to return secret findings or excerpts in which the local detector identifies a secret.

Detection is best-effort and pattern-based. It does not validate a credential against the provider, discover every secret format, search all Git history, rotate or revoke credentials, or prove that no secrets remain. False positives and false negatives are possible. Treat a confirmed exposed secret as compromised and rotate/revoke it using the issuing provider's process.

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

The local configuration pack checks selected Dockerfile, Terraform, Kubernetes and GitHub Actions patterns. Its results are line-oriented pattern matches, not a full HCL, YAML, Docker build graph, Kubernetes admission, or GitHub Actions execution model. It does not validate provider-specific effective configuration, inherited modules, remote state, runtime policies or network reachability. Review each finding in context.

### JavaScript / TypeScript SAST

The six-rule Semgrep pack is separate from the shipped Python rule pack. CI regression tests run a vulnerable corpus that must trigger the expected rules and a secure corpus that must produce zero findings. The current rule set covers a deliberately bounded set of high-signal patterns; it is not a full JavaScript/TypeScript taint engine or framework inventory. The scan uses Semgrep installed on PATH or the configured Semgrep executable.

## Independent settings and scan commands

Each pack can be enabled/disabled separately:

- BATATS › Security Packs › Secrets › Enabled.
- BATATS › Security Packs › SCA › Enabled.
- BATATS › Security Packs › Infrastructure › Enabled.
- BATATS › Security Packs › Javascript › Enabled.

Commands:

- BATATS: Scan for Secrets.
- BATATS: Scan Dependency Vulnerabilities (OSV).
- BATATS: Scan Infrastructure Security.
- BATATS: Scan JavaScript / TypeScript.
- BATATS: Scan Enabled Security Packs.

SCA always asks for separate consent even when its setting is enabled. A cancelled, failed or incomplete pack scan keeps that pack's last successful results. Updating one pack does not erase results from other packs.

BATATS limits local text scans by configurable maximum file count and bytes per file. Large or binary files cause the pack scan to fail closed rather than silently replacing the previous result set with incomplete findings. Adjust the settings or the project's exclude list deliberately.

## Planned language packs

Java and Go are not currently supported. They remain planned until each has a dedicated versioned rule pack, vulnerable and secure fixtures, regression tests on supported CI runners, and documented framework coverage. The registry records this roadmap status without presenting the languages as active scanners.
