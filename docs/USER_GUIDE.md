# BATATS User Guide

This guide explains how to install, configure and use the BATATS VS Code extension, including every shipped scanner pack, the dashboard, AI-assisted workflows, supply-chain intelligence, reporting and the GitHub security gate.

## 1. What BATATS does

BATATS is a local-first security assistant for VS Code. Its deterministic scanners are built around separate security packs:

- Python SAST
- JavaScript and TypeScript SAST
- Java SAST
- Go SAST
- Secret Detection
- Infrastructure Security
- Software Composition Analysis (SCA)

The first six packs can scan locally. SCA is a separate, opt-in network operation because it sends exact dependency coordinates to the public OSV vulnerability database. Optional AI analysis and CISA KEV / FIRST EPSS enrichment each require a separate confirmation before their relevant data is sent.

BATATS does not treat a clean scan as proof that an application is secure. Coverage is bounded by the enabled rules, supported file formats, available dependency metadata and the external vulnerability data available at the time of a query.

## 2. Requirements and installation

### Requirements

| Requirement | Used for |
|---|---|
| VS Code 1.146 or later | Extension host and dashboard APIs |
| Semgrep CLI on PATH, or an absolute executable path in Settings | Python, JavaScript/TypeScript, Java and Go SAST |
| Python interpreter | Parse-only syntax validation of proposed Python fixes |
| JDK 11+ | Parse-only Java syntax validation of proposed fixes |
| `gofmt` | Parse-only Go syntax validation of proposed fixes |
| GitHub Copilot with Agent mode | Optional BATATS language-model tools |
| Groq or OpenRouter API key | Optional in-extension AI explanations and fix proposals |

The tested Semgrep baseline in CI is **1.187.0**. BATATS can report an older installed version; upgrade before relying on the current rule-pack baseline.

### Install the extension

1. Install Semgrep using the official Semgrep installation instructions for your operating system.
2. Confirm that the `semgrep` executable is available from the same environment that launches VS Code. Alternatively, set **BATATS › Semgrep Path** to the absolute executable path.
3. Install BATATS from the VS Code Marketplace when available, or use **Extensions: Install from VSIX...** to install a supplied `.vsix` package.
4. Reload VS Code when prompted.
5. Open the project folder as a workspace. Trust the workspace when VS Code asks and when you trust its contents.
6. Open the BATATS Activity Bar view and run **BATATS: Check Semgrep Installation**.

BATATS does not install Semgrep automatically. The extension invokes the configured executable as a local child process; it does not use a shell to build arbitrary command strings.

### First-time setup checklist

- [ ] Open a workspace folder.
- [ ] Run **BATATS: Check Semgrep Installation** and confirm the executable is available.
- [ ] Review **BATATS › Exclude** for generated or unusually large project folders.
- [ ] Review enabled packs under **BATATS › Security Packs**.
- [ ] Run **BATATS: Scan Current File** on a supported source file.
- [ ] Run **BATATS: Scan All Enabled Workspace Packs** for a broader local review.
- [ ] Run SCA separately when dependency vulnerability information is needed.

## 3. Where to find results

BATATS adds a **BATATS** container to the Activity Bar. It contains:

- **Security Dashboard** — overview, scan controls, pack results, supply-chain status, risk intelligence and finding filters.
- **Security Findings** — a native VS Code tree grouped by severity and file.

Findings are also published to VS Code's Diagnostics collection. Depending on the finding and editor configuration, they can appear in the Problems panel, the editor gutter and the source file. Select a finding to navigate to its location.

The status bar shows BATATS readiness or the current finding counts. Selecting the status item starts the configured scan profile.

### Findings and maintenance commands

These commands are available from the Command Palette:

| Command | What it does |
|---|---|
| **BATATS: Open Security Dashboard** | Focuses the BATATS Activity Bar container. |
| **BATATS: Refresh Findings** | Refreshes the native Findings tree from the current Findings Store. |
| **BATATS: Filter Findings** | Filters the current finding inventory by ERROR, WARNING, INFO or security category; choose Clear filters to remove the filter. |
| **BATATS: Open Finding** | Opens the source location for a selected tree finding. |
| **BATATS: Show Finding Details** | Opens a Markdown view with the selected finding's rule, message, severity, CWE, confidence and location. |
| **BATATS: Clear Current File Findings** | Removes findings and diagnostics for the active file from the current extension session. |
| **BATATS: Clear All Findings** | Removes the current in-memory findings and BATATS diagnostics for this session. It does not modify source code, saved baselines, exported reports or archived reports. |
| **BATATS: Clear Security History** | Clears the recent scan timeline, latest scan summary and new/resolved delta shown in the Dashboard. It does not delete findings, baselines or report files. |

Clearing findings is not the same as fixing code or suppressing a finding. A later scan can rediscover the same issue. Suppressions and baselines are separate workflows described below.

## 4. Running scans

### Scan the active file

Run **BATATS: Scan Current File** with a supported source file active. BATATS selects the matching local rule pack:

| File | Pack |
|---|---|
| `.py` | Python |
| `.js`, `.jsx`, `.mjs`, `.cjs` | JavaScript |
| `.ts`, `.tsx`, `.mts`, `.cts` | TypeScript rules in the JavaScript/TypeScript pack |
| `.java` | Java |
| `.go` | Go |

The file must be saved inside an open workspace. If a supported file has unsaved changes, BATATS asks to save it before scanning so the results correspond to the saved source.

### Scan the Python workspace or a folder

- **BATATS: Scan Python Workspace** scans supported Python files across the open workspace folders.
- **BATATS: Scan Python Folder** asks you to select a folder inside the open workspace and scans Python files in that folder.

These two commands are Python-specific. They do not replace the multi-pack workspace scan.

A folder scan updates only the selected folder's Python findings. Python findings outside that folder are retained.

### Scan all enabled local packs

Run **BATATS: Scan All Enabled Workspace Packs** to run the enabled local packs across the workspace:

- Python SAST
- Secret Detection
- Infrastructure Security
- JavaScript / TypeScript SAST
- Java SAST
- Go SAST

Each pack is independent. The scan summary reports completed, failed and skipped packs. Results from a failed or cancelled pack are not silently replaced with an empty result set.

**SCA is deliberately excluded** from this command. Run it separately so the package coordinates sent to OSV are visible in a dedicated confirmation dialog.

### Scan an individual pack

Use the corresponding Command Palette command when you only need one pack:

- **BATATS: Scan JavaScript / TypeScript**
- **BATATS: Scan Java Security**
- **BATATS: Scan Go Security**
- **BATATS: Scan for Secrets**
- **BATATS: Scan Infrastructure Security**
- **BATATS: Scan Dependency Vulnerabilities (OSV)**

A pack must be enabled in Settings to run. The Python pack is controlled by **BATATS › Security Packs: Python Enabled**.

### Scan profile

Use:

- **BATATS: Select Scan Profile** to choose a default profile.
- **BATATS: Scan Using Selected Profile** to launch it.

The `quick` profile scans the active supported source file. The `workspace` profile runs all enabled local security packs. SCA still requires its separate command and confirmation.

### Re-scan changed files

After editing a previously scanned file, run **BATATS: Re-scan Changed Files**. BATATS re-runs the applicable enabled local scanner(s) for changed files it knows about.

A changed dependency manifest needs a new OSV query and a fresh confirmation. BATATS keeps the prior SCA findings until the new query succeeds. Risk intelligence and dependency remediation planning are blocked when the current manifest contents no longer match the last successful OSV scan.

The changed-file tracker is held in the current extension session. After restarting VS Code or reloading the extension, run a workspace scan again to establish a fresh in-session scan state.

### Cancellation and incomplete scans

Long scans show progress and support cancellation. A cancelled or failed pack does not mean the project is clean. Review the scan status in the Dashboard and rerun the affected pack after resolving the cause.

File-enumeration and file-size limits are intentionally bounded. When BATATS cannot prove it examined the complete configured scope, it reports an incomplete scan rather than presenting a partial result as a complete scan.

## 5. Security packs and their coverage

### Python SAST

The Python pack contains 20 Semgrep rules. Coverage includes SQL and command injection, dynamic execution, path traversal, unsafe deserialization, TLS verification, weak hashes, XSS sinks, SSRF, SSTI, XML parser configuration, open redirects, insecure cipher modes, hard-coded authentication secrets, Django object-authorization review, Flask debug mode, insecure token randomness, framework HTML response XSS, dynamic template compilation and permissive CORS.

Selected source-to-sink rules use Semgrep taint analysis. Other checks are pattern-based. See [Security Rules](SECURITY_RULES.md) for the rule IDs, CWE mappings, sources, sinks, confidence and remediation notes.

### JavaScript / TypeScript SAST

The dedicated pack contains six rules covering unsafe dynamic execution, disabled TLS verification and selected HTTP request, DOM XSS and Express redirect flows. Selected rules use taint analysis and sanitizer models. TypeScript source is checked by the same pack.

### Java SAST

The Java pack contains seven rules covering request-to-command execution, JDBC SQL injection, XML parser configuration, native deserialization, insecure trust managers and Spring redirect patterns. Selected request-to-sink checks use taint analysis.

### Go SAST

The Go pack contains seven rules covering HTTP request-to-shell, SQL and filesystem path flows, TLS verification, weak hash construction and HTTP server timeout configuration. Selected checks use taint analysis.

### Secret Detection

Secret Detection runs locally and checks common provider token formats, credential-like assignments, private-key blocks and selected high-entropy values in credential contexts.

Important limitations:

- It is a best-effort pattern scanner, not a complete secret scanner.
- It does not search all Git history or validate a credential with its provider.
- It does not revoke or rotate exposed credentials.
- False positives and false negatives are possible.
- Findings contain masked previews, not the raw detected value.

Treat a confirmed exposed credential as compromised. Rotate or revoke it using the issuing provider's process.

### Infrastructure Security

Infrastructure checks run locally on supported Dockerfiles, Terraform files, Kubernetes YAML and GitHub Actions workflow files. They look for selected risky settings such as privileged containers, permissive ingress, broad IAM permissions, risky Docker build commands or tags, missing non-root controls, broad workflow permissions and mutable action references.

These are bounded configuration checks, not full Docker, Terraform, Kubernetes or GitHub Actions language parsers. Review each result in the context of the complete deployment and inherited configuration.

## 6. Dependency vulnerabilities and supply-chain features

### Supported dependency inputs

BATATS parses exact versions from the following supported inputs:

| Ecosystem | Supported inputs and important boundaries |
|---|---|
| Python / PyPI | `requirements.txt`, `*.requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock`. Ranges and unresolved lockfile relationships are not guessed. |
| npm | `package-lock.json`, `npm-shrinkwrap.json` lockfile v1/v2/v3. Recorded nested package relationships are retained where resolvable. |
| pnpm | `pnpm-lock.yaml` importer, package and snapshot records. Directness and edges are kept only when exact resolution is unambiguous. |
| Yarn | `yarn.lock` v1/Berry installed package records. Root directness may remain unknown without resolving the associated `package.json`. |
| Maven | Direct dependencies in `pom.xml` with literal versions or properties resolved within the same POM. Parent-POM inheritance, dependency management without an effective version and plugin dependencies are not resolved. |
| Gradle | Literal declarations in `build.gradle` / `build.gradle.kts`, `gradle.lockfile` and `gradle/libs.versions.toml`. Lockfiles and catalog aliases may not prove directness or usage. |
| Go | Exact `require` entries in `go.mod`, retaining `// indirect` markers. BATATS does not run `go mod graph` or download modules. |
| Rust / crates.io | Registry-sourced package records and observed relationships in `Cargo.lock`. Git and local packages are excluded from public registry queries. |
| .NET / NuGet | Exact resolved packages, target framework scopes, direct/transitive markers and unambiguous edges from `packages.lock.json`. |
| PHP / Packagist | Exact package records and production/development scope from `composer.lock`. Local path repositories are excluded; root directness can remain unknown. |

BATATS does not execute package managers, build scripts or project code to resolve dependencies. It does not guess floating ranges, unresolved properties, Git/local dependencies or ambiguous dependency edges. A dependency graph represents observed package relationships, not proof that a vulnerable function is reached at runtime.

### Query OSV

1. Run **BATATS: Scan Dependency Vulnerabilities (OSV)**.
2. Review the confirmation dialog. It shows a bounded preview of the packages and states what is sent.
3. Select **Query OSV** to continue.
4. BATATS sends only package name, ecosystem and exact pinned version to the OSV API.
5. Review the resulting SCA findings in the Dashboard, tree and reports.

BATATS does not send source files or manifest contents to OSV. If the scan is cancelled, fails or exceeds its configured dependency bound, previous SCA findings are retained.

### Review KEV / EPSS risk intelligence

After a successful OSV scan, run **BATATS: Review Supply-Chain Risk Intelligence**.

The confirmation dialog explains the two distinct requests:

- BATATS downloads the public CISA Known Exploited Vulnerabilities (KEV) catalog and matches the project's CVE identifiers locally. No project-specific CVE identifiers are sent to CISA.
- BATATS queries the FIRST Exploit Prediction Scoring System (EPSS) API using the CVE identifiers found in the current OSV findings.

No source code, package coordinates, manifest contents, workspace paths or API keys are included in either request.

The review adds source status, dates, EPSS scores, KEV matches and a deterministic BATATS priority (P0–P3) to a risk report and the Dashboard. A missing result from a partial/unavailable source remains **unknown**, not a confirmed negative.

The BATATS Risk Score is a triage aid, not a probability that a package or application will be exploited. EPSS itself is a separate probability estimate from FIRST; it is not the same thing as the BATATS composite score.

Before the review runs, BATATS compares the current dependency-manifest snapshot with the manifest set used for the last successful OSV query. If any file content or the set of manifest paths changed, rerun SCA and approve a fresh query first. This prevents risk review from silently using stale dependency findings.

### Plan dependency remediation

Run **BATATS: Plan Safe Dependency Remediation** after a current OSV scan.

The planner groups vulnerabilities by package, ecosystem and current version. It proposes a target only when every current vulnerability in that package group has an exact, package-matched fixed version and all proposed fixed versions agree. Missing or conflicting fix evidence prevents a package-wide target.

The output is an offline proposal report. It does not edit manifests or lockfiles, run package managers, change installed packages or execute scripts. Review the proposed change, update in a branch, run project tests and rerun SCA.

### Export a CycloneDX SBOM

Run **BATATS: Export CycloneDX SBOM**. BATATS reads the supported local manifests and exports a CycloneDX **1.7** JSON file at a location you choose.

The document includes package URLs, exact component versions, source-manifest and directness properties, observed dependency relationships and CycloneDX composition completeness metadata. When relationships or components cannot be resolved from the inspected files, completeness is marked partial or unknown rather than inventing data.

The extension performs a bounded structural preflight before writing the file. CI, the security gate and release acceptance additionally validate generated SBOMs against the vendored official CycloneDX 1.7 JSON Schema with format checking. Schema conformance does not prove inventory completeness.

The SBOM export is local and does not make a network request.

### Review dependency licenses

Run **BATATS: Review Dependency Licenses** to generate a local Markdown review from license metadata found in the inspected dependency files.

By default, GPL-3.0-only, GPL-3.0-or-later, AGPL-3.0-only, AGPL-3.0-or-later and SSPL-1.0 are listed as manual-review signals. Customize **BATATS › Security Packs › SCA › License Review List** to match your policy.

- Unknown means the inspected local metadata did not contain a license expression.
- A review match does not establish legal incompatibility.
- Identified metadata is not independently verified against the package publisher.

This is a metadata review aid, not legal advice or a license-compliance certification. It makes no network request.

## 7. Security Dashboard and findings workflow

### Dashboard overview

The Dashboard includes:

- Total findings and ERROR / WARNING / INFO counts.
- Number of changed files and the latest finding delta.
- Last scan status, scope, progress and pack outcomes.
- Recent scan history for the current extension session.
- Current OSV finding counts, vulnerable package counts and direct/transitive/unknown relationships.
- Latest KEV / EPSS review status and P0–P3 priorities.
- Searchable, filterable findings.

The dashboard's **Enabled-pack signal** uses the rule-weighted formula `max(0, 100 - 15 × ERROR - 6 × WARNING - 2 × INFO)`. It is displayed only after a completed unified local-pack scan with no pending changed files. It is not a probability, compliance rating, exploitability proof or security certification.

### Find, filter and group findings

In Findings Explorer:

- Search rule ID, message, file path, CWE, category or analysis metadata.
- Filter by severity, category, analysis mode (taint/dataflow or pattern) and confidence.
- Group by severity, category, file or CWE.
- Select **Open** to navigate to source.
- Select **Details** to inspect evidence and metadata.
- Select **Explain** to request an AI explanation when AI is configured and consent is granted.
- Select **Suggest Fix** only for eligible supported source-code findings.

BATATS displays source-to-sink coordinates when Semgrep emits a taint trace. Pattern matches and taint findings without a trace are identified separately. A taint label does not imply complete whole-program reachability proof.

### Suppressions

Use **Suppress** on a finding and provide a reason. The note is stored in the current VS Code workspace state.

A suppression is a workflow annotation only:

- It does not disable a rule.
- It does not remove the diagnostic or delete the finding.
- It does not exclude the finding from exported reports or baseline comparisons.
- The Dashboard hides suppressed findings by default; select **Show suppressed findings** to display them again.
- Select **Unsuppress** to remove the annotation.

Review suppressions periodically. They should document accepted risk, not conceal unresolved problems.

## 8. Optional AI features

### Configure Groq or OpenRouter

Run **BATATS: Configure AI Provider** and choose the configured provider, or use:

- **BATATS: Configure Groq API Key**
- **BATATS: Configure OpenRouter API Key**

The setup prompts for a model identifier and an API key. BATATS stores the key using VS Code SecretStorage, not in workspace settings, source files or reports.

Default model values supplied by the extension:

| Provider | Default model |
|---|---|
| Groq | `openai/gpt-oss-120b` |
| OpenRouter | `baidu/ernie-5.5-flash-preview:free` |

Model availability and provider response-format support can change. Use a model currently supported by your provider.

Other AI commands:

- **BATATS: Switch AI Provider** — changes the provider for future requests; BATATS does not automatically fail over.
- **BATATS: Check AI Provider Configuration** — checks the selected provider configuration.
- **BATATS: Test AI Provider Connection** — sends a small connection-check prompt with no workspace source code.
- **BATATS: Remove AI API Key** — removes the key for the currently selected provider.
- **BATATS: Show AI Usage Metrics** — displays in-session request, failure, token and latency estimates.
- **BATATS: Run AI Provider Workflow Test** — runs the explicit synthetic workflow test; it is not part of a normal local scan.

### Explain a finding

Select **Explain** from a finding, or run **BATATS: Explain Finding with AI**.

Before sending a request, BATATS displays a provider-specific consent prompt. On approval, it sends finding metadata and a bounded source excerpt after local secret checks and best-effort redaction. The explanation separates observed context from assumptions and includes likely root cause, conditional impact, attack preconditions, framework guidance, alternatives and limitations.

For secret-detection findings, BATATS withholds the source excerpt. Best-effort redaction is not a guarantee that every secret format is recognized; review the excerpt and the provider's privacy terms before consenting.

### Generate and apply a secure fix

For eligible Python, JavaScript/TypeScript, Java and Go SAST findings, run **BATATS: Generate Secure Fix** from the selected finding, or select **Suggest Fix** from its Quick Fix / CodeLens / Dashboard actions:

1. Save the file and select the fix action.
2. BATATS re-scans the current file and confirms that the selected finding still exists.
3. BATATS checks the selected source range for secret material and requests explicit consent before sending the bounded finding context to the selected AI provider.
4. The model returns a narrow replacement proposal. BATATS checks the response format and ensures its original text exactly matches the selected source range.
5. BATATS validates the complete proposed document with a local syntax-only adapter:
   - Python isolated AST parser
   - bundled TypeScript parser for JavaScript/TypeScript syntax
   - JDK compiler front end in parse-only mode for Java
   - `gofmt` parser for Go
6. BATATS opens a side-by-side diff and asks you to **Apply Fix** or **Discard**.
7. Only after approval does BATATS apply and save the edit.
8. BATATS re-runs the matching Semgrep pack. If the target finding remains or new findings appear, BATATS attempts a guarded rollback.
9. Rollback refuses to overwrite a document that changed after BATATS applied the candidate patch.

The validators check syntax only. They do not prove type correctness, project compatibility, runtime behavior or security. BATATS does not execute AI-generated source code, shell commands, build scripts or package-manager commands. The developer remains responsible for reviewing the diff, tests and final change.

Secret findings and code ranges containing detected secret material are not eligible for AI fix generation. Unsupported finding types do not display the fix action.

## 9. GitHub Copilot Agent tools

When GitHub Copilot Chat and Agent mode are available, BATATS contributes five Language Model Tools:

| Tool | Purpose |
|---|---|
| `batats_scan_current_file` | Scan the active saved Python, JavaScript/TypeScript, Java or Go file locally |
| `batats_scan_workspace` | Scan supported Python, JavaScript/TypeScript, Java and Go files in open workspace folders |
| `batats_list_findings` | List stored finding metadata |
| `batats_get_finding_context` | Retrieve a bounded source excerpt after explicit tool confirmation and local revalidation |
| `batats_get_security_coverage` | Inspect installed rule IDs, CWE, severity, confidence, remediation and technology metadata |

Start a Copilot Chat session in Agent mode and ask it to use BATATS to scan or review the workspace. You can also reference the individual tools by name.

The scan and list tools return metadata, not source code. Source context is a separate action that requires confirmation, re-runs the matching Semgrep pack and applies local secret checks and redaction. BATATS' contributed tools are read-only: they do not write or delete workspace files. Copilot's own editor actions are separate from BATATS' tools and remain subject to your review.

## 10. Baselines, reports and history

### Save and compare a baseline

- Run **BATATS: Save Security Baseline** after reviewing a scan.
- Run **BATATS: Compare Against Security Baseline** after a later scan to see new, resolved and unchanged findings.
- Run **BATATS: Clear Security Baseline** to remove the saved baseline after confirmation.

The baseline is stored in VS Code workspace state, not committed to the source repository. Comparison uses stable fingerprints and counts duplicate occurrences. Line numbers are not part of the baseline identity.

### Export a report

Run **BATATS: Export Security Report** and choose JSON, Markdown, HTML or SARIF 2.1.0.

Reports include finding metadata, pack identity, severity, CWE, confidence, relative locations where possible, references, baseline data and selected dataflow coordinates. They do not embed raw source snippets or AI prompts. Secret findings contain masked previews only.

The HTML report is self-contained and escapes finding text. It does not load remote scripts, fonts, analytics or images.

### Save historical reports

Run **BATATS: Save Historical Security Reports**. BATATS writes timestamped JSON, Markdown, HTML and SARIF files to:

```text
.batats/reports/
```

Run **BATATS: Open Historical Security Reports** to browse the archive. HTML opens in your system browser; other formats open in VS Code. The default scan exclusions include this report directory.

## 11. GitHub Actions security gate

This repository includes `.github/workflows/batats-security.yml`. On pushes and pull requests targeting `main`, manual dispatches and the scheduled run, the workflow:

1. Installs Node dependencies and audits them for high/critical advisories.
2. Compiles the local scanners and runs supply-chain, benchmark and vulnerable/secure regression checks.
3. Runs the Python, JavaScript/TypeScript, Java and Go Semgrep rule packs with dataflow traces.
4. Produces SARIF 2.1.0 and evaluates it with the local fail-closed policy gate.
5. Uploads SARIF to GitHub Code Scanning when the repository token and event permissions allow it.
6. Archives the SARIF artifact.

The default policy threshold is `error`. Set the repository Actions variable `BATATS_FAIL_ON` to `error`, `warning`, `note` or `off` to change the threshold for push and pull-request runs. Manual workflow dispatch exposes the same choice.

## 12. Settings reference

Open **Settings** and search for `BATATS`.

| Setting | Purpose |
|---|---|
| `batats.semgrepPath` | Semgrep executable name or absolute path |
| `batats.exclude` | Workspace glob patterns excluded from scans |
| `batats.scanProfile` | Default `quick` or `workspace` profile |
| `batats.securityPacks.python.enabled` | Enable Python SAST |
| `batats.securityPacks.secrets.enabled` | Enable Secret Detection |
| `batats.securityPacks.infrastructure.enabled` | Enable Infrastructure Security |
| `batats.securityPacks.javascript.enabled` | Enable JavaScript/TypeScript SAST |
| `batats.securityPacks.java.enabled` | Enable Java SAST |
| `batats.securityPacks.go.enabled` | Enable Go SAST |
| `batats.securityPacks.sca.enabled` | Enable the separate OSV SCA action |
| `batats.securityPacks.maxFiles` | Maximum files enumerated by local text packs |
| `batats.securityPacks.maxFileBytes` | Maximum file size read by local text packs |
| `batats.securityPacks.sca.maxDependencies` | Maximum exact dependency count for one OSV run |
| `batats.securityPacks.sca.requestTimeoutMs` | Timeout for an OSV request |
| `batats.securityPacks.sca.intelligenceRequestTimeoutMs` | Timeout for one KEV/EPSS request |
| `batats.securityPacks.sca.intelligenceMaxCves` | Maximum CVE identifiers in one risk-intelligence run |
| `batats.securityPacks.sca.intelligenceCacheTtlMs` | Lifetime of locally cached KEV/EPSS source data |
| `batats.securityPacks.sca.licenseReviewList` | License identifiers to flag for manual review |
| `batats.ai.provider` | Selected Groq or OpenRouter provider |
| `batats.ai.groq.model` | Groq model identifier |
| `batats.ai.openrouter.model` | OpenRouter model identifier |
| `batats.ai.requestTimeoutMs` | Timeout for AI provider requests |
| `batats.ai.retryAttempts` | Bounded retries for explicit transient HTTP responses |
| `batats.ai.retryBaseDelayMs` | Base delay for transient HTTP retries |
| `batats.ai.contextMaxLines` | Maximum source context lines for in-extension AI analysis |
| `batats.ai.contextMaxCharacters` | Maximum source context characters for in-extension AI analysis |
| `batats.pythonPath` | Python executable used for parse-only fix validation |
| `batats.javaPath` | Java executable from a JDK used for parse-only validation |
| `batats.gofmtPath` | Go formatter/parser executable used for syntax validation |
| `batats.fixValidationTimeoutMs` | Time limit for local syntax validation |

Invalid or excessive limits are clamped or rejected by the scanner where applicable. Keep the configured bounds appropriate for the size and trust level of the workspace.

## 13. Privacy and network activity

| Operation | Runs locally or contacts a service? | Data BATATS sends |
|---|---|---|
| Python / JavaScript / TypeScript / Java / Go SAST | Local Semgrep process | BATATS does not submit source snippets through its own scanner request path |
| Secret Detection | Local | No network request from the BATATS scanner |
| Infrastructure Security | Local | No network request from the BATATS scanner |
| SBOM export and license review | Local | No network request |
| SCA | OSV API, only after confirmation | Package name, ecosystem and exact version |
| CISA KEV | Downloads the public catalog after confirmation | No project-specific identifiers are sent |
| FIRST EPSS | Queries the service after confirmation | CVE identifiers only |
| In-extension AI explanation / fix | Selected Groq or OpenRouter provider, only after confirmation | Finding metadata and bounded source context after local secret checks and best-effort redaction |
| Copilot source-context tool | Copilot model after explicit tool confirmation | Bounded, revalidated and redacted source excerpt |
| Baseline / historical reports | Local workspace state or files | No automatic upload by BATATS |

AI provider and Copilot privacy, retention and processing terms are controlled by those services. Redaction is best-effort; never approve an external request without reviewing its contents and the applicable provider policy.

Semgrep itself is a separately installed tool. Its own telemetry and network behavior are controlled by the Semgrep distribution and its configuration, independently of BATATS' explicit OSV and AI requests.

## 14. Troubleshooting

### BATATS cannot find Semgrep

- Run **BATATS: Check Semgrep Installation**.
- Confirm `semgrep` is on the PATH inherited by VS Code.
- Set `batats.semgrepPath` to the absolute executable path if needed.
- Confirm the installed version meets the tested baseline.

### A pack does not run

- Check the corresponding **BATATS › Security Packs** setting.
- Confirm that the workspace is open and supported files are inside it.
- Check the scan status and notification for an enumeration limit, oversized file or scanner error.
- Review **BATATS › Exclude**; an exclusion can intentionally omit files.

### SCA reports no exact-pinned dependencies

BATATS does not guess version ranges, floating tags, unresolved properties or dynamic dependency expressions. Check that a supported lockfile or literal supported declaration is present. For npm, prefer a committed lockfile. For other ecosystems, inspect the supported-input table above.

### Risk review or remediation planner says the OSV data is stale

A dependency manifest changed after the last successful OSV scan. Run **BATATS: Scan Dependency Vulnerabilities (OSV)** again and approve a fresh query. A risk report or remediation proposal must not be based on a different manifest snapshot.

### AI request fails or the provider rejects the model

- Run **BATATS: Check AI Provider Configuration**.
- Confirm the API key is configured for the selected provider.
- Verify that the model identifier is currently available to your account and supports the requested structured JSON response format.
- Check the provider's rate limits and current service status.
- Use **BATATS: Test AI Provider Connection**; it does not send workspace source code.

### A fix proposal cannot be validated

The required local validator must be installed and available:

- Python: configured `batats.pythonPath`
- Java: a JDK and configured `batats.javaPath`
- Go: configured `batats.gofmtPath`
- JavaScript/TypeScript: bundled TypeScript parser

Validation is syntax-only and fails closed when it cannot run. A failed validation means BATATS will not apply the proposed patch.

### A finding returns after a successful fix

A finding disappearing from one enabled Semgrep scan is evidence only that the active rule no longer matched that location. Review the resulting code, run tests and scan the broader project. BATATS attempts guarded rollback when its post-fix scan detects the target finding or new findings, but a rollback is refused when the document has changed since the approved patch was applied.

## 15. Recommended review workflow

For a routine developer review:

1. Open and trust the project workspace.
2. Check Semgrep and review pack settings and exclusions.
3. Run **Scan All Enabled Workspace Packs**.
4. Triage findings in the Dashboard and Findings tree; inspect high-confidence taint results first, then review pattern findings in application context.
5. Re-scan changed files after remediation.
6. Run SCA and approve the package-coordinate query to OSV.
7. Review KEV / EPSS intelligence and create a safe remediation plan only while the manifest snapshot is current.
8. Export a CycloneDX SBOM and review license metadata when a supply-chain inventory is needed.
9. Save a security baseline and export a report after reviewing the results.
10. Verify fixes with project tests, a fresh BATATS scan and the repository's CI security gate.

BATATS is designed to make evidence and uncertainty visible. Use it to prioritize and investigate work; keep the final security decision, dependency update and release approval with the development team.
