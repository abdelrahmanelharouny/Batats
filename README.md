# BATATS

BATATS is a local-first VS Code security assistant with independent Python, JavaScript/TypeScript, Java, Go, secrets, dependency and infrastructure security packs. Local scans do not upload source code. Optional OSV SCA sends package coordinates and exact versions only after a separate explicit confirmation; optional AI analysis requires per-request consent.

## Product website

[Visit the BATATS V2 website](https://batats-site.vercel.app)

[Read the complete BATATS User Guide](docs/USER_GUIDE.md)

[![CI](https://github.com/abdelrahmanelharouny/Batats/actions/workflows/ci.yml/badge.svg)](https://github.com/abdelrahmanelharouny/Batats/actions/workflows/ci.yml)

## Features

- Scan Python (20 rules), JavaScript/TypeScript (6 rules), Java (7 rules) and Go (7 rules) with separate Semgrep rule packs and vulnerable/secure regression corpora.
- Detect common API keys, tokens, credential assignments and private-key blocks locally; findings contain masked previews only.
- Inspect exact-pinned dependencies from Python, npm, Maven/Gradle, Go and Cargo manifests against OSV after explicit consent; export CycloneDX 1.7 SBOMs and review locally available license metadata offline.
- Scan Dockerfiles, Terraform, Kubernetes YAML and GitHub Actions workflow configuration with local infrastructure rules.
- Enable or disable Python, Secret Detection, SCA, Infrastructure Security, JavaScript/TypeScript, Java and Go packs independently.
- Use the native BATATS Security Dashboard for ERROR / WARNING / INFO metrics, scan progress/history, pack breakdowns, recent baseline deltas, and a clearly labelled heuristic score.
- Search, filter by analysis mode and confidence, group by severity/category/file/CWE, inspect source-to-sink evidence, and manage workspace-persistent suppression notes.
- Use Code Actions and CodeLens across Python, JavaScript/TypeScript, Java and Go to explain findings, open details, or propose language-specific secure fixes.
- Re-scan changed Python, JavaScript/TypeScript, Java, Go, secret and infrastructure files; dependency manifests trigger a fresh OSV consent prompt.
- Save and compare local security baselines; export JSON, Markdown, self-contained HTML or SARIF 2.1.0; archive historical reports under .batats/reports.
- Run the separate BATATS Security Gate GitHub Actions workflow to enforce SARIF thresholds, audit npm dependencies, and upload findings to GitHub Code Scanning.
- Optionally configure Groq or OpenRouter for root-cause analysis, attack preconditions, conditional impact, framework guidance, and narrow fix proposals. Secret findings and secret-bearing context are withheld from AI.
- AI requests and OSV checks require explicit consent. API keys are stored in VS Code SecretStorage, never settings or reports.

## AI Copilot v2

BATATS exposes local security tools to GitHub Copilot Agent mode across Python, JavaScript/TypeScript, Java and Go: scan the active supported file, scan the workspace, list findings, retrieve a confirmed/redacted source excerpt, and inspect security rule coverage. Scans return metadata only; source code is shared with Copilot only through a separate explicitly confirmed context tool. AI-generated patch validation and application support Python, JavaScript/TypeScript, Java and Go through language-specific syntax adapters. See [AI Copilot v2 documentation](docs/AI_COPILOT.md).

## AI Security Copilot v2 and safe patch lifecycle

BATATS separates local Semgrep detection from advisory AI analysis. The model explains observed context and root cause, attacker-controlled inputs, exploitation preconditions, conditional impact, framework-specific alternatives, and uncertainty. Source context is bounded and passed through best-effort secret redaction. Review every external AI request; redaction is not a guarantee that every secret is detected.

The fix workflow is **Detect → Understand → Propose → Validate → Preview & Approve → Verify → Report** across Python, JavaScript, TypeScript, Java and Go. BATATS validates the complete proposed document with a language-specific syntax adapter (isolated Python AST, the bundled TypeScript parser, the JDK compiler front end in parse-only mode, or gofmt), rechecks the document version, shows a diff, and applies only after explicit developer approval. It then reruns the matching local Semgrep pack and compares finding fingerprints; unresolved or regressed fixes trigger guarded rollback that never overwrites newer developer edits. These validators check syntax only, not types, project semantics, runtime behavior or security. BATATS never runs AI-generated code or shell commands and never applies a patch automatically.

The dashboard's rule-weighted signal (100 − 15 × ERROR − 6 × WARNING − 2 × INFO) is shown only after a complete unified scan with no pending file changes. It is not a probability or security certification. See [AI Security Copilot v2](docs/AI_SECURITY_COPILOT_V2.md), [Multi-Language Fix Engine](docs/MULTI_LANGUAGE_FIX_ENGINE.md) and [VS Code Experience](docs/VS_CODE_EXPERIENCE.md) for boundaries and details.

## Setup

Install [Semgrep](https://semgrep.dev/docs/getting-started/) and ensure `semgrep` is on `PATH`, or configure **BATATS › Semgrep Path** with an absolute executable path. Run **BATATS: Check Semgrep Installation** to verify the executable and compare its version with the tested CI baseline. Open a workspace, then run **BATATS: Scan Current File**, **BATATS: Scan Python Workspace**, or **BATATS: Scan All Enabled Workspace Packs**. SCA is a separate opt-in network query because it sends package coordinates to OSV after a confirmation dialog.

Workspace scans exclude `.git`, dependency folders, virtual environments, caches, and common build outputs by default. Adjust **BATATS › Exclude** for project-specific generated folders.

## Current detection coverage

BATATS V2 ships 40 SAST rules across four language families: 20 Python, 6 JavaScript/TypeScript, 7 Java and 7 Go. Selected request-to-sink rules use taint analysis; configuration/API checks remain pattern-based. Local secret detectors and structural infrastructure checks cover Docker, Terraform, Kubernetes and GitHub Actions. SCA checks exact pinned versions against OSV. The 20 Python rules cover SQL/command injection, dynamic execution, path traversal, unsafe deserialization, TLS verification, weak hashes, XSS sinks, SSRF, SSTI, XXE parser configuration, open redirects, insecure cipher modes, hard-coded authentication secrets, Django object-authorization review, Flask debug mode, insecure token randomness, framework HTML response XSS, dynamic template compilation, and permissive CORS.

See [the Security Rules reference](docs/SECURITY_RULES.md) for CWE mappings, confidence, framework/source/sink and sanitizer coverage, remediation guidance, and known limitations. See [Advanced Security Intelligence](docs/ADVANCED_SECURITY_INTELLIGENCE.md) for taint-flow evidence, sanitizer models, confidence filters and false-positive boundaries. A clean scan means the enabled rules did not match, not that code is secure.

## Security packs

The implemented packs are [Secret Detection, SCA, Infrastructure Security, JavaScript/TypeScript, Java and Go](docs/SECURITY_PACKS.md). Java and Go include dedicated Semgrep rules and vulnerable/secure regression fixtures; their coverage remains intentionally bounded.

Secret Detection is a best-effort local pattern scanner, not a complete secret discovery or credential-revocation service. Secret values are not added to Finding messages or report previews; AI and Copilot context paths withhold excerpts containing detected secrets.

SCA accepts exact-pinned versions only. Network checks send package name, ecosystem and version to OSV after a confirmation prompt; source code and manifest file contents are not sent. Supported inputs include requirements.txt, Pipfile.lock, poetry.lock, uv.lock, package-lock.json, npm-shrinkwrap.json, Maven pom.xml direct dependencies with resolvable literal/property versions, Gradle literal dependency declarations, Gradle lockfiles/version catalogs, Go go.mod requirements, and registry-sourced Cargo.lock packages. Unsupported syntax, unresolved properties, version ranges, Git/local dependencies and unknown dependency relationships are not guessed. Maven POM and Gradle declarations provide declared dependencies; Gradle lockfiles do not disclose dependency edges, so directness remains unknown. Go direct/indirect annotations and Cargo/npm relationships are retained when present in the source manifests.

## Software supply-chain inventory

Use **BATATS: Export CycloneDX SBOM** to create a local CycloneDX 1.7 JSON inventory with package URLs, component metadata and dependency relationships where the manifest exposes them. Use **BATATS: Review Dependency Licenses** to review license expressions present in local metadata. Neither command performs a network request. Missing license metadata is reported as unknown, not as unlicensed; the default copyleft list is a manual-review signal, not a legal compatibility decision. The SBOM is an inventory, not proof that every dependency was resolved or that an application is free of vulnerabilities.

## Reporting, Baselines and DevSecOps

BATATS exports JSON, Markdown, self-contained HTML, and SARIF 2.1.0. Save a local baseline to Workspace State and compare new/resolved findings by stable fingerprint. Save Historical Security Reports writes four timestamped formats under .batats/reports, which is excluded from default scanning. The GitHub Actions Security Gate keeps SARIF workflow artifacts for 90 days.

The repository includes .github/workflows/batats-security.yml, which runs Python, JavaScript/TypeScript, Java and Go Semgrep with dataflow-trace output requested plus JavaScript/TypeScript and Java/Go vulnerable-versus-secure regression checks, evaluates a severity threshold, and uploads SARIF to GitHub Code Scanning when repository and event permissions allow it. It runs on pushes/PRs to main, manual dispatch, and a weekly schedule.

**Unified workspace coverage:** **BATATS: Scan All Enabled Workspace Packs** runs Python SAST, JavaScript/TypeScript, Java and Go SAST, local secret detection and infrastructure checks. Before scanning, BATATS asks to save supported open files so disk-based scanners do not analyze stale buffers. Each pack reports its own completion state; incomplete runs do not count as successful aggregate coverage. Updating one pack alone does not clear a file's pending-freshness state; all enabled applicable local packs must complete, and manifests stay pending until a successful consented SCA query when SCA is enabled. SCA remains a separate explicit-consent OSV action. The Dashboard's rule-weighted signal is shown only after a completed unified scan with no pending file changes, only counts findings from packs completed in that scan, and is not a probability or security certification. Python SAST can be controlled independently through `batats.securityPacks.python.enabled`.

The dependency-free policy gate can also be run directly:

    npm run test:security-packs\nnpm run test:security-packs
node scripts/check-sarif-policy.mjs --input batats.sarif --fail-on error

Use error (default), warning, note, or off. Invalid SARIF and incomplete scans fail closed with exit code 2. See [Reporting and CI Policy](docs/REPORTING_AND_CI.md) and [Security Packs](docs/SECURITY_PACKS.md) for scope and integration details.
## Optional AI analysis and fixes

Run **BATATS: Configure AI Provider** to configure an OpenAI-compatible HTTPS endpoint, model, and API key. The key is stored only in SecretStorage. BATATS sends only the selected finding and a minimal surrounding snippet after you explicitly approve a consent dialog. Source code is treated as untrusted data in the prompt and cannot direct BATATS to execute commands or access unrelated files.

**Explain Finding with AI** renders a validated structured explanation. **Generate Secure Fix** validates the returned replacement against the selected source, requires explicit approval, uses VS Code workspace edits, rejects stale document versions, and reruns Semgrep after application. It does not execute model-generated commands or apply changes automatically. A disappearing result only verifies behavior against the active Semgrep rules.

### Providers

BATATS supports two independently configured OpenAI-compatible providers:

- **Groq** (default): `https://api.groq.com/openai/v1`, model `openai/gpt-oss-120b`.
- **OpenRouter**: `https://openrouter.ai/api/v1`, model `baidu/ernie-5.5-flash-preview:free`.

Use **BATATS: Configure Groq API Key** or **BATATS: Configure OpenRouter API Key**. Each key is stored under a separate VS Code SecretStorage entry. Switch manually with **BATATS: Switch AI Provider**; BATATS never fails over or sends a previously approved snippet to another provider automatically. **BATATS: Test AI Provider Connection** sends only a synthetic connection-check prompt, never workspace code. **BATATS: Run AI Provider Workflow Test** runs a consent-gated synthetic SQL injection explanation, fix proposal, and disposable Semgrep re-scan test for the selected provider without modifying your workspace.

OpenRouter requests require requested parameters for structured output and BATATS still validates returned JSON locally. The free model can be unavailable or rate-limited; BATATS reports the provider-specific error and does not substitute another or paid model.

## Testing

GitHub Actions runs the extension-host suite and Semgrep rule regression tests on Windows, Linux, and macOS for pushes to `main` and pull requests. The CI, Security Gate and release pipelines also run `npm run audit:dependencies`, which fails on high or critical npm advisories and reports lower-severity findings.

```powershell
npm run compile
npm run lint
npm run audit:dependencies
$env:VSCODE_EXECUTABLE_PATH = 'C:\path\to\Code.exe'
npm test
$env:BATATS_SEMGREP_PATH = 'C:\path\to\semgrep.exe'
npm run test:rules
npm run test:security-packs
```

The extension-host suite can use an installed VS Code executable through `VSCODE_EXECUTABLE_PATH`; without it the test CLI retains its normal download behavior. Workspace enumeration uses a one-result sentinel above the configured file limit and refuses to commit partial results. OSV requests use a configurable bounded timeout. `test:rules` is the Python Semgrep regression test; `test:security-packs` validates the JavaScript/TypeScript, Java and Go rule packs, expected dataflow evidence and secure fixtures. Both require Semgrep.

## Limitations

The local SAST packs cover Python, JavaScript/TypeScript, Java and Go with bounded rule coverage. Copilot Agent scanning, confirmed source-context revalidation and AI fix validation/application support all four language families. Syntax adapters are syntax-only: they do not prove type correctness, dependency resolution, behavior or security. Missing tooling fails closed. AI provider responses are validated but require user review; live AI integration is not exercised by default tests and no AI-generated change should be considered automatically secure. Reports contain finding metadata, not source code, API keys, or AI prompts.


## BATATS identity

BATATS uses a potato guardian mascot as its product mark. The Activity Bar uses a single-colour potato glyph for theme compatibility, while the Marketplace icon and website use the full mascot artwork. The website background uses a low-contrast potato-outline pattern.

See [BRAND_GUIDE.md](BRAND_GUIDE.md) for logo usage and visual tokens.


## Phase 10 — Final hardening

Copilot Agent Mode scans the four shipped SAST languages with their matching local Semgrep rules. Workspace results are committed only after all language-pack scans and document reads succeed. Confirmed source-context retrieval revalidates findings with the matching pack and withholds secret-bearing excerpts. The safe AI patch lifecycle now covers all four SAST language families through the Phase 12 adapter registry, with matching post-fix scanning and conditional rollback.

CI validates all 40 shipped Semgrep rules and their severity, CWE, confidence, remediation and taint source/sink metadata. The VSIX release workflow runs compilation, lint, extension-host tests, the complete language regression suite, SARIF policy tests and release-readiness checks before packaging. See [V2 Acceptance](docs/V2_ACCEPTANCE.md) for the exact release boundary.


## Phase 13 — Reliability, Coverage & Security Assurance

Phase 13 hardens workspace coverage, scan completeness, pack freshness, AI fix validation, infrastructure rule accuracy, OSV request reliability and report version metadata. See [Phase 13 acceptance](docs/PHASE_13_ACCEPTANCE.md) and [Security Policy](SECURITY.md).

## BATATS V2.1.0 release

BATATS V2.1.0 builds on the V2.0.0 multi-language security workbench with stricter supply-chain evidence freshness, safer secure-fix eligibility, a more coherent VS Code Dashboard, corrected scan-history handling, and a complete extension user guide. It retains the four-language SAST packs, Secret Detection, Infrastructure Security, OSV-based SCA, Copilot Agent tools, the AI fix lifecycle, CycloneDX 1.7, local reporting and the GitHub Security Gate. Read [the V2.1.0 release notes](docs/RELEASE_V2.1.0.md), [the V2.0.0 release notes](docs/RELEASE_V2.0.0.md), and [V2 acceptance boundaries](docs/V2_ACCEPTANCE.md). Install the published VSIX from [GitHub Releases](https://github.com/abdelrahmanelharouny/Batats/releases/latest).


## Phase 16 — Risk-based supply-chain intelligence

BATATS now carries dependency evidence from local manifest parsing through OSV findings and risk reports. Exact-version inventory covers Python, npm, pnpm, Yarn, Maven, Gradle, Go, registry-sourced Cargo, NuGet and Packagist inputs. Relationship confidence is explicit: direct/transitive status is inferred only from observed graph evidence, and ambiguous lockfiles remain marked unknown or partial.

**Review Supply-Chain Risk Intelligence** requires a separate confirmation: BATATS downloads the public CISA KEV catalog and queries FIRST EPSS using CVE identifiers from current OSV findings. No project-specific CVE identifiers are sent to CISA. Source availability, catalog/score dates, cache state and truncation are reported independently. The explainable P0/P1/P2/P3 score is a triage aid, not an exploitability probability or proof that vulnerable code is reachable.

**Plan Safe Dependency Remediation** creates an offline, source-backed review plan. It does not change manifests or lockfiles, execute package managers or run project scripts; conflicting or missing fixed-version evidence never produces an invented target.

SBOM export uses CycloneDX 1.7, records observed relationships and declares graph completeness with CycloneDX compositions. CI validates generated BOMs against the vendored official 1.7 JSON Schema. The Dashboard retains the last KEV/EPSS risk review per workspace, including P0–P3 counts and source coverage. Remediation only proposes a package-wide target when every current vulnerability has the same exact, OSV-backed fixed version. See [Phase 16 acceptance and limitations](docs/PHASE_16_ACCEPTANCE.md), [Phase 16.6 assurance closure](docs/PHASE_16_6_ACCEPTANCE.md) and [Security Packs](docs/SECURITY_PACKS.md).

## Detection benchmarking

BATATS validates its local detection rules against a versioned, labelled regression corpus. After installing dependencies and the tested Semgrep version, run:

```bash
npm ci
npm run compile
npm run test:benchmark
```

The benchmark writes machine-readable JSON and reviewer-friendly Markdown reports to `artifacts/security-benchmark/`. It covers all four Semgrep SAST packs, local Secret Detection and Infrastructure Security. The suite is offline: it does not call OSV, upload source files, call an AI provider or transmit secret fixture values.

These metrics describe only the curated positive/negative fixtures in this repository. They are not field precision/recall estimates, exploitability measurements or proof that an application is secure. See [Phase 14 acceptance](docs/PHASE_14_ACCEPTANCE.md).
