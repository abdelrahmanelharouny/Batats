# BATATS V2.1.0

**Release date:** 12 December 2026  
**Package:** `batats`  
**VS Code publisher:** `batats`  
**VSIX artifact:** `BATATS.vsix`  
**Previous release:** [BATATS V2.0.0](RELEASE_V2.0.0.md)

## Release summary

BATATS V2.1.0 consolidates the Phase 16 supply-chain capabilities and closes the issues discovered during the pre-release deep review. The release focuses on evidence freshness, safe action eligibility, a clearer VS Code workflow and complete usage documentation.

## What's new

### Supply-chain intelligence and assurance

- Exact-version inventory and graph evidence across Python/PyPI, npm, pnpm, Yarn, Maven, Gradle, Go, Cargo registry packages, NuGet and Packagist inputs. Unsupported, floating or ambiguous relationships remain unresolved rather than guessed.
- Consent-gated OSV queries send package name, ecosystem and exact version only.
- Separate KEV / EPSS enrichment downloads the public CISA KEV catalog and matches it locally, then queries FIRST EPSS using CVE identifiers. Project-specific CVE identifiers are not sent to CISA.
- Risk results retain independent source status, dates, cache state, truncation and P0–P3 triage priorities. These priorities are not exploit probabilities or proof of runtime reachability.
- Risk review and dependency remediation planning are bound to a SHA-256 fingerprint of the manifest paths and contents used in the last successful OSV run. Changed manifests require a new, separately consented OSV query before stale risk evidence or remediation proposals can be reused.
- Safe remediation remains proposal-only. A package-wide target is proposed only when every current vulnerability has a matching exact fix and all fixes agree. BATATS does not edit manifests, run package managers or execute project scripts.
- CycloneDX 1.7 export includes observed components, PURLs, relationships and completeness metadata. CI and release workflows validate generated output against the vendored official CycloneDX 1.7 JSON Schema.

### VS Code experience and correctness

- Secure-fix actions are shown and executed only for non-sensitive findings from matching supported source-language packs: Python, JavaScript/TypeScript, Java and Go.
- The Dashboard groups scan controls, supply-chain actions, SBOM and license review, baselines and reports; its scan labels are language-neutral.
- Clear Security History clears the actual recent-scan timeline, last-scan summary and stale new/resolved delta without deleting findings.
- Changed dependency-manifest detection includes supported Gradle build scripts and is aligned with SCA manifest discovery.
- AI configuration rejects whitespace-only model names and API keys. Retired settings that did not affect provider behavior have been removed.
- Risk-intelligence consent messages and documentation now describe the real outbound requests.

### Complete documentation

The new [BATATS User Guide](USER_GUIDE.md) explains installation, first-time setup, all scanner packs, every Command Palette feature, Dashboard and Findings workflows, AI and Copilot tools, SCA/OSV, KEV/EPSS, remediation, CycloneDX SBOM, license review, baselines, reports, GitHub Actions, settings, privacy and troubleshooting.

## Detection coverage

| Area | V2.1.0 capability |
|---|---|
| Python SAST | 20 Semgrep rules |
| JavaScript / TypeScript SAST | 6 Semgrep rules |
| Java SAST | 7 Semgrep rules |
| Go SAST | 7 Semgrep rules |
| Secret Detection | Local best-effort patterns and entropy checks; masked finding metadata |
| Infrastructure Security | Local Dockerfile, Terraform, Kubernetes YAML and GitHub Actions checks |
| Software Composition Analysis | Exact-version manifest inventory and explicit OSV queries across supported ecosystems |
| Supply-chain intelligence | CISA KEV catalog matching, FIRST EPSS CVE lookups, explainable risk reports and stale-evidence blocking |
| SBOM | CycloneDX 1.7 JSON export and official schema validation in CI/release acceptance |
| Reporting | JSON, Markdown, self-contained HTML and SARIF 2.1.0 |
| DevSecOps | GitHub Actions Security Gate, SARIF policy and Code Scanning integration |
| AI-assisted fixes | Python, JavaScript/TypeScript, Java and Go with syntax-only local validation, diff preview and explicit approval |

The SAST packs contain 40 Semgrep rules. Rule and regression coverage does not imply complete detection of every vulnerability class or universal precision/recall.

## Privacy and safety boundaries

- SAST, Secret Detection and Infrastructure Security run locally; BATATS' scanner request paths do not upload workspace source.
- OSV receives package coordinates and exact versions only after a separate confirmation.
- CISA KEV catalog data is downloaded publicly and matched locally; FIRST EPSS receives CVE identifiers only after confirmation.
- AI explanations and fix proposals require per-request consent and send bounded context after best-effort secret checks and redaction. Review the actual provider terms and request content.
- API keys remain in VS Code SecretStorage.
- Secure fixes are proposals. Validators check syntax only, not types, project compatibility, tests, runtime behavior or security correctness. A developer must review and approve the diff.
- Dependency remediation plans do not edit manifests or lockfiles and do not execute package managers.
- A complete scan or empty finding set is not a security certification.

## Validation gates

The release pipeline requires dependency auditing, TypeScript compilation, supply-chain and CycloneDX schema tests, linting, extension-host tests, all language rule regression suites, benchmark and SARIF policy checks, release-readiness checks, website acceptance, VSIX packaging and a clean-profile VS Code installation smoke test.

The main-branch CI matrix and Security Gate passed for the pre-release deep-review changes. The release workflow runs the full package and installation acceptance again against the tagged release commit.

## Installation

Download `BATATS.vsix` from the [BATATS GitHub Releases](https://github.com/abdelrahmanelharouny/Batats/releases/latest) page and install it through **Extensions: Install from VSIX...** in VS Code.

Install Semgrep separately and confirm that it is available on PATH, or configure **BATATS › Semgrep Path**. Refer to the [BATATS User Guide](USER_GUIDE.md) for the complete setup and workflows.
