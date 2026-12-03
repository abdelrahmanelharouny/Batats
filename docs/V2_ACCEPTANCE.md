# BATATS V2 Acceptance — Final Release

## Release boundary

Phases 10 and 12 close engineering hardening and define the verifiable product boundary for V2. Phase 11 delivers the V2 product website, version alignment, release automation and public V2.0.0 VSIX distribution. The acceptance boundary below remains explicit about what the shipped checks do and do not prove.

## Implemented product scope

| Capability | V2 acceptance boundary |
|---|---|
| Python SAST | 20 Semgrep rules with framework-aware sources, sinks and sanitizers |
| JavaScript / TypeScript SAST | 6 Semgrep rules |
| Java SAST | 7 Semgrep rules |
| Go SAST | 7 Semgrep rules |
| Advanced analysis | Bounded source-to-sink taint matching, confidence and explicit trace availability |
| Secret Detection | Local best-effort patterns and entropy heuristics; masked finding metadata |
| SCA | Supported exact-pinned PyPI/npm records queried against OSV only after explicit confirmation |
| Infrastructure | Local Docker, Terraform, Kubernetes and GitHub Actions checks |
| Reporting | JSON, Markdown, HTML and SARIF 2.1.0; local baselines and history |
| DevSecOps | SARIF policy gate, Code Scanning upload and retained SARIF artifacts |
| Copilot Agent | Current-file and workspace scans plus confirmed source-context review for all four SAST languages |
| AI Security Copilot | Advisory explanation and developer-approved fix lifecycle for Python, JavaScript/TypeScript, Java and Go using language-specific syntax validators, matching post-fix SAST and guarded rollback |

## Copilot transaction guarantees

A workspace Copilot scan stages results from the four language packs before replacing stored SAST pack results. If any Semgrep invocation is cancelled or fails, no staged pack results are committed. Each pack is replaced using its own identifier, preserving Secret Detection, SCA and Infrastructure findings.

Confirmed source-context review is limited to Python, JavaScript/TypeScript, Java and Go SAST findings. It re-runs the language-matched rules against the saved file, requires the same rule and location to remain present, rejects secret findings, checks the bounded excerpt with local secret detection, then applies credential redaction before returning the excerpt to the active Copilot conversation. Secret detection is best-effort, not a guarantee that every credential format is recognized.

The AI patch lifecycle supports Python, JavaScript/TypeScript, Java and Go. Each language uses its own syntax adapter; missing validators fail closed. See [Multi-Language Fix Engine](MULTI_LANGUAGE_FIX_ENGINE.md) for commands, transaction behavior, recovery guarantees and syntax-only limitations. Type-checking, dependency-aware compilation, project tests and runtime correctness are not guaranteed by these parsers.

## Phase 12 fix-engine acceptance

- AI proposals are language-specific and bound to the matching finding pack.
- Python, JS/TS, Java and Go complete-file syntax validators are required; absence or failure blocks application.
- Diff preview and explicit developer approval remain mandatory.
- Post-fix verification reruns the matching SAST pack and checks for persistent target and newly introduced findings.
- Non-resolved verification triggers guarded rollback; newer user edits are never overwritten.
- Tests cover valid/invalid fixtures for every language, profile resolution, pack mismatch, prompt selection and rollback conflicts.

## Automated acceptance gates

CI must pass on Ubuntu, Windows and macOS Intel:
- TypeScript compilation and ESLint.
- VS Code Extension Host tests.
- Python vulnerable/secure Semgrep corpus validation.
- JavaScript/TypeScript, Java and Go vulnerable/secure corpus validation.
- SARIF policy unit tests.
- Release metadata and all-40-rule metadata validation.

The tagged VSIX workflow must pass the same checks on Ubuntu before packaging. It also verifies tag/package version consistency and a non-empty VSIX artifact.

## What green tests mean

The regression corpus proves only the modeled fixtures. It is not a universal benchmark of precision, recall, exploitability, performance on every repository or absence of false negatives. Semgrep dataflow coordinates may be unavailable from an engine even when a taint-mode finding is returned; BATATS must retain the explicit `not-emitted` status and must never invent a source-to-sink trace.

Secret and infrastructure scanners are best-effort local analyzers. SCA coverage is restricted to supported exact-pinned manifests and a point-in-time OSV response. A clean BATATS scan is not proof that an application is secure.

## Phase 11 exit criteria

Phase 12 is the engineering baseline for the final product site and release. Phase 11 may publish V2.0.0 only after:
1. Website content and screenshots reflect the four SAST languages, all packs and Copilot boundaries above.
2. Package version, changelog and release tag are updated together to 2.0.0.
3. The release workflow succeeds and the VSIX installs in a clean VS Code profile.
4. The GitHub Release asset and website download URL resolve to the same v2.0.0 VSIX.
5. Website routes, responsive layout, accessibility basics and download behavior are checked.
