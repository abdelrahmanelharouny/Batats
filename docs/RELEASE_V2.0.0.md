# BATATS V2.0.0

**Release date:** 4 December 2026  
**Package:** batats  
**VS Code publisher:** batats  
**Artifact:** BATATS.vsix

## Product summary

BATATS V2 is a local-first security workbench for Visual Studio Code. It combines multi-language static analysis, local secret and infrastructure checks, opt-in dependency vulnerability lookups, native Copilot Agent tools, and a developer-controlled AI fix lifecycle.

## Detection coverage

| Area | Shipped capability |
|---|---|
| Python SAST | 20 Semgrep rules |
| JavaScript / TypeScript SAST | 6 Semgrep rules |
| Java SAST | 7 Semgrep rules |
| Go SAST | 7 Semgrep rules |
| Secret Detection | Local, best-effort patterns and entropy heuristics; masked finding metadata |
| Software Composition Analysis | Exact-pinned PyPI/npm dependencies sent to OSV only after explicit consent |
| Infrastructure Security | Local checks for Dockerfiles, Terraform, Kubernetes YAML and GitHub Actions |
| Reporting | JSON, Markdown, self-contained HTML and SARIF 2.1.0 |
| DevSecOps | SARIF severity policy, GitHub Code Scanning integration and retained workflow artifacts |

The 40 SAST rules are split across four independently scoped language packs. Regression corpora demonstrate the behavior of modeled vulnerable and secure fixtures; they are not a universal precision or recall benchmark.

## Copilot Agent Mode

BATATS exposes native read-only security tools for:
- Scanning the active supported file or the workspace with matching language packs.
- Listing stored finding metadata.
- Returning bounded source excerpts only through a separate explicit confirmation step, after finding revalidation and best-effort secret redaction.
- Reporting the actual security-rule coverage available in the installed extension.

Workspace pack results are staged before commit. A failed or cancelled language scan does not partially replace the existing SAST pack findings.

## AI Security Copilot and fixes

The advisory AI workflow supports Python, JavaScript, TypeScript, Java and Go:
1. Explain a selected finding with source context only after the required consent.
2. Generate a language-aware narrow fix proposal.
3. Validate the complete candidate with its matching syntax adapter.
4. Preview the diff and require explicit developer approval.
5. Re-run the matching local SAST pack and compare finding fingerprints.
6. Attempt a guarded rollback for persistent findings, new findings or verification failures.

Python uses an isolated AST parser, JavaScript/TypeScript uses the bundled TypeScript parser, Java uses the JDK compiler front-end in parse-only mode, and Go uses gofmt syntax validation. Missing parser tools fail closed. Rollback verifies the document identity, version and exact applied text so it does not overwrite subsequent developer edits.

**Important boundary:** syntax parsing is not type checking, project compilation, dependency resolution, runtime testing or proof that a change is secure. AI-generated code and commands are never executed.

## Privacy and trust

- Local SAST, secret and infrastructure scans keep workspace source on the developer's machine.
- OSV checks send supported package coordinates and exact versions only after a separate confirmation.
- Optional AI requests require explicit per-request consent.
- Provider keys are stored in VS Code SecretStorage.
- No automatic AI provider failover or automatic patch application is performed.
- Secret detection and AI redaction are best-effort and cannot guarantee identification of every credential format.

## Validation gates

The repository acceptance pipeline runs compilation, lint, extension-host tests, Python and multi-language Semgrep regression tests, SARIF policy tests, website acceptance tests and release-readiness validation before creating a VSIX.

See [V2 Acceptance](V2_ACCEPTANCE.md), [Multi-Language Fix Engine](MULTI_LANGUAGE_FIX_ENGINE.md), [Security Packs](SECURITY_PACKS.md) and [Advanced Security Intelligence](ADVANCED_SECURITY_INTELLIGENCE.md) for detailed boundaries and limitations.
