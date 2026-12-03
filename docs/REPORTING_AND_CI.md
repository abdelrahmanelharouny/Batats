# BATATS Reporting, Baselines and DevSecOps

BATATS keeps interactive workspace results separate from CI scan output. It supports JSON, Markdown, self-contained HTML and SARIF 2.1.0. Reports include scanner pack identity, severity, CWE, confidence, technology, relative file locations where possible, stable finding fingerprints and baseline deltas. They do not embed source snippets, AI prompts or raw credential values. Secret findings contain only masked previews.

## Export from VS Code

1. Run the required Python or enabled security-pack scans.
2. Run **BATATS: Export Security Report**.
3. Choose JSON, Markdown, HTML or SARIF 2.1.0 and select a destination.

The HTML report is a portable single file. It uses escaped user-controlled finding text and local CSS, and does not load remote JavaScript, fonts, images or analytics. External reference links from the vulnerability database are retained only when they use HTTP or HTTPS.

## Security baseline comparison

Use:
- **BATATS: Save Security Baseline** to save the current finding inventory to the extension's workspaceState.
- **BATATS: Compare Against Security Baseline** to view added, resolved and unchanged findings.
- **BATATS: Clear Security Baseline** to delete the saved baseline after a confirmation.

Comparison uses stable finding fingerprints and counts duplicate occurrences as a multiset. Line numbers are not part of the fingerprint, so an insertion above a finding does not automatically make it a new issue. Baselines are local VS Code workspace state and are not committed to the repository or automatically shared with teammates. Save a new baseline only after reviewing the current result set.

## Historical reports

**BATATS: Save Historical Security Reports** writes timestamped JSON, Markdown, HTML and SARIF files to .batats/reports/ in the first workspace folder. **BATATS: Open Historical Security Reports** lists the archived reports. HTML opens in the system browser; text and SARIF reports open in VS Code.

The report archive is excluded from BATATS' default scan configuration. Keep it out of source control if your team does not want to version generated security metadata.

## SARIF and GitHub Code Scanning

BATATS emits SARIF 2.1.0 with workspace-relative artifact locations, rule metadata, severity levels, CWE, pack and technology metadata, references and stable partial fingerprints. Taint findings include SARIF 2.1.0 `codeFlows` when Semgrep emits source, intermediate and sink coordinates. The `dataflowTraceStatus` property distinguishes an available trace from one not emitted by the active engine. They do not include source snippets or credential values.

The repository workflow .github/workflows/batats-security.yml:
- Runs vulnerable/secure regression checks for JavaScript/TypeScript, Java and Go, including required source-to-sink evidence for the configured taint rules.
- Runs the Python, JavaScript/TypeScript, Java and Go Semgrep rule packs with `--dataflow-traces` on pushes and pull requests targeting main, on manual dispatch, and weekly.
- Produces batats.sarif.
- Evaluates the SARIF with the local fail-closed policy gate.
- Uploads SARIF to GitHub Code Scanning when the repository supports it and the workflow token has permission. Fork pull requests are scanned and gated but do not receive a SARIF upload using the restricted fork token.
- Archives SARIF as a GitHub Actions artifact for 90 days.

The upload uses github/codeql-action/upload-sarif@v4. The job grants security-events: write, plus read-only contents/actions permissions. No PAT is stored in the repository.

## Severity threshold and policy gate

Run the gate directly:

    node scripts/check-sarif-policy.mjs --input batats.sarif --fail-on error

Supported thresholds:
- error: fail on ERROR findings (default).
- warning: fail on ERROR or WARNING.
- note: fail on ERROR, WARNING or INFO mapped to SARIF note.
- off: do not fail on findings, but invalid SARIF or an incomplete scan still fails closed.

The workflow exposes a manual-dispatch choice for the threshold. For push and pull-request runs, set the repository Actions variable BATATS_FAIL_ON to error, warning, note or off; if it is absent, error is used.

Exit codes:
- 0: policy passed.
- 1: one or more findings meet the configured threshold.
- 2: invalid SARIF, unsupported result level, missing results, or a scanner invocation marked unsuccessful.

The gate evaluates SARIF already produced by the scanner; it does not run Semgrep itself. The workflow runs Semgrep before invoking the gate, so a failed or incomplete Semgrep run also fails the workflow.

## Changed-file scanning

In the editor, **BATATS: Re-scan Changed Files** was expanded to target previously scanned changed files across the enabled local packs: Python, JavaScript/TypeScript, Java, Go, secret and infrastructure scanning. A changed dependency manifest triggers a fresh OSV consent prompt before SCA is queried again. Failed or cancelled scans keep prior results for the affected pack.

The GitHub Security Gate currently runs full repository Python, JavaScript/TypeScript, Java and Go SAST passes, not a partial upload, so GitHub Code Scanning receives a complete analysis for those language packs. It deliberately excludes vulnerable/secure test fixtures, docs, scripts, website assets, build output and generated reports. Secret and infrastructure packs are currently run locally in the extension; the CI workflow does not claim those two checks ran unless a later CI pack job is explicitly added.

## Interpretation and limitations

- A clean scan is not proof that a system is secure.
- A taint trace demonstrates a path within the configured rule's source/sink/sanitizer model, not a complete proof of exploitability or a guarantee that every framework path is covered.
- When a trace is emitted, BATATS stores and exports only trace coordinates; it intentionally discards source-code snippets attached to Semgrep dataflow traces. When a trace is absent, no synthetic `codeFlows` are created.
- Baseline comparison detects inventory changes; it does not prove exploitability or remediation correctness.
- SARIF policy evaluates the enabled Semgrep rules in that CI job, not every BATATS extension pack.
- Pattern findings are not source-to-sink evidence; review confidence and rule context before prioritizing them.
- SCA is a point-in-time OSV lookup for supported exact-pinned dependencies.
- Secret and infrastructure detection are best-effort bounded pattern checks.
- Suppressed findings remain in exported reports and baseline comparisons.
- GitHub Code Scanning availability and upload are subject to repository feature availability, plan and workflow permissions.


## Phase 10 validation coverage

The multi-platform CI extension-host suite includes deterministic tests for local Secret Detection, Infrastructure Security, exact-pin SCA manifest parsing and OSV request minimization, findings isolation, report privacy, baselines, fix approval and verification, and Copilot privacy boundaries. The language-pack validators check every Semgrep rule's identity, severity, CWE, confidence, category and remediation metadata, expected vulnerable finding metadata, and zero findings on secure fixtures. Taint rules must declare their analysis mode and modeled source/sink.

The tagged VSIX workflow runs compilation, lint, extension-host tests, Python and additional-language vulnerable/secure regression corpora, SARIF policy tests and release-readiness validation before packaging. OSV lookups and live AI provider behavior remain consent-gated integrations; their network behavior is tested with deterministic mocked responses rather than sending repository source or provider credentials to CI.
