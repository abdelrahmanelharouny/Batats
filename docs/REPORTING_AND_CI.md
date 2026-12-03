# BATATS Reporting and CI Policy

BATATS can export findings as JSON, Markdown, or SARIF 2.1.0. The SARIF output is intended for downstream code-scanning systems and contains rule metadata, severity, CWE, confidence, relative file locations, and stable finding fingerprints. It does not include source snippets, API keys, or AI prompts.

## Export SARIF from VS Code

1. Run **BATATS: Scan Current File** or **BATATS: Scan Workspace**.
2. Run **BATATS: Export Security Report**.
3. Select **SARIF 2.1.0** and save a .sarif file.

File locations are workspace-relative where possible. Findings are mapped to SARIF levels (ERROR to error, WARNING to warning, INFO to note). The report includes a deterministic BATATS fingerprint and a SARIF line fingerprint to help consumers correlate results across runs. SARIF does not embed source content.

## CI policy gate

The repository includes a dependency-free SARIF policy gate:

    node scripts/check-sarif-policy.mjs --input batats.sarif --fail-on error

Thresholds:
- error (default): fail on errors.
- warning: fail on errors or warnings.
- note: fail on errors, warnings, or informational notes.
- off: do not fail on findings.

Exit codes:
- 0: policy passed.
- 1: one or more findings meet the configured threshold.
- 2: invalid SARIF or an incomplete scan. An incomplete scan fails closed even when the findings threshold is off.

The gate validates the SARIF version and run/result structure, applies the default SARIF result level (warning) when a result omits its level, and rejects unknown levels instead of silently ignoring them.

## Example GitHub Actions workflow

Use the same BATATS rules file that ships with the extension. This example generates SARIF directly from Semgrep in CI, applies the policy, and uploads the result to GitHub Code Scanning:

    name: BATATS security scan
    on:
      pull_request:
      push:
        branches: [main]
    permissions:
      contents: read
      security-events: write
    jobs:
      batats:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - uses: actions/setup-python@v5
            with:
              python-version: '3.12'
          - run: python -m pip install --disable-pip-version-check semgrep==1.187.0
          - name: Generate BATATS SARIF
            run: semgrep scan --config rules/python-security.yml --sarif --output batats.sarif .
          - name: Enforce security policy
            run: node scripts/check-sarif-policy.mjs --input batats.sarif --fail-on error
          - name: Upload SARIF
            if: always() && hashFiles('batats.sarif') != ''
            uses: github/codeql-action/upload-sarif@v3
            with:
              sarif_file: batats.sarif

Choose the threshold that matches the repository's rollout policy. Start with error for strict high-severity gating; use warning or note only when the team is ready to block on those additional findings. GitHub Code Scanning upload requires repository support and the security-events: write permission shown above.

## Interpretation and limitations

The CI gate evaluates only findings already present in a SARIF file; it does not run Semgrep itself. The example workflow runs Semgrep with BATATS' local rule pack before invoking the gate. A SARIF file with no findings is not proof that a codebase is secure. BATATS detection remains a bounded, pattern-based analysis and does not replace review, tests, dependency analysis, or runtime controls.
