# BATATS AI Copilot v2

BATATS AI Copilot v2 exposes the deterministic local security engine as native VS Code Language Model Tools. GitHub Copilot Agent mode can call BATATS tools during a conversation without a deprecated Chat Participant and without routing workspace source through BATATS' Groq/OpenRouter adapter.

## Available Agent tools

| Tool | Purpose | Source code returned? |
|---|---|---|
| `batats_scan_current_file` | Scan the active saved Python file locally | No |
| `batats_scan_workspace` | Scan Python files across all open workspace folders locally | No |
| `batats_list_findings` | List stored findings and severity/CWE metadata | No |
| `batats_get_finding_context` | Retrieve a small excerpt around a finding | Yes, only after explicit tool confirmation; common credential patterns are redacted |
| `batats_get_security_coverage` | Read installed rule IDs, CWE, severity, confidence, remediation, and technology metadata | No |

## Use it in VS Code

1. Open GitHub Copilot Chat and select **Agent** mode.
2. Ask for a security review, for example: `Use BATATS to scan this Python workspace and prioritize the findings by severity and confidence.`
3. Use `#batatsScanCurrentFile`, `#batatsScanWorkspace`, `#batatsListFindings`, `#batatsGetFindingContext`, or `#batatsGetSecurityCoverage` to reference a specific tool.
4. When code context is needed, review and accept the explicit confirmation before the excerpt is sent into the Copilot conversation.

The tools are registered through VS Code's `contributes.languageModelTools` and `vscode.lm.registerTool` APIs. Chat Participants are intentionally not used because the current VS Code guidance deprecates them for new Copilot integrations.

## Trust and safety boundaries

- Semgrep remains the source of deterministic findings. Copilot is an analysis/orchestration layer, not a replacement scanner.
- Scans run locally through the configured Semgrep executable. Tool results contain finding metadata and relative paths, not raw source.
- Source context is a separate tool with an explicit confirmation message. The excerpt is bounded to 15 lines and redacts common API-key, password, bearer-token, and provider-token patterns before returning it.
- No tool reads or returns BATATS SecretStorage entries. No tool calls Groq or OpenRouter.
- The tools are read-only: they do not write, patch, or delete workspace files. Secure fixes remain proposals that require a developer review and approval through the existing diff workflow.
- Workspace scans require a trusted workspace and saved Python files. If scanning is cancelled or fails, previously committed findings remain available.
- Finding output is capped at 50 items per list request. This avoids returning an unbounded workspace report to the model.
- Model output remains untrusted. A suggested remediation must be reviewed and verified with a new local Semgrep scan.

## Validation

The automated extension-host tests verify tool registration, parsing of the 20 installed rules, source-secret redaction, and that tool metadata never exposes provider SecretStorage keys. CI also runs compile, lint, the vulnerable/secure Semgrep corpus, and extension-host tests on Ubuntu, Windows, and macOS Intel.
