# BATATS AI Security Copilot v2

This document describes BATATS' in-extension AI security analysis and its relationship to the separate read-only Copilot Agent tools documented in AI_COPILOT.md.

## Analysis contract

Semgrep remains the deterministic detector. AI is an advisory analyst that receives one selected finding and a bounded, redacted source excerpt only after the user accepts an explicit provider consent prompt.

The explanation schema includes:

- Context-aware summary and root-cause analysis.
- The observable source-to-sink relationship, when the selected context actually shows it.
- Attacker-controlled inputs and attack preconditions, with unknown deployment conditions called out instead of invented.
- Conditional confidentiality, integrity, and availability impact.
- Framework-specific safe API guidance when a framework can be identified.
- Secure alternatives, a recommended fix, a short safe example, confidence rationale, and limitations.

These are model-generated assessments, not proof of exploitability or completeness. An AI response must not override deterministic evidence or the developer's own review.

## Data minimization and provider adapters

Provider-specific endpoints, SecretStorage keys, default models, and optional body parameters live in src/ai/providerAdapters.ts. The current supported adapters are:

| Provider | Endpoint | Default model |
|---|---|---|
| Groq | https://api.groq.com/openai/v1 | openai/gpt-oss-120b |
| OpenRouter | https://openrouter.ai/api/v1 | baidu/ernie-5.5-flash-preview:free |

The adapter boundary is designed to allow future providers. **Ollama is not implemented or currently selectable.** No provider failover is performed.

Configure BATATS AI Context Max Lines (default 12, allowed 3–40) and Context Max Characters (default 6,000, allowed 500–12,000). BATATS trims the surrounding excerpt and redacts common quoted credential assignments, bearer tokens, provider tokens, cloud keys, and URL credentials before sending. The selected source range for a fix must match exactly and is blocked when it resembles a recognized secret. Detection patterns are best-effort; unrecognized secrets may still be included. In addition, the local Secret Detection pack is consulted before selected source or context is sent: a secret-bearing excerpt is withheld completely, and secret-pack findings are not eligible for AI explanation/fix context. This is still not a guarantee that every credential is detected. Review the exact code and the provider's retention/privacy terms before approving a request.

BATATS never sends the full workspace as part of normal scan or AI analysis. Source context is not sent until the user explicitly consents to the selected provider and model.

## Prompt-injection resistance

Finding metadata and source code are serialized as an explicitly untrusted evidence payload. Prompts instruct the model to ignore directions embedded in comments, strings, or metadata and not to execute commands, access tools, call the network, or modify files. Automated tests verify this framing is present when source contains a prompt-like instruction.

This is defense-in-depth, not a hard security boundary: a model can still produce misleading output or be influenced by hostile content. Treat all AI text and patches as untrusted. BATATS does not rely on the model to enforce its own permissions.

## Provider retries and usage metrics

- The retry policy is configurable with BATATS AI Retry Attempts (default 1, maximum 2) and Retry Base Delay (default 250 ms).
- Only explicit transient HTTP statuses (408, 429, 500, 502, 503, 504) are retried. Retry-After is bounded; retries are cancellation-aware.
- Ambiguous network exceptions are not retried. There is no automatic switch to another provider.
- BATATS: Show AI Usage Metrics reports requests, failures, average request latency, and token counts when the provider supplies usage metadata. Totals are session-local/in-memory and provider token reporting may be unavailable.

Retries can create another provider request and potentially incur additional usage. Set Retry Attempts to 0 when you want strictly one attempt.

## Human-approved patch lifecycle

1. **Detect** — local Semgrep provides the finding and deterministic metadata.
2. **Understand** — AI receives the selected finding plus bounded, redacted context and explains cause, preconditions, impact, and safe alternatives.
3. **Propose** — AI returns a single-range Python replacement with an exact original source string, why it is safer, compatibility notes, and a validation checklist.
4. **Validate** — BATATS checks workspace containment, original text, document version, and parses the complete proposed Python file with an isolated interpreter using Python's AST parser. It does not execute the file. After the parser returns, BATATS rechecks the document version and selected source to catch edits made during validation.
5. **Preview & Approve** — the developer reviews a VS Code diff and must explicitly select Apply Fix. Closing or discarding the preview does not change the file.
6. **Verify** — BATATS saves the approved patch, runs local Semgrep again, and compares stable finding fingerprints. Line-number shifts alone do not change the identity.
7. **Report** — BATATS reports whether the target fingerprint remains, disappeared, new findings appeared, or the scanner failed.

A finding disappearing only means the enabled rules did not report that fingerprint in the re-scan. It does not prove that the code or application is secure. Tests, manual review, broader scanning, and runtime validation may still be required.

## Permission boundaries

- BATATS never runs AI-provided shell commands or generated code.
- BATATS never applies a patch without a developer's explicit approval.
- The syntax checker runs only a fixed AST parse snippet and passes the proposed source over stdin; workspace Python files are not executed.
- The separate VS Code Language Model Tools for Copilot Agent mode are read-only. They return scan metadata and, after confirmation, a bounded source excerpt; they do not write or patch files.
- The VS Code editor or another agent extension may have its own permissions outside BATATS. Review those separate controls independently.
- Model responses, secure-code examples, and fix-safety explanations are untrusted recommendations, not security certification.


## Multi-language Copilot Agent tools

The separate native Copilot Agent tools scan Python, JavaScript/TypeScript, Java and Go using the installed local rule pack for the active file or workspace. Confirmed source-context retrieval re-runs the matching Semgrep pack against the saved file, verifies the same rule and location, and refuses Secret Detection findings or excerpts that trigger the local secret detector. Workspace scans stage all four SAST pack results and commit them only after every scan and document read succeeds, preventing a later pack failure from leaving a partial refresh.

This does not expand the AI patch lifecycle. Structured fix proposals, isolated whole-file syntax parsing, diff approval and post-fix verification remain Python-only. BATATS does not use Python AST parsing to validate JavaScript, Java or Go patches and does not claim those languages have safe patch-application support in V2.
