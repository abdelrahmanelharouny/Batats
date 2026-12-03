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

## Human-approved multi-language patch lifecycle

1. **Detect** — the local language-specific Semgrep pack supplies the finding and deterministic metadata.
2. **Understand** — AI receives the selected finding plus bounded, redacted context and explains cause, preconditions, impact, and safe alternatives.
3. **Propose** — AI is instructed to return one minimal replacement in the active file language: Python, JavaScript, TypeScript, Java, or Go. The original source must match exactly; the proposal remains untrusted.
4. **Validate** — BATATS checks local workspace containment, the finding-to-language pack match, original text and document version. It parses the complete proposed document using a registered adapter:
   - Python: isolated Python AST parser; proposed source is sent on stdin and is not imported or executed.
   - JavaScript / TypeScript: the bundled TypeScript compiler parser API and parse diagnostics (syntax-only).
   - Java: a JDK compiler front-end helper invoking `JavacTask.parse()` with annotation processing disabled; no attribution, class generation or workspace source execution.
   - Go: `gofmt -d` against a restricted temporary file; the formatter output is discarded and workspace files are never formatted in place.
   Missing tools, unsupported language IDs, timeout, parser errors or a source file over 2 MiB fail closed. After asynchronous validation, BATATS rechecks the entire document version and the selected source before applying.
5. **Preview & Approve** — BATATS shows the complete proposed file in a VS Code diff. The developer must explicitly choose Apply Fix; closing or discarding leaves the original unchanged. The complete-document validation is repeated after approval to close the preview-to-apply race.
6. **Verify** — after saving, BATATS reruns the matching local SAST pack for that file (Python, JS/TS, Java or Go) and compares stable finding fingerprints. Line-number shifts alone do not change finding identity.
7. **Recover & Report** — the fix is automatically rolled back if the original finding remains, new SAST findings appear, or the verification scan fails/cancels. The rollback is conditional on the document still matching the exact applied text and version; if a developer makes newer edits, BATATS refuses to overwrite them and reports that manual reconciliation is required. If the restored-file re-scan fails, the pre-fix finding snapshot is restored in the Findings Store and diagnostics are refreshed.

The adapters are intentionally syntax parsers, not full semantic validators. TypeScript's parser does not type-check the project; the Java adapter does not perform compiler attribution or dependency-aware compilation; `gofmt` does not run `go test` or validate application behavior; Python AST parsing does not execute the program. Dependency resolution, framework behavior, API compatibility, test suites and runtime properties can still fail. A syntactically valid patch is not necessarily correct or secure.

A target finding disappearing only means the active SAST pack did not report that fingerprint on the re-scan. It does not prove that the code or application is secure. Tests, manual review, broader scanning and runtime validation are still required.

## Permission boundaries

- BATATS never runs AI-provided shell commands or generated workspace code.
- BATATS never applies a patch without a developer's explicit approval.
- The validators run fixed parser/compiler commands with `shell: false`, bounded output and a timeout. Java's only executed source is BATATS' fixed helper, not the candidate file.
- Temporary Java/Go candidate files are created in an OS temporary directory and deleted after validation; the original workspace file is not passed to the compiler or formatter.
- Applying a patch uses a VS Code WorkspaceEdit after rechecking the document. Recovery restores the exact original text only when the applied candidate has not been modified by the developer.
- The separate VS Code Language Model Tools for Copilot Agent mode remain read-only. They return scan metadata and, after confirmation, a bounded source excerpt; they do not write or patch files.
- The VS Code editor or another agent extension may have its own permissions outside BATATS. Review those separate controls independently.
- Model responses, secure-code examples, and fix-safety explanations are untrusted recommendations, not security certification.


## Multi-language Copilot Agent tools

The separate native Copilot Agent tools scan Python, JavaScript/TypeScript, Java and Go using the installed local rule pack for the active file or workspace. Confirmed source-context retrieval re-runs the matching Semgrep pack against the saved file, verifies the same rule and location, and refuses Secret Detection findings or excerpts that trigger the local secret detector. Workspace scans stage all four SAST pack results and commit them only after every scan and document read succeeds, preventing a later pack failure from leaving a partial refresh.

The AI patch lifecycle now supports Python, JavaScript/TypeScript, Java and Go through language-specific syntax adapters and matching post-fix SAST packs. This is syntax validation and guarded patch application, not full type-checking, compilation against project dependencies, test execution or a security guarantee. The exact validators and limitations are documented in [Multi-Language Fix Engine](MULTI_LANGUAGE_FIX_ENGINE.md).
