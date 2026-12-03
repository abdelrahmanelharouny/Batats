# BATATS

BATATS is a local-first VS Code security assistant for Python. Semgrep makes deterministic findings; optional AI features explain an existing finding or propose a narrowly scoped fix. BATATS never scans with AI automatically and does not upload workspace files during normal scans.

## Product website

[Visit the BATATS website](https://batats-site.vercel.app)

[![CI](https://github.com/abdelrahmanelharouny/Batats/actions/workflows/ci.yml/badge.svg)](https://github.com/abdelrahmanelharouny/Batats/actions/workflows/ci.yml)

## Features

- Scan the active Python file or the workspace using local Semgrep rules.
- Open the native BATATS Security Dashboard for severity metrics, a clearly labelled rule-weighted signal, scan history, progress, and baseline deltas.
- Search and filter findings, group by severity/category/file/CWE, inspect details, and suppress or unsuppress reviewed findings.
- Use Python Code Actions and CodeLens to explain findings, inspect details, and request a secure fix preview.
- Scan the active file, the workspace, or a selected folder; cancel scans and re-scan previously scanned files changed since the last result.
- Export complete finding inventory and scan/baseline metadata as JSON or Markdown without source snippets or credentials.
- Optionally configure Groq or OpenRouter to explain attack preconditions, impact, root cause, secure alternatives, and framework-aware recommendations, or to propose a minimal patch.
- AI requests require explicit consent for each explanation or fix request. API keys are stored in VS Code SecretStorage, never settings or reports.

## AI Copilot v2

BATATS exposes local security tools to GitHub Copilot Agent mode: scan the active file, scan the workspace, list findings, retrieve a confirmed/redacted source excerpt, and inspect security rule coverage. Scans return metadata only; source code is shared with Copilot only through a separate explicitly confirmed context tool. See [AI Copilot v2 documentation](docs/AI_COPILOT.md).

## AI Security Copilot v2 and safe patch lifecycle

BATATS separates deterministic detection from advisory AI analysis. The AI explanation distinguishes observed code evidence from assumptions and describes root cause, attacker-controlled inputs, exploit preconditions, conditional impact, framework-specific guidance, secure alternatives, and limitations. Source context is bounded by BATATS AI Context Max Lines and Context Max Characters (defaults: 12 lines / 6,000 characters) and passed through best-effort secret redaction. You must approve every external AI request. Redaction is not a guarantee that every secret is removed.

The fix workflow is **Detect → Understand → Propose → Validate → Preview & Approve → Verify → Report**. A proposal must match the selected source exactly; BATATS checks the full Python document with an isolated AST parser, checks the document version and selected text again after parsing, shows a diff, and applies a WorkspaceEdit only after you explicitly choose **Apply Fix**. It then re-runs local Semgrep and compares finding fingerprints. The parser never executes workspace code; BATATS does not run AI-generated commands or apply AI changes automatically.

See [AI Security Copilot v2](docs/AI_SECURITY_COPILOT_V2.md) for provider, retry, usage-metric, redaction, prompt-injection, and verification boundaries.

## VS Code Security Experience

The **Security Dashboard** and **Findings Explorer** provide search, severity/category filters, severity/category/file/CWE grouping, persistent workspace suppression records, scan history, and changed-file re-scanning. The score shown in the dashboard is explicitly a heuristic (100 − 15 per ERROR − 6 per WARNING − 2 per INFO), not a security guarantee. BATATS retains Semgrep's ERROR/WARNING/INFO severities and does not relabel them as Critical/High/Medium/Low.

See [VS Code Experience](docs/VS_CODE_EXPERIENCE.md) for the interface and scan-management details.

## Setup

Install [Semgrep](https://semgrep.dev/docs/getting-started/) and ensure `semgrep` is on `PATH`, or configure **BATATS › Semgrep Path** with an absolute executable path. Open a Python workspace, then run **BATATS: Scan Current File** or **BATATS: Scan Workspace**.

Workspace scans exclude `.git`, dependency folders, virtual environments, caches, and common build outputs by default. Adjust **BATATS › Exclude** for project-specific generated folders.

## Current detection coverage

BATATS currently ships 20 local Python security rules covering SQL/command injection, dynamic execution, path traversal, unsafe deserialization, TLS verification, weak hashes, XSS sinks, SSRF, SSTI, XXE parser configuration, open redirects, insecure cipher modes, hard-coded authentication secrets, Django object-authorization review, Flask debug mode, insecure token randomness, framework HTML response XSS, dynamic template compilation, and permissive CORS.

See [the Security Rules reference](docs/SECURITY_RULES.md) for CWE mappings, confidence, framework/source/sink and sanitizer coverage, remediation guidance, and known limitations. Detection is pattern-based: a clean scan means the enabled rules did not match, not that code is secure.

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

GitHub Actions runs the extension-host suite and Semgrep rule regression tests on Windows, Linux, and macOS for pushes to `main` and pull requests.

```powershell
npm run compile
npm run lint
$env:VSCODE_EXECUTABLE_PATH = 'C:\path\to\Code.exe'
npm test
$env:BATATS_SEMGREP_PATH = 'C:\path\to\semgrep.exe'
npm run test:rules
```

The extension-host suite can use an installed VS Code executable through `VSCODE_EXECUTABLE_PATH`; without it the test CLI retains its normal download behavior. `test:rules` is a real local Semgrep regression test and fails if Semgrep is unavailable.

## Limitations

Python is the only supported language. AI provider responses are validated but require user review; live AI integration is not exercised by default tests and no AI-generated change should be considered automatically secure. Reports contain finding metadata, not source code, API keys, or AI prompts.


## BATATS identity

BATATS uses a potato guardian mascot as its product mark. The Activity Bar uses a single-colour potato glyph for theme compatibility, while the Marketplace icon and website use the full mascot artwork. The website background uses a low-contrast potato-outline pattern.

See [BRAND_GUIDE.md](BRAND_GUIDE.md) for logo usage and visual tokens.
