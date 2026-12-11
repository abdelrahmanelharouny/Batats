# BATATS VS Code Experience

## Security Dashboard

The Activity Bar's BATATS container includes a native Security Dashboard and the existing Security Findings tree. The dashboard shows:

- Total findings and ERROR / WARNING / INFO counts using the actual Semgrep severity labels.
- A rule-weighted signal after a completed full-workspace scan: max(0, 100 - 15 × ERROR - 6 × WARNING - 2 × INFO). It is intentionally not presented as a probability, compliance certification, exploitability rating, or proof that the code is secure. File and folder scans do not update this project-wide score.
- Findings by category, recent scans, scan state/progress, and findings added/resolved by the latest scan.
- Previously scanned files across the supported SAST, secrets and infrastructure packs that changed after their results were recorded.

BATATS does not translate Semgrep ERROR / WARNING / INFO into Critical / High / Medium / Low because those labels are not interchangeable without a defined severity mapping.

## Findings Explorer

Search across rule IDs, messages, file names, categories, and CWE. Filter by severity or category, and group by severity, category, file, or CWE. The detail panel shows location, confidence, message, fingerprint, and suppression reason.

Suppressions are stored in the current workspace's VS Code workspaceState and can be unsuppressed later. Suppression is a review/workflow annotation only: it does not disable Semgrep rules, remove diagnostics, or exclude the finding from exported reports. Suppressed items remain part of total finding counts and baseline reports; the Explorer hides them by default until Show suppressed findings is selected.

## Inline developer workflows

For supported Python, JavaScript/TypeScript, Java and Go files, BATATS provides Quick Fix Code Actions and CodeLens to:

- Explain a finding using the configured AI provider after explicit consent.
- Open details for the selected finding.
- Generate a narrow fix proposal and open a side-by-side diff preview.

No inline action automatically edits a file. The user must review the diff and explicitly approve the patch.

## Scan management

Use the Dashboard or Command Palette to scan the active file, the entire workspace, or any selected folder within an open workspace. A scoped folder scan replaces only findings for that folder, removes stale records for files no longer present there, and preserves findings from the rest of the workspace. Scan notifications support cancellation. Select Scan Profile chooses the default target for Scan Using Selected Profile (quick for the active file or workspace for all open workspace folders). Re-scan Changed Python Files targets files that changed after a previous BATATS result was recorded. Scan history retains the five most recent scans in the extension session. Secure-fix actions are exposed only for supported, non-sensitive code findings whose pack matches the file language.

The changed-file tracker is session-local; a restart clears its in-memory set. Re-run a workspace scan after reopening the project to rebuild the baseline.

## Potato personality

The mascot appears in the dashboard header and empty state. During scans, the dashboard uses restrained BATATS progress copy rather than distracting animation. The activity bar and core controls continue to use native VS Code theme tokens.

## Technical boundaries

The dashboard webview uses a nonce-based Content Security Policy, has scripts enabled only for its own UI, and restricts local image access to the extension's media folder. Messages are handled through an allow-list of BATATS actions; a finding action resolves an ID against the in-memory Findings Store rather than accepting arbitrary commands from the webview.

The Dashboard uses only built-in VS Code APIs; it does not load remote scripts, fonts, analytics, or external services.
