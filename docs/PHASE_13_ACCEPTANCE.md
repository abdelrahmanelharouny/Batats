# Phase 13 — BATATS V2 Reliability, Coverage & Security Assurance

## Objective

Harden V2's existing capabilities so a scan is only reported as complete when its enabled scope was fully enumerated and every required local pack completed. Preserve the existing local-first boundary and consent gate for network operations.

## Implemented acceptance contracts

- Workspace enumeration requests one result above the configured file limit. Any sentinel result fails the scan before prior findings can be replaced with a partial set.
- Disk-based workspace, language-pack, local text-pack, SCA and incremental scans require supported open documents to be saved first. BATATS asks before saving and cancels rather than analyzing stale on-disk source when the user declines or a save fails.
- Python SAST has an independent enable/disable setting and participates in the unified enabled-pack workspace scan.
- The primary workspace scan runs Python SAST, JavaScript/TypeScript, Java and Go SAST, local secret detection and infrastructure checks when enabled.
- The unified scan records each pack's status, file count and failure reason. Disabled packs and SCA (which requires separate consent) are explicit skipped entries.
- The dashboard signal is unavailable after one-pack scans, incomplete aggregate scans, or while known files are pending re-scan. It only counts findings belonging to packs completed in the most recent unified scan; it is a rule-weighted indicator, not a probability or security certification.
- File creation and rename events for supported source, configuration and dependency-manifest paths are recorded as pending changes. Rename events remove the old path's findings and queue a supported new path for re-scan.
- Replacing one pack's findings never clears the workspace freshness marker. The marker is cleared only after every enabled local pack relevant to that file completes; dependency manifests remain pending until a successful consented SCA query when SCA is enabled.
- AI fix generation requires a saved source file, re-runs the matching SAST scanner, confirms the selected finding still exists, and only then requests consent to transmit source context.
- AI fix selection and source context use Semgrep start/end columns rather than replacing an entire line.
- Docker analysis evaluates the effective USER in the final build stage and recognizes root and UID 0, including UID/GID forms.
- Kubernetes findings in YAML multi-document files keep absolute source line numbers.
- OSV requests have a configurable timeout that covers response-body parsing and respects cancellation.
- The Semgrep preflight command checks the configured executable, parses its semantic version and warns when it is below the tested CI baseline.
- JSON and SARIF report versions use a common version constant. Release readiness verifies that it matches package.json.
- SECURITY.md and Dependabot configuration document responsible disclosure and automate npm/GitHub Actions dependency update proposals.

## Validation

Phase 13 regression tests cover bounded enumeration, final-stage Docker identity, Kubernetes multi-document coordinates, exact fix ranges, aggregate scan outcomes, OSV timeouts and release version synchronization. Existing CI workflows continue to enforce compilation, lint, Semgrep regression fixtures, SARIF policy, release readiness, website checks and clean VSIX installation.

## Explicit limits

Phase 13 does not claim complete language or framework coverage, perfect secret discovery, whole-program taint proof, full Terraform/YAML semantic evaluation, dependency reachability, or guaranteed secure AI remediation. Existing SAST rules and static infrastructure checks remain bounded detections and must be reviewed in context.
