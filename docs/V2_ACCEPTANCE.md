# BATATS V2 Acceptance — Final Release

**Package version:** 2.0.0  
**SAST coverage:** 40 rules across Python (20), JavaScript/TypeScript (6), Java (7) and Go (7)

## Product boundary

BATATS V2 is the release of the engineering scope documented across Phases 1–12. It combines the four dedicated SAST packs, local best-effort secrets and infrastructure scans, consent-gated exact-pinned PyPI/npm SCA through OSV, reporting and local baselines, native Copilot Agent Mode security tools, and the consent-driven AI Security Copilot and multi-language Fix Engine.

The product's trust boundaries remain part of acceptance:
- Local SAST, secrets and infrastructure scans do not upload workspace source.
- OSV receives supported package coordinates and exact versions only after explicit confirmation.
- AI context and selected source excerpts require separate explicit per-request consent.
- Secret detection and redaction are best-effort. They are not a guarantee that all secret formats will be detected.
- Model-generated patches are never executed or automatically applied.
- Language validators parse syntax only. They do not prove type correctness, project semantics, runtime behavior or security.
- The dashboard score and regression fixtures are bounded indicators, not security certification.

## Engineering acceptance

The GitHub Actions CI matrix must pass on Ubuntu, Windows and macOS Intel:
- TypeScript compilation and ESLint.
- VS Code Extension Host tests.
- Python vulnerable/secure Semgrep corpus tests.
- JavaScript/TypeScript, Java and Go vulnerable/secure regression corpora.
- SARIF policy tests.
- Website acceptance and release-readiness checks.
- Manifest and metadata validation for all 40 shipped SAST rules.

## Website acceptance

The canonical product website is `https://batats-site.vercel.app`, served from the repository's `website/` directory.

The static website acceptance test checks:
- V2.0.0 version, download and release destinations.
- Four language packs and exact shipped rule counts.
- Secret Detection, exact-version OSV SCA, infrastructure checks, Copilot Agent and privacy boundaries.
- Unique IDs, working section anchors, image alt attributes and safe external links.
- Responsive mobile styles, keyboard focus visibility, accessible navigation state and reduced-motion support.

## Production release acceptance

The package and lockfile versions are aligned to `2.0.0`. Both the tag-based release workflow and the main-branch version-bump workflow run the full test suite, package `BATATS.vsix`, and install that artifact into a clean VS Code profile with a fresh user-data and extensions directory. The smoke test verifies the installed publisher, extension ID and exact version.

The main-branch release workflow creates `v2.0.0` only when the package version changed from the previous main revision and the tag does not already exist. It refuses to overwrite an existing release.

The post-publication gate then:
1. Downloads the version-pinned GitHub Release asset and the `releases/latest` asset.
2. Requires the two VSIX files to be byte-for-byte identical and records the SHA-256 digest.
3. Checks the canonical Vercel website serves the V2.0.0 page and current config.
4. Confirms the website's download CTA and release-notes destinations point to the expected GitHub release.

## Interpretation of green checks

Regression fixtures prove only the modeled cases. They are not a universal benchmark for precision, recall, exploitability, or absence of false negatives. Semgrep dataflow coordinates may be unavailable from the engine even when a taint-mode finding is returned; BATATS retains the explicit `not-emitted` status rather than inventing a source-to-sink trace.

A clean BATATS scan means enabled rules did not match. It is not proof that an application is secure.
