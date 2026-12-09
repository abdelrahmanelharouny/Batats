# Phase 15 — Supply Chain Security & Dependency Intelligence

## Objective

Extend BATATS SCA beyond Python/npm while preserving exact-version-only queries, explicit OSV consent and local-first source privacy. Add an offline dependency inventory (CycloneDX) and a conservative license metadata review.

## Implemented scope

- Python: requirements.txt, Pipfile.lock, poetry.lock and uv.lock.
- npm: package-lock.json and npm-shrinkwrap.json v1/v2/v3, preserving package relationships available in the lockfile.
- Maven: direct dependencies in pom.xml with literal versions or properties resolved inside that POM. Parent-POM inheritance, dependencyManagement effective resolution and plugin dependencies are not guessed.
- Gradle: literal dependency declarations in build.gradle/build.gradle.kts, gradle.lockfile coordinates and libs.versions.toml literal/version-ref coordinates. Flat Gradle lockfiles do not disclose dependency edges or directness.
- Go: exact require entries in go.mod, preserving // indirect markers. No package manager is executed.
- Rust: registry-sourced Cargo.lock packages and dependency edges when present. Git/local packages are skipped for public crates.io queries.
- OSV: reuses the existing consent-gated query path and sends only ecosystem, package name and exact version. Existing timeout, cancellation, batch limit and transactional finding replacement behavior remain.
- SBOM: local CycloneDX 1.5 JSON export with PURLs, exact versions, source-manifest basename, directness when known, and only observed dependency edges.
- License review: offline Markdown report, metadata-only license expressions, unknown status where local manifests contain no license data, and configurable review identifiers.

## Commands

- BATATS: Scan Dependency Vulnerabilities (OSV)
- BATATS: Export CycloneDX SBOM
- BATATS: Review Dependency Licenses

SBOM export and license review do not make network requests. OSV is still only called after a separate modal confirmation.

## Safety and interpretation boundaries

- No build tool, package manager, project script or workspace source is executed by the new parsers.
- Dynamic/ranged versions and unresolved property references are skipped, not guessed.
- Git, local and editable dependencies are not sent to public registries as though they were registry artifacts.
- A flat inventory is not presented as a complete graph. Missing dependency edges remain missing.
- Local license metadata may be absent, incomplete or stale. Unknown does not mean unlicensed; a review-list match is not a legal conclusion.
- CycloneDX structural checks do not replace validation against every external schema or prove inventory completeness.
- OSV is a point-in-time vulnerability source and does not prove reachability, exploitability, malicious package behavior or remediation correctness.

## Validation

scripts/test-supply-chain.mjs covers npm direct/transitive edges, Maven property expansion and dependencyManagement exclusion, Go direct/indirect flags, Cargo registry filtering/edges, Gradle declarations and lockfiles, legacy Python parsing, PURL generation, CycloneDX structure, and license review/unknown handling.

The CI, Security Gate and release readiness workflows run npm run test:supply-chain after compilation.
