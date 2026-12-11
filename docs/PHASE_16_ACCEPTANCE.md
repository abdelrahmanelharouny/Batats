# Phase 16 — Risk-Based Supply Chain Intelligence & Safe Remediation

## Goal

Turn the exact-version SCA inventory into an evidence-backed dependency risk workflow. Phase 16 preserves local-first parsing and explicit consent, retains dependency relationships through OSV findings, enriches CVEs with public exploitation intelligence, explains triage decisions, and produces safe human-reviewed remediation proposals.

## Implemented scope

### 16.0 — Unified dependency evidence and inventory confidence

- SCA findings retain structured vulnerability evidence: OSV identifier, aliases, upstream CVSS vectors, package-matched fixed-version candidates, dependency coordinates, directness, scope, source manifest and observed dependency path.
- Graph analysis derives direct only from an observed manifest-root edge and transitive only from an observed path below that root. If the source does not prove either state, BATATS keeps directness unknown.
- Every parsed graph records complete or partial plus parser limitations. A partial graph is not presented as a complete dependency tree.
- OSV fixed-version candidates are read only from affected records whose package name and ecosystem match the dependency being queried. Multiple conflicting source candidates are retained as a set; the single-version field stays unset.

### 16.1 — Ecosystem expansion

The local bounded parsers inventory exact versions from:

- Python: requirements.txt, Pipfile.lock, poetry.lock and uv.lock.
- JavaScript/TypeScript: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml and Yarn v1/Berry lock records.
- Java: Maven POM, Gradle build files, gradle.lockfile and libs.versions.toml.
- Go: go.mod.
- Rust: registry-sourced Cargo.lock entries.
- .NET: packages.lock.json (NuGet).
- PHP: composer.lock (Packagist).

Parser boundaries are intentional. Dynamic ranges, unresolved properties, local/workspace/git sources and ambiguous lockfile selectors are not guessed. Yarn lock-only directness remains unknown because the lockfile does not identify the project root dependency declarations on its own. Composer lockfiles preserve observable package edges and production/development scope, but do not prove which packages are direct root requirements; local path distributions are excluded from public Packagist queries. NuGet relationships are retained only when the target resolves unambiguously across inspected frameworks, and repeated package identities retain all observed target-framework scopes. pnpm importer and snapshot edges are emitted only when the exact selector and installed component match.

No package manager, build script or workspace source file is executed to discover dependencies.

### 16.2 — Vulnerability intelligence enrichment

- OSV remains the package vulnerability source and continues to receive only exact package name, ecosystem and version triples after a separate modal confirmation.
- A second explicit confirmation is required before BATATS downloads the public CISA KEV catalog and queries FIRST EPSS with the CVE identifiers from current OSV findings. Project-specific identifiers are not sent to CISA.
- KEV and EPSS are fetched independently. Their statuses are available, partial or unavailable; a failed or truncated source is unknown, never a negative result.
- EPSS responses are validated for CVE identifier, score, percentile and date. Only scores for identifiers actually requested are accepted.
- The CISA catalog and per-CVE EPSS scores are stored in VS Code global state with a configurable bounded TTL. Cache failures do not fail a risk review.
- Network timeouts, response-size limits, cancellation and a configurable maximum CVE count are enforced.

### 16.3 — Explainable risk prioritization

BATATS computes a deterministic 0–100 triage score from OSV severity, KEV membership, EPSS band, dependency scope, observed directness and presence of one package-matched fixed version. The report shows each signal and its contribution.

Priority labels are P0, P1, P2 and P3. A KEV match is a P0 override. Unknown KEV, EPSS, dependency scope or directness remains explicit and does not silently reduce risk.

The score is not a probability, CVSS score, exploitability proof or reachability result. A dependency graph path proves only that the parser observed a relationship; it does not prove that vulnerable code is imported or executed at runtime.

The generated Markdown report includes source coverage, source dates, CVE aliases, upstream CVSS vectors, KEV catalog attributes, EPSS scores and dates, dependency inventory completeness, graph limitations, observed dependency paths and the reasons behind every priority. A validated, workspace-scoped dashboard snapshot also retains the last review time, independent source statuses, CVE coverage counts, P0/P1/P2/P3 counts and a limited top-risk list without storing local paths.

### 16.4 — CycloneDX 1.7 and inventory reporting

- Local SBOM export now targets CycloneDX 1.7.
- Components retain PURLs, exact versions, ecosystem, source manifest, directness and observed dependency-path properties.
- The application component declares a pre-build lifecycle.
- Inventory completeness, manifest count and unresolved limitations are recorded as BATATS properties.
- The BOM declares a CycloneDX `compositions` aggregate: `complete`, `incomplete` or `unknown`, with the application assembly as the described inventory root.
- The extension retains a bounded structural preflight for immediate export feedback. The acceptance suite additionally validates generated SBOM files against the vendored official CycloneDX 1.7 Draft-07 JSON Schema with format checks; that validator is run in the CI matrix, Security Gate, and release workflows.

The schema test proves the generated fixture conforms to the official JSON Schema. It does not prove that the local inventory is exhaustive: the SBOM reports observed packages and relationships, while unsupported managers, dynamic versions and unresolved graph edges remain explicitly incomplete or unknown.

### 16.5 — Safe dependency remediation

**BATATS: Plan Safe Dependency Remediation** groups findings by ecosystem, package and current version. It creates a source-backed proposal only when OSV provides one exact package-matched fixed version for every current vulnerability affecting that package, and all such findings agree on the same target. A package with any unfixed or conflicting vulnerability receives no package-wide target.

The plan includes current and proposed versions, vulnerable identifiers, source manifests, directness, observed dependency paths, upstream references and manual validation steps.

This workflow is proposal-only. BATATS does not edit manifests or lockfiles, run a package manager, execute a project script, apply an upgrade or claim compatibility. A developer must review the upstream release, perform the update through the project's approved toolchain, inspect the resulting lockfile diff, run project tests and repeat SAST/SCA scans.

## Commands

- BATATS: Scan Dependency Vulnerabilities (OSV) — explicit consent; package coordinates and exact versions only.
- BATATS: Review Supply-Chain Risk Intelligence — separate explicit consent; public CISA KEV catalog download plus FIRST EPSS lookup using CVE identifiers only.
- BATATS: Plan Safe Dependency Remediation — offline report from stored OSV findings.
- BATATS: Export CycloneDX SBOM — offline CycloneDX 1.7 export.
- BATATS: Review Dependency Licenses — offline metadata-only review.

## Limits and safety guarantees

- SCA is bounded to a configurable maximum of 5,000 exact-pinned dependencies per run; OSV requests are chunked into batches of at most 100 and paginated within a bounded request budget.
- KEV/EPSS enrichment is bounded to a configurable maximum of 500 CVEs by default, with independent source status and partial-result reporting.
- The OSV request never includes manifest text, source code, API keys or workspace paths.
- KEV/EPSS requests never include package coordinates, source code, manifest contents, API keys or workspace paths; only extracted CVE identifiers are sent.
- A cancelled or failed OSV scan does not replace the previous SCA result set.
- A failed source/cache does not convert unknown intelligence into a negative match. A positive KEV match remains positive even when the overall CVE batch is partial because of a configured limit.
- Cached KEV catalog and EPSS entries are shape/range checked before reuse; malformed cache entries are discarded and fetched again.
- A generated remediation plan never modifies project files or launches package tooling.
- License metadata remains a manual-review aid and is not legal advice or a compatibility decision.
- No result or clean scan proves that a dependency is safe, reachable or exploitable in the target application.

## Validation

Run the following commands:

    npm ci
    python -m pip install --disable-pip-version-check "jsonschema[format]==4.26.0"
    npm run compile
    npm run test:supply-chain
    npm run test:release

scripts/test-supply-chain.mjs covers the established parser and SBOM regressions. scripts/test-phase16.mjs additionally exercises pnpm/Yarn/NuGet/Composer parsing, framework scope retention, local Composer path exclusion, graph directness and paths, official CycloneDX 1.7 schema acceptance/rejection, package-matched OSV fixed versions, CVE extraction, CISA KEV/EPSS parsing, malformed cache recovery, partial-source semantics, request privacy, 100-item OSV batching, risk dashboard summaries and all-vulnerability remediation coverage. The intelligence tests use mocked responses and do not call public APIs.
