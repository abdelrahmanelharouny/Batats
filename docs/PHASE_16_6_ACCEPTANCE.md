# Phase 16.6 — Supply-Chain Assurance Closure

## Objective

Close the assurance gaps found when auditing the five original Phase 16 workstreams after their first merge. This is a hardening and verification phase; it does not bump the extension version or publish a VSIX.

## Closed gaps

### 1. CycloneDX 1.7 conformance

- Vendor the official CycloneDX 1.7 JSON Schema at \`schemas/cyclonedx/bom-1.7.schema.json\` from the official \`CycloneDX/specification\` repository, tag \`1.7\`, blob \`08d6a3c884614630075dbb841c74397fbd5fc5d2\`.
- Export the standard \`compositions\` array with an aggregate of \`complete\`, \`incomplete\` or \`unknown\`. The application BOM reference is explicitly the assembly described by the inventory.
- Keep the extension-side structural preflight for immediate error handling.
- Add a separate validator that uses the official Draft-07 schema, validates the schema itself, checks JSON Schema formats, reports bounded actionable errors, and proves rejection of an invalid aggregate.
- Run the official schema validator in the Linux/Windows/macOS CI matrix, BATATS Security Gate, tag-release workflow and version-triggered publication workflow.
- Pin the test-only Python validator to \`jsonschema[format]==4.26.0\`; it is not a runtime extension dependency and is not added to \`package.json\` or \`package-lock.json\`.
- Exclude the schema from the packaged VSIX because the extension uses the structural preflight at runtime and the vendored schema is a test/acceptance asset.

Schema conformance verifies the document structure. It does not prove that every package manager, dynamic dependency or relationship in a workspace was discovered. BATATS continues to declare graph completeness explicitly.

### 2. Dependency inventory edge cases

- NuGet components with the same exact PURL across target frameworks retain the sorted union of all observed framework scopes. Directness is preserved if any framework reports the package as direct.
- NuGet dependency edges remain absent when a dependency target cannot be uniquely matched across the inspected frameworks.
- Composer local path source/distribution packages are excluded from Packagist OSV lookup. Packages with ordinary registry/archive metadata continue to be inventoried.
- Yarn root directness and Composer root directness remain unknown where the lockfile does not prove the root declarations; the parser does not guess.

### 3. Intelligence cache and KEV semantics

- Cached KEV values are reparsed before reuse. Cached EPSS values must have a normalized matching CVE, numeric score and percentile in [0, 1], and a valid date.
- Malformed cache entries are ignored and fetched again; cache corruption does not silently become a clean/negative result.
- A positive KEV record remains a positive signal even when the request as a whole is partial because some CVE identifiers exceeded the configured limit.
- A missing KEV entry is negative only when the catalog status is fully available. A missing entry in partial/unavailable data remains unknown.

### 4. Workspace-scoped risk dashboard

After a successful risk review, BATATS persists a compact summary in the current workspace state. It includes:

- Review timestamp and independent CISA KEV / FIRST EPSS source statuses.
- KEV catalog release date and latest returned EPSS score date when available.
- Requested, enriched and truncated CVE counts.
- P0/P1/P2/P3 totals and a bounded top-ten list with package, vulnerability, triage score, KEV/EPSS values, directness and fixed version.
- No local file paths, manifest contents, source code, credentials or package coordinates are persisted in this summary.

On startup, the dashboard validates the stored summary shape before rendering it. A persistence failure does not discard an in-session review; the user receives a warning that the summary was not saved.

### 5. Package-wide remediation coverage

A package-wide target version is proposed only when every current vulnerability associated with that exact ecosystem/package/current-version group has an exact package-matched fixed version, and all verified findings agree on the same target.

- One missing fix for any vulnerability means no package-wide target.
- Duplicate records for the same vulnerability are considered incomplete if any record lacks a fix.
- Multiple or invalid target candidates remain conflicting and never select an arbitrary version.
- Planning remains offline and proposal-only; it never edits manifests or lockfiles and never executes package tooling or project scripts.

## Acceptance tests

\`\`\`bash
npm ci
python -m pip install --disable-pip-version-check "jsonschema[format]==4.26.0"
npm run compile
npm run test:supply-chain
npm run lint
npm run test:release
\`\`\`

The mocked Phase 16.6 suite verifies:

- pnpm/Yarn/NuGet/Composer parsing, NuGet multi-framework scope retention and Composer local-path exclusion.
- CVE extraction, source status behavior, positive KEV matches under partial batches, malformed cache invalidation and privacy of outbound request fields.
- Package-matched OSV fixed versions, dashboard summary counts/source dates and no local path leakage.
- Safe-remediation rejection of missing/partial/conflicting fix evidence.
- CycloneDX 1.7 composition references, dangling dependency rejection, acceptance by the official schema and rejection of a deliberately invalid aggregate.

CI provisions the same pinned schema validator before running the suite in all matrix operating systems, the Security Gate and all future release paths.

## Result

Phase 16.1–16.5 retain their original feature boundaries. Phase 16.6 closes correctness and verification gaps discovered after the first integration. It does not claim complete dependency discovery for unsupported or dynamic package-manager behavior, runtime reachability, exploitability proof, license compliance, or automatic dependency upgrades.