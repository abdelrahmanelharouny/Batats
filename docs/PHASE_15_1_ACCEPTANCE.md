# Phase 15.1 — Final Security & Release Hardening

## Objective

Close the Phase 15 supply-chain release boundary without publishing a new VSIX. Remove known high/critical npm dependency exposure, modernize the build pipeline, and make those controls persistent in CI.

## Implemented

- Regenerated `package-lock.json` with npm on a clean GitHub Actions runner after updating the manifest. No lockfile integrity or resolved URLs were hand-edited.
- Pinned the transitive `cross-spawn` override to `7.1.2`, clearing the critical and high Windows process-spawning advisories affecting `7.0.6`.
- Tested and pinned the test-toolchain transitive `glob@14.0.9` and `minimatch@11.0.12` overrides, together with `path-scurry@3.0.3` as resolved by the compatible glob branch, to clear the moderate advisories that remained through the VS Code test CLI and Mocha graph. These major-version overrides are validated by the complete Linux/Windows/macOS extension-host matrix and release readiness tests before merge.
- Moved the VS Code extension test runner's Mocha dependency to `12.0.3`, replacing the older vulnerable Mocha 11 glob/minimatch dependency branch.
- Updated `serialize-javascript` to `7.1.5`, `@types/node` to the 26.x line, ESLint to 10.16.x and typescript-eslint to 8.75.x.
- Kept TypeScript on 6.x. The proposed TypeScript 7 upgrade was not accepted because the stable typescript-eslint peer range does not yet permit TypeScript 7; upgrading TypeScript without its supported parser toolchain would create a known install conflict.
- Updated GitHub Actions used by CI/release workflows: checkout v7, setup-node v7, setup-python v7, setup-java v6, setup-go v7, upload-artifact v7 and softprops/action-gh-release v3.
- Added `npm run audit:dependencies` to CI, Security Gate, tag release and version-triggered release. The command blocks high and critical npm advisories.
- Increased the timeout only for the slow secure-fix extension-host test from Mocha's 2-second default to 15 seconds, addressing observed macOS runner timeouts without relaxing the rest of the suite.
- Raised the bounded default language-specific syntax-validation process budget from 10 to 20 seconds (still configurable and capped at 30 seconds). A cold Windows JDK first-launch exceeded 10 seconds during the Java parse-only acceptance test; the Java test itself retains an independent 45-second Mocha ceiling for the two validation processes.
- Extended release-readiness assertions to verify dependency-audit gates, modern Java/Go validators, and the pinned critical transitive dependency versions.

## Dependency audit result

The refreshed lockfile was installed and audited on GitHub Actions on 11 December 2026:

| npm audit severity | Result |
|---|---:|
| Critical | 0 |
| High | 0 |
| Moderate | 0 |
| Low | 0 |

The final clean-runner audit after regenerating the lockfile reported zero advisories at every severity. `glob@14.0.9` and `minimatch@11.0.12` were deliberately forced across the older semver ranges requested by the test-runner dependency graph; this is a major-version override, so it is accepted only after npm clean installs and the multi-platform VS Code extension-host tests pass. Release readiness pins these versions to prevent an unnoticed reintroduction.

## Validation requirements

- `npm ci` must pass from the committed lockfile.
- `npm run audit:dependencies` must report zero high and zero critical advisories.
- Compile, lint, supply-chain parser tests, SARIF policy, website tests, release-readiness tests, all extension-host suites and the Linux clean-profile VSIX smoke install must pass.
- Security Gate must pass independently.
- The package version remains `2.0.0`; no new version tag, GitHub Release or public VSIX upload is created in Phase 15.1. CI may package a temporary VSIX solely for the existing clean-profile installation smoke test.

## Repository setting outside this code change

The `main` branch protection / ruleset was inspected and is currently not enabled. The connected GitHub operations available during this implementation support reading repository protection but not changing it. Before the next public release, enable a ruleset requiring a pull request and successful `Continuous Integration` and `BATATS Security Gate` checks, while blocking force-push and branch deletion. This setting is not claimed as configured by this phase.
