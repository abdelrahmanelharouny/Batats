# Phase 14 — Advanced Detection Benchmarking & Security Intelligence

## Objective

Turn BATATS' existing vulnerable/secure examples into a repeatable, explicitly labelled benchmark that measures the behaviour of the shipped local detection packs on controlled positive and negative cases.

This phase adds measurable regression evidence. It does not change detection rules or claim universal security coverage.

## Benchmark scope

The versioned manifest is `benchmarks/manifest.json` (benchmark version `1.0.0`). It covers six local packs:

| Pack | Detector inventory | Fixture scope |
|---|---:|---|
| Python SAST | 20 Semgrep rules | Core and framework-aware Python security cases |
| JavaScript / TypeScript SAST | 6 Semgrep rules | Dynamic execution, command execution, DOM XSS, redirect and TLS cases |
| Java SAST | 7 Semgrep rules | Runtime/ProcessBuilder, SQL, deserialization, XML, TLS and redirect cases |
| Go SAST | 7 Semgrep rules | Command, SQL, TLS, path, hash and HTTP timeout cases |
| Secret Detection | 18 detector identifiers | Synthetic provider-like tokens, a private-key block, credential assignments and entropy-only credentials |
| Infrastructure Security | 19 checks | Docker, Terraform, Kubernetes and GitHub Actions cases |

Each pack has explicitly labelled positive and negative fixture files. Expected matches are keyed by exact fixture path and rule ID, and include expected severity and CWE metadata.

## Measurements and acceptance

The unit of measurement is one **rule × fixture file** pair. Multiple matches of the same rule in one fixture count as one pair. The benchmark calculates:

- True positives (TP), false positives (FP), false negatives (FN) and true negatives (TN).
- Precision, recall, F1, specificity and accuracy.
- Positive-fixture rule coverage: declared rules with at least one expected positive fixture.
- Per-pack and per-rule breakdowns.
- Severity/CWE metadata mismatches and unexpected detector IDs.
- For Semgrep taint matches, observed source-and-sink trace emission where the active engine provides it.

The strict regression gate requires 100% precision, recall, F1 and positive-fixture rule coverage on this corpus, zero false positives, zero metadata mismatches and no unexpected detector IDs. This is a deliberately strict test-set contract, not a target for measured field effectiveness.

## Run locally

Install dependencies and Semgrep `1.187.0` or newer, then run:

```bash
npm ci
npm run compile
npm run test:benchmark
```

The benchmark invokes Semgrep and the compiled local TypeScript Secret Detection and Infrastructure scanners. It is offline: it does not query OSV, upload source files, call an AI provider or transmit secret fixture values.

## Reports and provenance

The command writes:

- `artifacts/security-benchmark/benchmark.json` — machine-readable metrics.
- `artifacts/security-benchmark/benchmark.md` — overall and per-rule results.

Reports include the manifest SHA-256, fixture corpus SHA-256, Semgrep version, generation time and Git commit when available. They contain aggregate evidence and rule identifiers, not source excerpts or raw secret values. Generated reports are ignored by Git.

GitHub Actions runs the benchmark in the Linux/Windows CI jobs, BATATS Security Gate, and both VSIX release validation workflows. The Security Gate archives JSON and Markdown as a 90-day workflow artifact.

## Interpretation and limitations

This is a controlled regression suite, not an independently sampled production dataset. Its precision/recall values describe only the labelled fixtures in this repository; they must not be presented as field accuracy, exploitability, vulnerability prevalence or a security score. Rule coverage means each declared rule has at least one positive fixture; it does not establish coverage of every language construct, framework version, alias, sanitizer, configuration dialect or runtime path.

The unit is rule × file, not each individual vulnerable statement. Taint trace emission is reported but is not a hard pass condition because Semgrep engines may omit optional line-level trace payloads. A passing benchmark means the tested regression contract passed; it does not mean a workspace or application is secure.

The SCA/OSV pack is intentionally excluded because live vulnerability-database contents change and OSV checks disclose package coordinates only after separate user consent. Dependency parsing and OSV timeout behaviour remain covered by dedicated tests.
