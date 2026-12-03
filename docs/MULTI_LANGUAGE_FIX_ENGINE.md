# BATATS Multi-Language AI Fix Engine — Phase 12

## Goal and safety model

Phase 12 replaces the original Python-specific patch validator with a language-adapter architecture. It keeps one human-approved fix workflow while selecting a parser and SAST rules that match the active saved file.

The trust boundary is unchanged: Semgrep is the deterministic detector; the AI provider is an untrusted patch author; local validators decide only whether the complete proposed file is syntactically parseable; the developer decides whether to apply it; a fresh local SAST scan checks the active modeled rules. A green parser or SAST result is not a proof of program correctness or security.

## Supported profiles

| Language | VS Code language IDs | Extensions | SAST pack | Local validator |
|---|---|---|---|---|
| Python | `python` | `.py` | `python-sast` | Isolated Python AST parser |
| JavaScript | `javascript`, `javascriptreact` | `.js`, `.jsx`, `.mjs`, `.cjs` | `javascript` | Bundled TypeScript parser API |
| TypeScript | `typescript`, `typescriptreact` | `.ts`, `.tsx`, `.mts`, `.cts` | `javascript` | Bundled TypeScript parser API |
| Java | `java` | `.java` | `java` | JDK compiler front-end, parse only |
| Go | `go` | `.go` | `go` | `gofmt -d` parser |

Language resolution is centralized in `src/fixes/languageAdapters.ts`. Both the AI prompt and the validator resolve the language from the active document. If the document language and finding's pack do not agree, BATATS refuses to generate a patch. Secret findings and source ranges that trip local secret detection remain ineligible for AI fix generation.

## Adapter contracts

Each adapter accepts the complete candidate document, reports a validation result and validator identity, and fails closed when its executable or parser cannot run. Parser output is bounded and process timeouts are constrained to 1–30 seconds (10 seconds by default). Candidate source is never passed through a shell. The source-size guard rejects proposed documents above 2 MiB.

### Python

BATATS starts the configured Python executable with `-I` and a fixed `ast.parse(sys.stdin.read())` snippet. The candidate is delivered through stdin, not imported or executed. This validates Python syntax only.

### JavaScript and TypeScript

The TypeScript compiler API is shipped as a production dependency so the parser exists inside the VSIX. BATATS calls `createSourceFile` with an extension-matched JS, JSX, TS or TSX script kind and checks parse diagnostics. This is syntax-only: it does not resolve modules, check types, apply tsconfig options or run a bundler.

### Java

BATATS requires a JDK (Java 11 or newer) and a working configured `java` executable. A fixed Java helper is created in an OS temporary directory and launched through Java source-file mode. The helper uses the JDK `JavaCompiler` and `JavacTask.parse()`, with annotation processing disabled. It does not call compiler attribution, generate candidate classes, resolve application dependencies or execute candidate code. A JRE without the compiler is rejected.

### Go

BATATS requires the configured `gofmt` executable. It writes a temporary candidate file and invokes `gofmt -e`; formatted stdout is discarded, so valid but non-canonical formatting is accepted without rewriting the workspace file. Parser errors or missing tooling fail validation. It does not run `go build`, `go vet` or `go test`.

## Human-approved lifecycle

1. Resolve a supported language profile and confirm the finding belongs to its SAST pack.
2. Require explicit provider consent, then send bounded/redacted source context and a language-specific prompt to the configured provider.
3. Validate the AI response schema and exact original source range.
4. Build the complete proposed file and preflight it with the language adapter before opening the preview.
5. Show the full candidate in VS Code Diff. No file is changed unless the developer explicitly selects Apply Fix.
6. Recheck the source/version, rerun complete-file validation, then apply through VS Code WorkspaceEdit and save.
7. Rerun the matching local Semgrep pack for the changed file and compare stable finding fingerprints.
8. Keep the fix only when the target finding is absent and the scan did not introduce additional findings. Otherwise restore the original exact document and scan again.

The patch receipt captures the original text, applied text, resulting document version, language and validator result. Rollback proceeds only when the target URI, version and complete current text still match that receipt. This prevents BATATS from overwriting newer developer edits. If the restored-file SAST scan fails or is cancelled, the pre-fix finding snapshot is restored to the Findings Store and diagnostics are refreshed; the scan failure remains visible in scan history.

## Failure handling

| Condition | Behavior |
|---|---|
| Unsupported language or mismatched finding pack | Reject before asking the model for a patch |
| Secret finding or secret-bearing selected source | Block external AI fix generation |
| Invalid AI schema or changed original string | Reject proposal |
| Missing Java/JDK, Go or Python validator | Reject; never skip validation |
| Syntax error, timeout or file over 2 MiB | Reject before preview/application |
| User edits while AI or parser is running | Stale version/text check rejects application |
| User discards preview | No workspace change |
| Saving fails after edit | Attempt immediate exact restoration |
| Target finding remains, new finding appears, or post-fix SAST fails | Conditional automatic rollback |
| User edits after fix application | Rollback refuses to overwrite the newer document |
| Re-scan after rollback fails | Restore pre-fix SAST snapshot; report scan failure |

## Tests and automation

Extension-host tests cover profile resolution, valid and invalid snippets for Python, JS, TS, Java and Go, model prompt language selection, pack mismatch rejection, successful patch application and rollback, stale document protection, rollback conflict protection, and finding fingerprint outcomes. CI provisions Node, Python, a JDK and Go on the Windows, Linux and macOS test matrix so the language validators are exercised rather than silently skipped.

## Explicit limitations

- Parser success is not semantic correctness. JS/TS type errors, missing dependencies, framework API mismatches, Java project/classpath errors, Go module/build errors, Python runtime errors and behavioral regressions may remain.
- Semgrep re-scan verifies only the active local rule pack and modeled patterns/taint flows. A clean result is not proof of complete security.
- AI fixes remain advisory; review the diff and run the project's own build, static checks and tests.
- No patch is generated for Secret Detection, SCA, Infrastructure or other non-source SAST findings without a corresponding source-language adapter.
- No candidate or workspace code is executed by BATATS. Build/test commands must be run separately by the developer.

## Phase completion

Phase 12 is complete when the adapter registry, four language families, cross-language preview and approval, matching post-fix SAST, guarded rollback, regression tests and release documentation are integrated and CI is green. Website refresh and V2.0.0 public release remain Phase 11.
