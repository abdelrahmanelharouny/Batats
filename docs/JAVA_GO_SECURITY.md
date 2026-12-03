# Java and Go Security Packs

BATATS ships dedicated Java and Go Semgrep packs with both pattern rules and bounded taint-mode source-to-sink rules. The CI regression corpus verifies expected taint-mode findings in vulnerable fixtures and zero findings in secure fixtures. It checks line-level trace payloads when the active Semgrep engine emits them; the CI OSS engine may omit that optional payload.

## Java coverage

**Taint-mode flows**
- Servlet request parameters/headers to `Runtime.exec` and shell-backed `ProcessBuilder` commands (CWE-78)
- Servlet request parameters/headers to JDBC `Statement` SQL string arguments (CWE-89)
- Servlet request parameters/bodies to DOM XML parser input, prompting review of DOCTYPE/external entity hardening (CWE-611)

**Pattern / configuration checks**
- Native `ObjectInputStream.readObject()` deserialization (CWE-502)
- Empty `X509TrustManager.checkServerTrusted` implementations (CWE-295)
- Spring redirect strings concatenated with dynamic values (CWE-601)

## Go coverage

**Taint-mode flows**
- HTTP URL query/form values to shell-backed `exec.Command` (CWE-78)
- HTTP URL query/form values to `database/sql` query/exec statement strings (CWE-89)
- HTTP URL query/form values to `os.Open`, `os.ReadFile` and `os.Create` paths (CWE-22)

**Pattern / configuration checks**
- `tls.Config.InsecureSkipVerify: true` (CWE-295)
- MD5 and SHA-1 construction (CWE-328); LOW confidence because usage may be non-security-sensitive
- HTTP servers without explicit read/write/idle timeout fields (CWE-400)

## Dataflow evidence

For taint-mode findings, Semgrep is asked to emit a dataflow trace. When it is available, BATATS parses source, intermediate and sink locations and keeps line/column coordinates only. Code snippets included in the Semgrep trace payload are discarded before findings are stored, displayed, sent to Copilot as metadata, or exported. Editor diagnostics can link the coordinate-only trace locations; SARIF exports them as `codeFlows`. The trace property is optional and the CI OSS engine used for the current regression run did not emit it. In that case BATATS records `dataflowTraceStatus: not-emitted`, preserves taint-mode and modeled source/sink metadata, and does not invent line coordinates.

Pattern findings do not have a source-to-sink trace and are labelled as pattern analysis. A taint finding means that a configured source-to-sink path was observed under that rule's model; it does not prove exploitability, nor does it show that every possible source/sink or sanitizer was modelled.

## Limitations

The taint rules deliberately model common HTTP/Servlet request sources and selected command, SQL, file and XML sinks. They may miss custom request wrappers, aliases, framework-specific sources, reflection, dynamically loaded code, generated code, unsupported APIs, indirect trust boundaries, and source/sink pairs outside the configured patterns. Sanitizer models are not universal; application-specific validation and allowlists require review.

A clean scan only means that the enabled rules did not match. It is not whole-program verification, a complete inter-file proof, dependency analysis, runtime testing or proof of safety. Findings should be reviewed against the actual application's trust boundaries and framework behavior.
