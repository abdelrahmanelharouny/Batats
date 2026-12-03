# Java and Go Security Packs

BATATS adds dedicated Semgrep packs for Java and Go. These are static pattern rules with vulnerable/secure regression fixtures; they are not full interprocedural taint analysis, whole-program analysis, dependency analysis, or proof of exploitability.

## Java coverage

- Runtime.exec and ProcessBuilder command construction (CWE-78)
- SQL string concatenation at JDBC execution/preparation sinks (CWE-89)
- Native ObjectInputStream deserialization (CWE-502)
- XML parser factory creation requiring external-entity hardening review (CWE-611)
- Empty X509TrustManager server validation (CWE-295)
- Spring redirect targets concatenated from dynamic values (CWE-601)

## Go coverage

- Shell execution through exec.Command (CWE-78)
- SQL query concatenation at database/sql sinks (CWE-89)
- InsecureSkipVerify (CWE-295)
- Direct filesystem operations on variable paths (CWE-22)
- MD5 and SHA-1 construction (CWE-328)
- HTTP servers without explicit timeout configuration (CWE-400)

## Limitations

Rules are intentionally high-signal starter coverage. They may miss aliased calls, wrappers, indirect flows, framework-specific APIs, generated code, reflection, build-tag-specific code, and vulnerabilities expressed through data flow not captured by the patterns. Some findings require human review (for example, path validation, SQL construction and HTTP server defaults). A clean scan does not mean Java or Go code is secure.

The packs use Semgrep's Java and Go parsers. A Semgrep installation without support for a language or parser version can fail the scan; BATATS preserves prior findings when a scan fails. Dependency vulnerability analysis remains a separate SCA capability and is not implied by these SAST rules.
