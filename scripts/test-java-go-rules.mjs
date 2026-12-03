import { execFileSync } from 'node:child_process';

const executable = process.env.SEMGREP_BIN || 'semgrep';
const vulnerable = [
  ['java', 'examples/java/vulnerable/Vulnerable.java'],
  ['go', 'examples/go/vulnerable/vulnerable.go'],
];
const secure = [
  ['java', 'examples/java/secure/Secure.java'],
  ['go', 'examples/go/secure/secure.go'],
];
const expected = [
  'batats.java.command-injection-runtime',
  'batats.java.command-injection-processbuilder',
  'batats.java.sql-string-concatenation',
  'batats.java.unsafe-deserialization',
  'batats.java.xml-parser-hardening-review',
  'batats.java.insecure-tls-trust-manager',
  'batats.java.spring-open-redirect',
  'batats.go.command-injection-shell',
  'batats.go.sql-string-concatenation',
  'batats.go.tls-insecure-skip-verify',
  'batats.go.path-traversal-file-open',
  'batats.go.http-server-no-timeouts',
  'batats.go.weak-md5',
  'batats.go.weak-sha1',
];

function scan(files) {
  const args = ['scan', '--config', 'rules/java-security.yml', '--config', 'rules/go-security.yml', '--json', '--dataflow-traces', '--quiet', ...files.map((entry) => entry[1])];
  const output = execFileSync(executable, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return JSON.parse(output).results;
}

const vulnerableResults = scan(vulnerable);
const secureResults = scan(secure);
const normalizeRuleId = (value) => String(value).startsWith('rules.') ? String(value).slice(6) : String(value);
const normalizedIds = vulnerableResults.map((item) => normalizeRuleId(item.check_id));
const missing = expected.filter((rule) => !normalizedIds.includes(rule));
if (missing.length) throw new Error('Java/Go vulnerable fixtures missed expected rules: ' + missing.join(', '));
if (secureResults.length) throw new Error('Java/Go secure fixtures produced findings: ' + secureResults.map((item) => item.check_id).join(', '));
const dataflowRules = ['batats.java.command-injection-runtime', 'batats.java.command-injection-processbuilder', 'batats.java.sql-string-concatenation', 'batats.java.xml-parser-hardening-review', 'batats.go.command-injection-shell', 'batats.go.sql-string-concatenation', 'batats.go.path-traversal-file-open'];
const taintFindings = dataflowRules.map((rule) => vulnerableResults.find((item) => normalizeRuleId(item.check_id) === rule)).filter(Boolean);
const tracesEmitted = taintFindings.some((item) => item.extra?.dataflow_trace?.taint_source && item.extra?.dataflow_trace?.taint_sink);
if (tracesEmitted) {
  const missingTraces = dataflowRules.filter((rule) => !vulnerableResults.some((item) => normalizeRuleId(item.check_id) === rule && item.extra?.dataflow_trace?.taint_source && item.extra?.dataflow_trace?.taint_sink));
  if (missingTraces.length) throw new Error('Semgrep emitted traces but omitted configured source-to-sink evidence for: ' + missingTraces.join(', '));
} else {
  const engines = [...new Set(taintFindings.map((item) => item.extra?.engine_kind).filter(Boolean))];
  process.stdout.write('Semgrep did not emit line-level traces for this engine (' + (engines.join(', ') || 'engine unspecified') + '); taint rule matches and secure fixtures are still validated.\\n');
}
console.log('Java/Go regression passed: ' + vulnerableResults.length + ' expected vulnerable findings, 0 secure findings.');
