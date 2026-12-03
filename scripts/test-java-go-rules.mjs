import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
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
const expected = new Map([
  ['batats.java.command-injection-runtime', { severity: 'ERROR', cwe: 'CWE-78' }],
  ['batats.java.command-injection-processbuilder', { severity: 'ERROR', cwe: 'CWE-78' }],
  ['batats.java.sql-string-concatenation', { severity: 'ERROR', cwe: 'CWE-89' }],
  ['batats.java.unsafe-deserialization', { severity: 'ERROR', cwe: 'CWE-502' }],
  ['batats.java.xml-parser-hardening-review', { severity: 'WARNING', cwe: 'CWE-611' }],
  ['batats.java.insecure-tls-trust-manager', { severity: 'ERROR', cwe: 'CWE-295' }],
  ['batats.java.spring-open-redirect', { severity: 'WARNING', cwe: 'CWE-601' }],
  ['batats.go.command-injection-shell', { severity: 'ERROR', cwe: 'CWE-78' }],
  ['batats.go.sql-string-concatenation', { severity: 'ERROR', cwe: 'CWE-89' }],
  ['batats.go.tls-insecure-skip-verify', { severity: 'ERROR', cwe: 'CWE-295' }],
  ['batats.go.path-traversal-file-open', { severity: 'WARNING', cwe: 'CWE-22' }],
  ['batats.go.http-server-no-timeouts', { severity: 'WARNING', cwe: 'CWE-400' }],
  ['batats.go.weak-md5', { severity: 'WARNING', cwe: 'CWE-328' }],
  ['batats.go.weak-sha1', { severity: 'WARNING', cwe: 'CWE-328' }],
]);

function validateRuleFile(rulePath, expectedCount, label) {
  const blocks = readFileSync(rulePath, 'utf8').split(/^  - id: /m).slice(1);
  assert.equal(blocks.length, expectedCount, label + ' rule count changed.');
  const ids = blocks.map((block) => block.split(/\\r?\\n/, 1)[0].trim());
  assert.equal(new Set(ids).size, ids.length, label + ' rule IDs must be unique.');
  for (const block of blocks) {
    const lines = block.split(/\\r?\\n/);
    const id = lines[0].trim();
    const index = lines.findIndex((line) => line.trim() === 'metadata:');
    const metadata = index < 0 ? [] : lines.slice(index + 1).filter((line) => line.startsWith('      '));
    const field = (name) => {
      const line = metadata.find((item) => item.trimStart().startsWith(name + ':'));
      return line?.trim().slice(name.length + 1).trim().replace(/^["']|["']$/g, '');
    };
    const severity = lines.find((line) => line.startsWith('    severity:'))?.trim().slice('severity:'.length).trim();
    assert.ok(['ERROR', 'WARNING', 'INFO'].includes(severity), label + ' invalid severity: ' + id);
    assert.match(field('cwe') ?? '', /^CWE-\\d+$/, label + ' missing CWE: ' + id);
    assert.ok(field('category'), label + ' missing category: ' + id);
    assert.match(field('confidence') ?? '', /^(HIGH|MEDIUM|LOW)$/, label + ' missing confidence: ' + id);
    assert.ok(field('technology'), label + ' missing technology: ' + id);
    assert.ok(field('remediation'), label + ' missing remediation: ' + id);
    if (lines.some((line) => line.trim() === 'mode: taint')) {
      assert.equal(field('analysisMode'), 'taint', label + ' taint mode missing: ' + id);
      assert.ok(field('sourceType') && field('sinkType'), label + ' taint source/sink missing: ' + id);
    }
  }
  return new Set(ids);
}

const javaIds = validateRuleFile('rules/java-security.yml', 7, 'Java');
const goIds = validateRuleFile('rules/go-security.yml', 7, 'Go');
assert.equal(javaIds.size + goIds.size, expected.size, 'Java/Go IDs must be globally unique.');
assert.deepEqual(new Set([...javaIds, ...goIds]), new Set(expected.keys()), 'Java/Go rule inventory differs from regression expectations.');


function scan(files) {
  const args = ['scan', '--config', 'rules/java-security.yml', '--config', 'rules/go-security.yml', '--json', '--dataflow-traces', '--quiet', ...files.map((entry) => entry[1])];
  const output = execFileSync(executable, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return JSON.parse(output).results;
}

const vulnerableResults = scan(vulnerable);
const secureResults = scan(secure);
const normalizeRuleId = (value) => String(value).startsWith('rules.') ? String(value).slice(6) : String(value);
const normalizedIds = vulnerableResults.map((item) => normalizeRuleId(item.check_id));
const missing = [...expected.keys()].filter((rule) => !normalizedIds.includes(rule));
if (missing.length) throw new Error('Java/Go vulnerable fixtures missed expected rules: ' + missing.join(', '));
for (const [rule, metadata] of expected) {
  const finding = vulnerableResults.find((item) => normalizeRuleId(item.check_id) === rule);
  assert.ok(finding, 'Missing Java/Go vulnerable fixture match: ' + rule);
  assert.equal(finding.extra?.severity, metadata.severity, 'Unexpected severity for ' + rule);
  assert.equal(finding.extra?.metadata?.cwe, metadata.cwe, 'Unexpected CWE for ' + rule);
}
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
