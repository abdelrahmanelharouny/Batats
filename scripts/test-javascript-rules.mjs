import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const executable = process.env.BATATS_SEMGREP_PATH || 'semgrep';
const rulesPath = path.join(root, 'rules', 'javascript-security.yml');
const vulnerablePath = path.join(root, 'examples', 'javascript', 'vulnerable');
const securePath = path.join(root, 'examples', 'javascript', 'secure');
const expected = new Map([
  ['batats.javascript.dynamic-eval', { severity: 'ERROR', cwe: 'CWE-95' }],
  ['batats.javascript.dynamic-function', { severity: 'ERROR', cwe: 'CWE-95' }],
  ['batats.javascript.command-execution', { severity: 'ERROR', cwe: 'CWE-78' }],
  ['batats.javascript.dom-xss', { severity: 'ERROR', cwe: 'CWE-79' }],
  ['batats.javascript.open-redirect', { severity: 'WARNING', cwe: 'CWE-601' }],
  ['batats.javascript.insecure-tls', { severity: 'ERROR', cwe: 'CWE-295' }],
]);

function ruleMetadata(block) {
  const lines = block.split(/\\r?\\n/);
  const index = lines.findIndex((line) => line.trim() === 'metadata:');
  const metadata = index < 0 ? [] : lines.slice(index + 1).filter((line) => line.startsWith('      '));
  const field = (name) => {
    const line = metadata.find((item) => item.trimStart().startsWith(name + ':'));
    return line?.trim().slice(name.length + 1).trim().replace(/^["']|["']$/g, '');
  };
  return { field, lines };
}

const declared = (await readFile(rulesPath, 'utf8')).split(/^  - id: /m).slice(1);
assert.equal(declared.length, expected.size, 'JavaScript/TypeScript pack must contain six rules.');
const declaredIds = declared.map((block) => block.split(/\\r?\\n/, 1)[0].trim());
assert.equal(new Set(declaredIds).size, declaredIds.length, 'JavaScript/TypeScript rule IDs must be unique.');
for (const block of declared) {
  const id = block.split(/\\r?\\n/, 1)[0].trim();
  const { field, lines } = ruleMetadata(block);
  const severity = lines.find((line) => line.startsWith('    severity:'))?.trim().slice('severity:'.length).trim();
  assert.ok(expected.has(id), 'Unexpected JavaScript/TypeScript rule: ' + id);
  assert.ok(['ERROR', 'WARNING', 'INFO'].includes(severity), 'Invalid severity: ' + id);
  assert.match(field('cwe') ?? '', /^CWE-\\d+$/, 'Missing CWE: ' + id);
  assert.match(field('confidence') ?? '', /^(HIGH|MEDIUM|LOW)$/, 'Missing confidence: ' + id);
  assert.ok(field('category'), 'Missing category: ' + id);
  assert.ok(field('remediation'), 'Missing remediation: ' + id);
  if (lines.some((line) => line.trim() === 'mode: taint')) {
    assert.equal(field('analysisMode'), 'taint', 'Missing taint mode: ' + id);
    assert.ok(field('sourceType'), 'Missing modeled source: ' + id);
    assert.ok(field('sinkType'), 'Missing modeled sink: ' + id);
  }
}

const normalizeRuleId = (value) => String(value).startsWith('rules.') ? String(value).slice(6) : String(value);

function runSemgrep(targetPath) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, ['scan', '--config', rulesPath, '--json', '--dataflow-traces', '--no-git-ignore', targetPath], { windowsHide: true });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', (error) => reject(new Error('Could not run Semgrep: ' + error.message)));
    child.on('close', (code) => {
      let parsed;
      try { parsed = JSON.parse(stdout); } catch { reject(new Error('Semgrep did not return valid JSON: ' + stderr)); return; }
      if (code !== 0 || (parsed.errors?.length ?? 0) > 0) {
        reject(new Error('Semgrep failed: ' + (stderr || JSON.stringify(parsed.errors ?? []))));
        return;
      }
      resolve(parsed.results ?? []);
    });
  });
}

const vulnerable = await runSemgrep(vulnerablePath);
const found = new Set(vulnerable.map((item) => normalizeRuleId(item.check_id)));
for (const [rule, metadata] of expected) {
  const finding = vulnerable.find((item) => normalizeRuleId(item.check_id) === rule);
  assert.ok(finding, 'Vulnerable JavaScript corpus must trigger ' + rule + '. Actual rule IDs: ' + [...found].join(', '));
  assert.equal(finding.extra?.severity, metadata.severity, 'Unexpected severity for ' + rule);
  assert.equal(finding.extra?.metadata?.cwe, metadata.cwe, 'Unexpected CWE for ' + rule);
}
assert.equal(found.size, expected.size, 'Unexpected JavaScript/TypeScript findings appeared in vulnerable corpus.');
const dataflowRuleIds = ['batats.javascript.command-execution', 'batats.javascript.dom-xss', 'batats.javascript.open-redirect'];
const taintFindings = dataflowRuleIds.map((ruleId) => vulnerable.find((item) => normalizeRuleId(item.check_id) === ruleId)).filter(Boolean);
const tracesEmitted = taintFindings.some((item) => item.extra?.dataflow_trace?.taint_source && item.extra?.dataflow_trace?.taint_sink);
if (tracesEmitted) {
  for (const ruleId of dataflowRuleIds) {
    const finding = vulnerable.find((item) => normalizeRuleId(item.check_id) === ruleId);
    assert.ok(finding?.extra?.dataflow_trace?.taint_source && finding?.extra?.dataflow_trace?.taint_sink,
      'When the active Semgrep engine emits dataflow traces, every configured taint rule must carry source and sink evidence. Rule: ' + ruleId);
  }
} else {
  const engines = [...new Set(taintFindings.map((item) => item.extra?.engine_kind).filter(Boolean))];
  assert.ok(taintFindings.every((item) => item.extra?.metadata?.analysisMode === 'taint'),
    'Expected taint-mode Semgrep findings; matches must not be downgraded to pattern-only findings.');
  process.stdout.write('Semgrep did not emit line-level traces for this engine (' + (engines.join(', ') || 'engine unspecified') + '); taint rule matches and secure fixtures are still validated.\\n');
}

const secure = await runSemgrep(securePath);
assert.equal(secure.length, 0, 'Secure JavaScript/TypeScript corpus must produce no findings: ' + secure.map((x) => x.check_id).join(', '));
process.stdout.write('JavaScript/TypeScript rule validation passed: 6 expected findings, 0 secure findings.\n');
