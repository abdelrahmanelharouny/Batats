import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const executable = process.env.BATATS_SEMGREP_PATH || 'semgrep';
const rulesPath = path.join(root, 'rules', 'javascript-security.yml');
const vulnerablePath = path.join(root, 'examples', 'javascript', 'vulnerable');
const securePath = path.join(root, 'examples', 'javascript', 'secure');
const expected = new Set([
  'batats.javascript.dynamic-eval',
  'batats.javascript.dynamic-function',
  'batats.javascript.command-execution',
  'batats.javascript.dom-xss',
  'batats.javascript.open-redirect',
  'batats.javascript.insecure-tls',
]);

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
const found = new Set(vulnerable.map((item) => String(item.check_id).replace(/^rules\./, '')));
for (const rule of expected) {
  assert.ok(found.has(rule), 'Vulnerable JavaScript corpus must trigger ' + rule + '. Actual rule IDs: ' + [...found].join(', '));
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
