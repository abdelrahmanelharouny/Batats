import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readFile } from 'node:fs/promises';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const executable = process.env.BATATS_SEMGREP_PATH || 'semgrep';
const rulesPath = path.join(root, 'rules', 'python-security.yml');
const vulnerablePath = path.join(root, 'examples', 'vulnerable');
const securePath = path.join(root, 'examples', 'secure');

const rulesSource = await readFile(rulesPath, 'utf8');
const ruleBlocks = rulesSource.split(/^  - id: /m).slice(1);
const ruleIds = ruleBlocks.map((block) => block.split(/\r?\n/, 1)[0].trim());
if (ruleIds.length !== 20 || new Set(ruleIds).size !== 17) {
	throw new Error(`Expected 17 unique security rules, found ${ruleIds.length}.`);
}
for (const [index, block] of ruleBlocks.entries()) {
	const required = ['category', 'cwe', 'confidence', 'remediation'];
	const missing = required.filter((field) => !new RegExp(`^\\s+${field}:`, 'm').test(block));
	if (missing.length > 0 || !/^\s+confidence: (HIGH|MEDIUM|LOW)\s*$/m.test(block)) {
		throw new Error(`Rule ${ruleIds[index]} has incomplete or invalid metadata: ${missing.join(', ') || 'confidence'}.`);
	}
}

const expectedFindings = [
	['sql_injection.py', 'batats.python.sql-injection', 'ERROR', 'CWE-89'],
	['os_command_injection.py', 'batats.python.os-command-injection', 'ERROR', 'CWE-78'],
	['dynamic_code_execution.py', 'batats.python.dynamic-code-execution', 'ERROR', 'CWE-95'],
	['path_traversal.py', 'batats.python.path-traversal', 'ERROR', 'CWE-22'],
	['unsafe_deserialization.py', 'batats.python.unsafe-deserialization', 'ERROR', 'CWE-502'],
	['insecure_tls_verification.py', 'batats.python.insecure-tls-verification', 'WARNING', 'CWE-295'],
	['weak_cryptographic_hash.py', 'batats.python.weak-cryptographic-hash', 'WARNING', 'CWE-328'],
	['advanced_security.py', 'batats.python.xss-markup', 'ERROR', 'CWE-79'],
	['advanced_security.py', 'batats.python.ssrf-requests', 'ERROR', 'CWE-918'],
	['advanced_security.py', 'batats.python.ssti-flask', 'ERROR', 'CWE-1336'],
	['advanced_security.py', 'batats.python.xxe-lxml', 'WARNING', 'CWE-611'],
	['advanced_security.py', 'batats.python.open-redirect', 'WARNING', 'CWE-601'],
	['advanced_security.py', 'batats.python.insecure-cipher-mode', 'ERROR', 'CWE-327'],
	['advanced_security.py', 'batats.python.hardcoded-auth-secret', 'ERROR', 'CWE-798'],
	['advanced_security.py', 'batats.python.django-idor-direct-lookup', 'WARNING', 'CWE-639'],
	['advanced_security.py', 'batats.python.flask-debug-enabled', 'WARNING', 'CWE-489'],
	['advanced_security.py', 'batats.python.insecure-random-token', 'WARNING', 'CWE-330'],
	['framework_sources.py', 'batats.python.sql-injection', 'ERROR', 'CWE-89'],
	['framework_sources.py', 'batats.python.os-command-injection', 'ERROR', 'CWE-78'],
	['framework_sources.py', 'batats.python.path-traversal', 'ERROR', 'CWE-22'],
	['framework_sources.py', 'batats.python.unsafe-deserialization', 'ERROR', 'CWE-502'],
	['framework_advanced.py', 'batats.python.sql-injection', 'ERROR', 'CWE-89'],
	['framework_advanced.py', 'batats.python.ssrf-requests', 'ERROR', 'CWE-918'],
	['framework_advanced.py', 'batats.python.path-traversal', 'ERROR', 'CWE-22'],
	['framework_advanced.py', 'batats.python.open-redirect', 'WARNING', 'CWE-601'],
	['framework_advanced.py', 'batats.python.framework-html-response-xss', 'ERROR', 'CWE-79'],
	['framework_advanced.py', 'batats.python.framework-template-compilation-ssti', 'ERROR', 'CWE-1336'],
	['framework_advanced.py', 'batats.python.framework-permissive-cors', 'WARNING', 'CWE-942'],
];

function runSemgrep(target) {
	return new Promise((resolve, reject) => {
		const child = spawn(executable, ['--config', rulesPath, '--json', '--no-git-ignore', target], { windowsHide: true });
		let stdout = '';
		let stderr = '';
		child.stdout.on('data', (chunk) => { stdout += chunk; });
		child.stderr.on('data', (chunk) => { stderr += chunk; });
		child.on('error', (error) => reject(new Error(`Could not run Semgrep executable "${executable}": ${error.message}`)));
		child.on('close', (code) => {
			try {
				const result = JSON.parse(stdout);
				if (code !== 0) {
					reject(new Error(`Semgrep exited with code ${code}: ${stderr || stdout}`));
					return;
				}
				if (Array.isArray(result.errors) && result.errors.length > 0) {
					reject(new Error(`Semgrep reported rule errors: ${JSON.stringify(result.errors)}`));
					return;
				}
				resolve({ code, result });
			} catch {
				reject(new Error(`Semgrep did not return JSON (exit ${code ?? 'unknown'}): ${stderr || stdout}`));
			}
		});
	});
}

const vulnerable = await runSemgrep(vulnerablePath);
const missingFindings = expectedFindings.filter(([file, rule, severity, cwe]) => !vulnerable.result.results.some((finding) =>
	path.basename(finding.path) === file
	&& finding.check_id.endsWith(rule)
	&& finding.extra?.severity === severity
	&& finding.extra?.metadata?.cwe === cwe,
));
if (missingFindings.length > 0) {
	throw new Error(`Vulnerable corpus did not produce expected rule, severity, and CWE metadata: ${missingFindings.map(([file, rule]) => `${file} (${rule})`).join(', ')}`);
}

const secure = await runSemgrep(securePath);
if (secure.result.results.length > 0) {
	const findings = secure.result.results.map((finding) => `${finding.check_id} in ${finding.path}`).join(', ');
	throw new Error(`Secure corpus produced unexpected finding(s): ${findings}`);
}

console.log(`Rule validation passed: ${vulnerable.result.results.length} vulnerable findings, 0 secure findings.`);
