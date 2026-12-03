import * as path from 'path';
import { SemgrepFinding } from '../scanner/semgrepScanner';

interface SecretPattern {
	id: string;
	title: string;
	cwe: string;
	confidence: 'HIGH' | 'MEDIUM';
	severity: SemgrepFinding['severity'];
	regex: RegExp;
	captureGroup?: number;
	privateBlock?: boolean;
}

const PATTERNS: readonly SecretPattern[] = [
	{ id: 'aws-access-key', title: 'AWS access key', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bAKIA[0-9A-Z]{16}\b/g },
	{ id: 'github-token', title: 'GitHub token', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
	{ id: 'gitlab-token', title: 'GitLab personal access token', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
	{ id: 'slack-token', title: 'Slack token', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
	{ id: 'google-api-key', title: 'Google API key', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
	{ id: 'openrouter-token', title: 'OpenRouter API key', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bsk-or-v1-[A-Za-z0-9]{20,}\b/g },
	{ id: 'groq-token', title: 'Groq API key', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\bgsk_[A-Za-z0-9]{20,}\b/g },
	{ id: 'stripe-secret', title: 'Stripe secret key', cwe: 'CWE-798', confidence: 'HIGH', severity: 'ERROR', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g },
	{ id: 'jwt-token', title: 'JWT-like token', cwe: 'CWE-798', confidence: 'MEDIUM', severity: 'WARNING', regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
	{ id: 'private-key', title: 'Private key block', cwe: 'CWE-321', confidence: 'HIGH', severity: 'ERROR', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, privateBlock: true },
	{
		id: 'credential-assignment', title: 'Credential-like assignment', cwe: 'CWE-798',
		confidence: 'MEDIUM', severity: 'WARNING',
		regex: /\b(?:api[_-]?key|client[_-]?secret|password|passwd|secret|access[_-]?token|auth[_-]?token|refresh[_-]?token)\b\s*[:=]\s*(['"])([^'"\r\n]{10,})\1/gi,
		captureGroup: 2,
	},
];

const PLACEHOLDER = /^(?:example|sample|placeholder|your[_ -].*|replace[_ -].*|redacted|changeme|change[_ -]?me|xxxxx+|dummy|test[_ -]?value|<[^>]+>|\$\{[^}]+\})$/i;

function isPlaceholder(value: string): boolean {
	const normalized = value.trim();
	return PLACEHOLDER.test(normalized) || /^(?:0+|1+|a+|x+)$/i.test(normalized);
}

function maskSecret(value: string): string {
	if (value.length <= 8) { return '[MASKED]'; }
	return value.slice(0, 4) + '•'.repeat(Math.min(12, Math.max(4, value.length - 8))) + value.slice(-4);
}

function locate(source: string, index: number, length: number): { start: { line: number; column: number }; end: { line: number; column: number } } {
	const before = source.slice(0, index);
	const line = (before.match(/\n/g) ?? []).length + 1;
	const lastNewline = before.lastIndexOf('\n');
	const column = index - lastNewline;
	const matched = source.slice(index, index + length);
	const newlines = [...matched.matchAll(/\n/g)];
	if (newlines.length === 0) {
		return { start: { line, column }, end: { line, column: column + length } };
	}
	const lastNewlineIndex = newlines[newlines.length - 1].index ?? 0;
	return {
		start: { line, column },
		end: { line: line + newlines.length, column: matched.length - lastNewlineIndex },
	};
}

function technologyFor(filePath: string): string {
	const ext = path.extname(filePath).toLowerCase();
	if (ext === '.py') { return 'Python'; }
	if (['.js', '.jsx', '.mjs', '.cjs'].includes(ext)) { return 'JavaScript'; }
	if (['.ts', '.tsx', '.mts', '.cts'].includes(ext)) { return 'TypeScript'; }
	if (['.yml', '.yaml'].includes(ext)) { return 'YAML'; }
	if (ext === '.json') { return 'JSON'; }
	if (ext === '.toml') { return 'TOML'; }
	return 'Configuration';
}

/** Local best-effort detector. Raw credential values are never copied to a finding message or metadata. */
export function scanSecrets(source: string, filePath: string): SemgrepFinding[] {
	const matches: Array<{ start: number; end: number; pattern: SecretPattern; masked: string }> = [];
	for (const pattern of PATTERNS) {
		pattern.regex.lastIndex = 0;
		for (const match of source.matchAll(pattern.regex)) {
			const full = match[0];
			const value = pattern.captureGroup ? match[pattern.captureGroup] : full;
			if (!value || isPlaceholder(value)) { continue; }
			const relativeIndex = pattern.captureGroup ? full.lastIndexOf(value) : 0;
			const start = (match.index ?? 0) + Math.max(0, relativeIndex);
			matches.push({
				start,
				end: start + value.length,
				pattern,
				masked: pattern.privateBlock ? '[PRIVATE KEY CONTENT WITHHELD]' : maskSecret(value),
			});
		}
	}
	matches.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
	const selected: typeof matches = [];
	for (const candidate of matches) {
		if (!selected.some((existing) => candidate.start < existing.end && candidate.end > existing.start)) {
			selected.push(candidate);
		}
	}
	return selected.map((match) => {
		const location = locate(source, match.start, match.end - match.start);
		return {
			ruleId: 'batats.secrets.' + match.pattern.id,
			message: 'Potential ' + match.pattern.title + ' detected. The value is masked and not included in the finding.',
			severity: match.pattern.severity,
			start: location.start,
			end: location.end,
			cwe: match.pattern.cwe,
			category: 'secrets',
			confidence: match.pattern.confidence,
			filePath,
			packId: 'secrets',
			sensitive: true,
			maskedValue: match.masked,
			technology: technologyFor(filePath),
		};
	});
}

export function maskSecretForDisplay(value: string): string {
	return maskSecret(value);
}
