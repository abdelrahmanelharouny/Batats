#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const LEVELS = ['error', 'warning', 'note', 'none'];
const THRESHOLDS = ['error', 'warning', 'note', 'off'];
const RANK = { error: 3, warning: 2, note: 1, none: 0, off: 0 };

export function evaluateSarifPolicy(sarif, failOn = 'error') {
	if (!THRESHOLDS.includes(failOn)) {
		throw new Error('Unsupported --fail-on value. Use error, warning, note, or off.');
	}
	if (!sarif || typeof sarif !== 'object' || sarif.version !== '2.1.0' || !Array.isArray(sarif.runs) || sarif.runs.length === 0) {
		throw new Error('Input must be a SARIF 2.1.0 log with at least one run.');
	}

	const counts = { error: 0, warning: 0, note: 0, none: 0 };
	let incompleteRuns = 0;
	for (const [index, run] of sarif.runs.entries()) {
		if (!run || typeof run !== 'object') {
			throw new Error('SARIF run ' + index + ' is invalid.');
		}
		if (run.results !== undefined && !Array.isArray(run.results)) {
			throw new Error('SARIF run ' + index + ' results must be an array.');
		}
		if (Array.isArray(run.invocations) && run.invocations.some((invocation) => invocation?.executionSuccessful === false)) {
			incompleteRuns++;
		}
		for (const result of run.results ?? []) {
			if (!result || typeof result !== 'object') {
				throw new Error('SARIF contains an invalid result.');
			}
			const level = result.level ?? 'warning';
			if (!LEVELS.includes(level)) {
				throw new Error('SARIF contains an unsupported result level: ' + String(level));
			}
			counts[level]++;
		}
	}

	const violations = failOn === 'off' ? 0 : counts.error
		+ (RANK[failOn] <= RANK.warning ? counts.warning : 0)
		+ (RANK[failOn] <= RANK.note ? counts.note : 0);
	const exitCode = incompleteRuns > 0 ? 2 : violations > 0 ? 1 : 0;
	return {
		passed: exitCode === 0,
		exitCode,
		threshold: failOn,
		counts,
		violations,
		incompleteRuns,
	};
}

export function parseArguments(args) {
	const parsed = { input: undefined, failOn: 'error', help: false };
	for (let index = 0; index < args.length; index++) {
		const argument = args[index];
		if (argument === '--help' || argument === '-h') {
			parsed.help = true;
		} else if (argument === '--input' || argument === '-i') {
			parsed.input = args[++index];
			if (!parsed.input || parsed.input.startsWith('--')) {
				throw new Error('--input requires a SARIF file path.');
			}
		} else if (argument === '--fail-on') {
			parsed.failOn = args[++index];
			if (!THRESHOLDS.includes(parsed.failOn)) {
				throw new Error('--fail-on must be error, warning, note, or off.');
			}
		} else {
			throw new Error('Unknown argument: ' + argument);
		}
	}
	return parsed;
}

function usage() {
	return [
		'BATATS SARIF policy gate',
		'',
		'Usage: node scripts/check-sarif-policy.mjs --input <file.sarif> [--fail-on error|warning|note|off]',
		'',
		'Default: --fail-on error. The gate exits 1 when findings meet the threshold and 2 when SARIF is invalid or reports an incomplete scan.',
	].join('\n');
}

async function main() {
	const args = parseArguments(process.argv.slice(2));
	if (args.help) {
		process.stdout.write(usage() + '\n');
		return;
	}
	if (!args.input) {
		throw new Error('Missing required --input argument.\n' + usage());
	}
	const inputPath = path.resolve(process.cwd(), args.input);
	const raw = await fs.readFile(inputPath, 'utf8');
	let sarif;
	try {
		sarif = JSON.parse(raw);
	} catch {
		throw new Error('The input file is not valid JSON.');
	}
	const result = evaluateSarifPolicy(sarif, args.failOn);
	const summary = 'BATATS policy ' + (result.passed ? 'PASSED' : 'FAILED')
		+ ' | threshold=' + result.threshold
		+ ' | errors=' + result.counts.error
		+ ' warnings=' + result.counts.warning
		+ ' notes=' + result.counts.note
		+ ' none=' + result.counts.none
		+ ' | violations=' + result.violations
		+ ' | incompleteRuns=' + result.incompleteRuns;
	process.stdout.write(summary + '\n');
	process.exitCode = result.exitCode;
}

const invokedPath = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : '';
if (invokedPath === import.meta.url) {
	main().catch((error) => {
		process.stderr.write('BATATS policy gate error: ' + (error instanceof Error ? error.message : String(error)) + '\n');
		process.exitCode = 2;
	});
}
