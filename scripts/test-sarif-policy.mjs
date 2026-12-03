import assert from 'node:assert/strict';
import { evaluateSarifPolicy, parseArguments } from './check-sarif-policy.mjs';

function log(results = [], invocations = [{ executionSuccessful: true }]) {
	return {
		version: '2.1.0',
		runs: [{ tool: { driver: { name: 'BATATS' } }, results, invocations }],
	};
}

const clean = evaluateSarifPolicy(log([]));
assert.equal(clean.passed, true);
assert.equal(clean.exitCode, 0);
assert.equal(clean.violations, 0);

const errorGate = evaluateSarifPolicy(log([{ level: 'error' }]), 'error');
assert.equal(errorGate.passed, false);
assert.equal(errorGate.exitCode, 1);
assert.equal(errorGate.counts.error, 1);

const warningGate = evaluateSarifPolicy(log([{ level: 'error' }, { level: 'warning' }]), 'warning');
assert.equal(warningGate.passed, false);
assert.equal(warningGate.violations, 2);

const warningThresholdIgnoresNotes = evaluateSarifPolicy(log([{ level: 'note' }]), 'warning');
assert.equal(warningThresholdIgnoresNotes.passed, true);
assert.equal(warningThresholdIgnoresNotes.violations, 0);

const noteThresholdIncludesNotes = evaluateSarifPolicy(log([{ level: 'note' }]), 'note');
assert.equal(noteThresholdIncludesNotes.passed, false);
assert.equal(noteThresholdIncludesNotes.violations, 1);

const disabled = evaluateSarifPolicy(log([{ level: 'error' }, { level: 'warning' }, { level: 'note' }]), 'off');
assert.equal(disabled.passed, true);
assert.equal(disabled.violations, 0);

const incomplete = evaluateSarifPolicy(log([], [{ executionSuccessful: false }]));
assert.equal(incomplete.passed, false);
assert.equal(incomplete.exitCode, 2);
assert.equal(incomplete.incompleteRuns, 1);

assert.throws(() => evaluateSarifPolicy({ version: '1.0.0', runs: [] }), /SARIF 2.1.0/);
assert.throws(() => evaluateSarifPolicy(log([{ level: 'critical' }])), /unsupported result level/);
assert.throws(() => evaluateSarifPolicy(log([]), 'critical'), /Unsupported --fail-on/);
assert.deepEqual(parseArguments(['--input', 'report.sarif', '--fail-on', 'warning']), {
	input: 'report.sarif',
	failOn: 'warning',
	help: false,
});
assert.equal(parseArguments(['--help']).help, true);
assert.throws(() => parseArguments(['--input']), /requires a SARIF file/);

process.stdout.write('SARIF policy tests passed (12 assertion groups).\n');
