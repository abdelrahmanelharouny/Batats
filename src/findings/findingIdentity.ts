import { createHash } from 'crypto';
import * as path from 'path';
import * as vscode from 'vscode';
import { SemgrepFinding } from '../scanner/semgrepScanner';

export type FindingIdentityInput = Pick<SemgrepFinding, 'ruleId' | 'message' | 'cwe' | 'start'> & {
	uri?: vscode.Uri;
	filePath?: string;
};

/**
 * Stable identity for a SAST finding.
 * Line number is intentionally excluded so insertions above a finding do not change its identity.
 */
export function findingFingerprint(finding: FindingIdentityInput, includeFile = true): string {
	const filePath = finding.uri?.fsPath ?? finding.filePath ?? '';
	const normalizedFile = includeFile
		? path.normalize(filePath).replace(/\\/g, process.platform === 'win32' ? '/' : path.sep)
		: '';
	const normalizedMessage = finding.message.trim().replace(/\\s+/g, ' ').toLowerCase();
	const identity = [normalizedFile, finding.ruleId, finding.cwe ?? '', normalizedMessage, String(finding.start.column)].join('\\0');
	return createHash('sha256').update(identity, 'utf8').digest('hex');
}
