import * as path from 'path';
import * as vscode from 'vscode';
import { FixProposal } from '../ai/aiService';
import { StoredFinding } from '../findings/findingsStore';
import { SemgrepFinding } from '../scanner/semgrepScanner';
import { FixValidationResult, validateFixSource } from './languageAdapters';
export { validatePythonSyntax } from './languageAdapters';

export const FIX_PREVIEW_SCHEME = 'batats-fix-preview';

export interface VerificationResult {
	status: 'resolved' | 'remains' | 'new_findings' | 'scanner_error';
	targetRemoved: boolean;
	beforeCount: number;
	afterCount: number;
	remainingTargetFindings: SemgrepFinding[];
	newFindings: SemgrepFinding[];
	message: string;
}

export function isPathInsideWorkspace(targetFsPath: string, workspaceFolderFsPaths: readonly string[]): boolean {
	if (workspaceFolderFsPaths.length === 0) {
		return false;
	}
	const resolvedTarget = path.resolve(targetFsPath);
	const normalize = (value: string) => (process.platform === 'win32' ? value.toLowerCase() : value);
	const normalizedTarget = normalize(resolvedTarget);
	return workspaceFolderFsPaths.some((folderPath) => {
		const resolvedFolder = path.resolve(folderPath);
		const normalizedFolder = normalize(resolvedFolder);
		const prefix = normalizedFolder.endsWith(path.sep) ? normalizedFolder : `${normalizedFolder}${path.sep}`;
		return normalizedTarget === normalizedFolder || normalizedTarget.startsWith(prefix);
	});
}

export function validateWorkspaceFileUri(
	uri: vscode.Uri,
	workspaceFolders: readonly vscode.WorkspaceFolder[] | undefined = vscode.workspace.workspaceFolders,
): string | undefined {
	if (uri.scheme !== 'file') {
		return 'BATATS can only modify saved local workspace files.';
	}
	const folders = (workspaceFolders ?? []).map((folder) => folder.uri.fsPath);
	if (!isPathInsideWorkspace(uri.fsPath, folders)) {
		return 'Target file is outside the open workspace folders and cannot be modified.';
	}
	return undefined;
}

export function rangeForFinding(document: vscode.TextDocument, finding: Pick<SemgrepFinding, 'start' | 'end'>): vscode.Range {
	const lastLine = Math.max(0, document.lineCount - 1);
	const startLine = Math.min(Math.max(0, finding.start.line - 1), lastLine);
	const endLine = Math.min(Math.max(startLine, finding.end.line - 1), lastLine);
	const startColumn = Math.min(Math.max(0, finding.start.column - 1), document.lineAt(startLine).text.length);
	const endColumn = Math.min(Math.max(0, finding.end.column - 1), document.lineAt(endLine).text.length);
	return new vscode.Range(
		new vscode.Position(startLine, startColumn),
		new vscode.Position(endLine, endLine === startLine ? Math.max(startColumn, endColumn) : endColumn),
	);
}

export function buildProposedDocumentText(document: vscode.TextDocument, range: vscode.Range, replacement: string): string {
	const text = document.getText();
	const startOffset = document.offsetAt(range.start);
	const endOffset = document.offsetAt(range.end);
	return `${text.slice(0, startOffset)}${replacement}${text.slice(endOffset)}`;
}

export class FixPreviewContentProvider implements vscode.TextDocumentContentProvider, vscode.Disposable {
	private readonly contents = new Map<string, string>();
	private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
	readonly onDidChange = this.emitter.event;

	createPreviewUri(originalUri: vscode.Uri, suffix = Date.now().toString()): vscode.Uri {
		return vscode.Uri.from({
			scheme: FIX_PREVIEW_SCHEME,
			path: originalUri.path,
			query: `preview=${encodeURIComponent(suffix)}`,
		});
	}

	setContent(uri: vscode.Uri, content: string): void {
		this.contents.set(uri.toString(), content);
		this.emitter.fire(uri);
	}

	deleteContent(uri: vscode.Uri): void {
		this.contents.delete(uri.toString());
	}

	provideTextDocumentContent(uri: vscode.Uri): string {
		return this.contents.get(uri.toString()) ?? '';
	}

	dispose(): void {
		this.contents.clear();
		this.emitter.dispose();
	}
}


export async function validateProposedDocument(document: vscode.TextDocument, proposedDocument: string): Promise<FixValidationResult> {
	const configuration = vscode.workspace.getConfiguration('batats');
	return validateFixSource(document.languageId, document.fileName, proposedDocument, {
		pythonPath: configuration.get<string>('pythonPath', 'python'),
		javaPath: configuration.get<string>('javaPath', 'java'),
		gofmtPath: configuration.get<string>('gofmtPath', 'gofmt'),
		timeoutMs: configuration.get<number>('fixValidationTimeoutMs', 10_000),
	});
}

export interface FixApplicationReceipt {
	uri: vscode.Uri;
	originalText: string;
	appliedText: string;
	appliedVersion: number;
	language: string;
	validation: FixValidationResult;
}

async function replaceWholeDocument(document: vscode.TextDocument, content: string): Promise<void> {
	const edit = new vscode.WorkspaceEdit();
	edit.replace(document.uri, new vscode.Range(new vscode.Position(0, 0), document.positionAt(document.getText().length)), content);
	if (!(await vscode.workspace.applyEdit(edit))) {
		throw new Error('VS Code could not restore the complete document.');
	}
	if (!(await document.save())) {
		throw new Error('VS Code could not save the restored document.');
	}
}

export async function applyFixProposal(
	document: vscode.TextDocument,
	finding: Pick<StoredFinding, 'start' | 'end' | 'uri'>,
	proposal: FixProposal,
	expectedVersion: number,
	workspaceFolders: readonly vscode.WorkspaceFolder[] | undefined = vscode.workspace.workspaceFolders,
): Promise<FixApplicationReceipt> {
	const pathError = validateWorkspaceFileUri(document.uri, workspaceFolders);
	if (pathError) {
		throw new Error(pathError);
	}
	if (document.uri.toString() !== finding.uri.toString()) {
		throw new Error('The target document does not match the selected finding.');
	}
	if (document.version !== expectedVersion) {
		throw new Error('The file changed after the fix was generated. Generate a new proposal.');
	}
	const range = rangeForFinding(document, finding);
	if (document.getText(range) !== proposal.original) {
		throw new Error('The selected source no longer matches the fix proposal. Generate a new proposal.');
	}
	const originalText = document.getText();
	const proposedDocument = buildProposedDocumentText(document, range, proposal.replacement);
	const syntax = await validateProposedDocument(document, proposedDocument);
	if (!syntax.valid) {
		throw new Error('The proposed ' + syntax.language + ' patch failed validation with ' + syntax.validator + ': ' + (syntax.message ?? 'invalid syntax'));
	}
	// Re-check after the asynchronous parser run; the user may have edited the buffer meanwhile.
	if (document.version !== expectedVersion || document.getText(range) !== proposal.original) {
		throw new Error('The file changed during patch validation. No edit was applied; generate a new proposal.');
	}
	const edit = new vscode.WorkspaceEdit();
	edit.replace(document.uri, range, proposal.replacement);
	if (!(await vscode.workspace.applyEdit(edit))) {
		throw new Error('VS Code could not apply the approved fix.');
	}
	const appliedText = document.getText();
	const appliedVersion = document.version;
	if (appliedText !== proposedDocument) {
		throw new Error('The document changed while the approved patch was being applied. BATATS will not overwrite the newer content.');
	}
	try {
		if (!(await document.save())) { throw new Error('VS Code could not save the modified file.'); }
	} catch (error) {
		// Restore only when the buffer is still byte-for-byte the candidate BATATS applied.
		// A concurrent user edit must never be replaced with the stale original snapshot.
		if (document.version !== appliedVersion || document.getText() !== appliedText) {
			throw new Error('The fix could not be saved, and the document changed during the save attempt. BATATS refused automatic restoration to protect newer user edits. Review the current buffer and save or revert it manually.');
		}
		try {
			await replaceWholeDocument(document, originalText);
		} catch (rollbackError) {
			throw new Error('The fix could not be saved and automatic restoration also failed: ' + (rollbackError instanceof Error ? rollbackError.message : String(rollbackError)));
		}
		throw new Error('The fix could not be saved. BATATS restored the original document: ' + (error instanceof Error ? error.message : String(error)));
	}
	if (document.version !== appliedVersion || document.getText() !== appliedText) {
		throw new Error('The document changed while the patch was being saved. BATATS preserved the newer content; review the resulting buffer before continuing.');
	}
	return { uri: document.uri, originalText, appliedText, appliedVersion, language: syntax.language, validation: syntax };
}

/** Restores the original document only while the applied candidate is still unchanged. */
export async function rollbackFixProposal(
	document: vscode.TextDocument,
	receipt: FixApplicationReceipt,
	workspaceFolders: readonly vscode.WorkspaceFolder[] | undefined = vscode.workspace.workspaceFolders,
): Promise<void> {
	const pathError = validateWorkspaceFileUri(document.uri, workspaceFolders);
	if (pathError) { throw new Error(pathError); }
	if (document.uri.toString() !== receipt.uri.toString()) {
		throw new Error('Rollback refused because the open document does not match the applied fix.');
	}
	if (document.version !== receipt.appliedVersion || document.getText() !== receipt.appliedText) {
		throw new Error('Rollback refused because the document changed after the fix was applied. Preserve the newer edits and restore manually if needed.');
	}
	await replaceWholeDocument(document, receipt.originalText);
	if (document.getText() !== receipt.originalText) {
		throw new Error('Rollback finished without restoring the exact original document content.');
	}
}

export function findingFingerprint(
	finding: Pick<SemgrepFinding, 'ruleId' | 'message' | 'cwe' | 'start'> & { uri?: vscode.Uri; filePath?: string },
	includeFile = true,
): string {
	const file = includeFile
		? (finding.uri?.fsPath ?? finding.filePath ?? '').toLowerCase()
		: '';
	const message = finding.message.trim().replace(/\s+/g, ' ').toLowerCase();
	return [file, finding.ruleId, finding.cwe ?? '', message].join('|');
}

export function verifyPostFixFindings(
	targetFinding: Pick<SemgrepFinding, 'ruleId' | 'message' | 'cwe' | 'start'>,
	beforeFindings: readonly SemgrepFinding[],
	afterFindings: readonly SemgrepFinding[] | undefined,
	scanError?: string,
): VerificationResult {
	if (scanError || afterFindings === undefined) {
		return {
			status: 'scanner_error',
			targetRemoved: false,
			beforeCount: beforeFindings.length,
			afterCount: 0,
			remainingTargetFindings: [],
			newFindings: [],
			message: 'Verification could not complete because Semgrep failed' + (scanError ? ': ' + scanError : '.'),
		};
	}

	// Ignore line numbers so harmless edits above a finding do not change its identity.
	const targetFingerprint = findingFingerprint(targetFinding, false);
	const remainingTargetFindings = afterFindings.filter((item) => findingFingerprint(item, false) === targetFingerprint);
	const targetRemoved = remainingTargetFindings.length === 0;

	const beforeCounts = new Map<string, number>();
	for (const finding of beforeFindings) {
		const fingerprint = findingFingerprint(finding, false);
		beforeCounts.set(fingerprint, (beforeCounts.get(fingerprint) ?? 0) + 1);
	}

	const afterSeen = new Map<string, number>();
	const newFindings: SemgrepFinding[] = [];
	for (const finding of afterFindings) {
		const fingerprint = findingFingerprint(finding, false);
		const seen = (afterSeen.get(fingerprint) ?? 0) + 1;
		afterSeen.set(fingerprint, seen);
		if (seen > (beforeCounts.get(fingerprint) ?? 0)) {
			newFindings.push(finding);
		}
	}

	if (!targetRemoved) {
		return {
			status: 'remains',
			targetRemoved: false,
			beforeCount: beforeFindings.length,
			afterCount: afterFindings.length,
			remainingTargetFindings,
			newFindings,
			message: 'Target finding fingerprint still appears (' + remainingTargetFindings.length + ' matching occurrence(s)). Before: ' + beforeFindings.length + ', After: ' + afterFindings.length + '.',
		};
	}

	if (newFindings.length > 0) {
		return {
			status: 'new_findings',
			targetRemoved: true,
			beforeCount: beforeFindings.length,
			afterCount: afterFindings.length,
			remainingTargetFindings: [],
			newFindings,
			message: 'The target fingerprint is no longer detected, but ' + newFindings.length + ' new finding(s) appeared (' + newFindings.map((f) => f.ruleId).join(', ') + '). Before: ' + beforeFindings.length + ', After: ' + afterFindings.length + '.',
		};
	}

	return {
		status: 'resolved',
		targetRemoved: true,
		beforeCount: beforeFindings.length,
		afterCount: afterFindings.length,
		remainingTargetFindings: [],
		newFindings: [],
		message: 'The target finding fingerprint is no longer detected (Before: ' + beforeFindings.length + ', After: ' + afterFindings.length + '). Disappearing Semgrep findings only reflect the enabled rules and do not prove complete security.',
	};
}
