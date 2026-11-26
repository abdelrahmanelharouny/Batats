import * as path from 'path';
import * as vscode from 'vscode';
import { FixProposal } from '../ai/aiService';
import { StoredFinding } from '../findings/findingsStore';
import { SemgrepFinding } from '../scanner/semgrepScanner';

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
	return new vscode.Range(
		new vscode.Position(startLine, 0),
		new vscode.Position(endLine, document.lineAt(endLine).text.length),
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

export async function applyFixProposal(
	document: vscode.TextDocument,
	finding: Pick<StoredFinding, 'start' | 'end' | 'uri'>,
	proposal: FixProposal,
	expectedVersion: number,
	workspaceFolders: readonly vscode.WorkspaceFolder[] | undefined = vscode.workspace.workspaceFolders,
): Promise<void> {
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
	const edit = new vscode.WorkspaceEdit();
	edit.replace(document.uri, range, proposal.replacement);
	if (!(await vscode.workspace.applyEdit(edit))) {
		throw new Error('VS Code could not apply the approved fix.');
	}
	if (!(await document.save())) {
		throw new Error('VS Code could not save the modified file.');
	}
}

export function verifyPostFixFindings(
	targetFinding: Pick<SemgrepFinding, 'ruleId'>,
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
			message: `Verification could not complete because Semgrep failed${scanError ? `: ${scanError}` : '.'}`,
		};
	}

	const remainingTargetFindings = afterFindings.filter((item) => item.ruleId === targetFinding.ruleId);
	const targetRemoved = remainingTargetFindings.length === 0;

	const beforeRuleCounts = new Map<string, number>();
	for (const finding of beforeFindings) {
		beforeRuleCounts.set(finding.ruleId, (beforeRuleCounts.get(finding.ruleId) ?? 0) + 1);
	}

	const afterRuleSeen = new Map<string, number>();
	const newFindings: SemgrepFinding[] = [];
	for (const finding of afterFindings) {
		const seen = (afterRuleSeen.get(finding.ruleId) ?? 0) + 1;
		afterRuleSeen.set(finding.ruleId, seen);
		const priorCount = beforeRuleCounts.get(finding.ruleId) ?? 0;
		if (seen > priorCount) {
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
			message: `Target rule ${targetFinding.ruleId} is still detected (${remainingTargetFindings.length} match(es)). Before: ${beforeFindings.length}, After: ${afterFindings.length}.`,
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
			message: `Target rule ${targetFinding.ruleId} is no longer detected, but ${newFindings.length} new finding(s) appeared (${newFindings.map((f) => f.ruleId).join(', ')}). Before: ${beforeFindings.length}, After: ${afterFindings.length}.`,
		};
	}

	return {
		status: 'resolved',
		targetRemoved: true,
		beforeCount: beforeFindings.length,
		afterCount: afterFindings.length,
		remainingTargetFindings: [],
		newFindings: [],
		message: `Target rule ${targetFinding.ruleId} is no longer detected (Before: ${beforeFindings.length}, After: ${afterFindings.length}). Disappearing Semgrep findings only reflect the enabled Semgrep rules and do not prove complete security.`,
	};
}
