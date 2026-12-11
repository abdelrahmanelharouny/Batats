import * as vscode from 'vscode';
import { FindingsStore, StoredFinding } from '../findings/findingsStore';
import { canGenerateSecureFix } from '../fixes/languageAdapters';

function includesLine(finding: StoredFinding, range: vscode.Range): boolean {
	const start = Math.max(0, finding.start.line - 1);
	const end = Math.max(start, finding.end.line - 1);
	return start <= range.end.line && end >= range.start.line;
}

export class BatatsCodeActionProvider implements vscode.CodeActionProvider, vscode.Disposable {
	constructor(private readonly store: FindingsStore) {}

	provideCodeActions(
		document: vscode.TextDocument,
		range: vscode.Range,
		_context: vscode.CodeActionContext,
		_token: vscode.CancellationToken,
	): vscode.CodeAction[] {
		const findings = this.store.forFile(document.uri).filter((finding) => includesLine(finding, range));
		const actions: vscode.CodeAction[] = [];
		for (const finding of findings) {
			const args = [finding];
			const explain = new vscode.CodeAction('BATATS: Explain this security finding', vscode.CodeActionKind.QuickFix);
			explain.command = { command: 'batats.explainFinding', title: 'Explain Finding', arguments: args };
			actions.push(explain);

			if (canGenerateSecureFix(document.languageId, document.fileName, finding.packId, finding.sensitive)) {
				const fix = new vscode.CodeAction('BATATS: Suggest a secure fix (preview first)', vscode.CodeActionKind.QuickFix);
				fix.command = { command: 'batats.generateSecureFix', title: 'Suggest Secure Fix', arguments: args };
				actions.push(fix);
			}

			const details = new vscode.CodeAction('BATATS: Open finding details', vscode.CodeActionKind.QuickFix);
			details.command = { command: 'batats.showFindingDetails', title: 'Finding Details', arguments: args };
			actions.push(details);
		}
		return actions;
	}

	dispose(): void {}
}

export class BatatsCodeLensProvider implements vscode.CodeLensProvider, vscode.Disposable {
	private readonly emitter = new vscode.EventEmitter<void>();
	readonly onDidChangeCodeLenses = this.emitter.event;
	private readonly subscription: vscode.Disposable;

	constructor(private readonly store: FindingsStore) {
		this.subscription = store.onDidChange(() => this.emitter.fire());
	}

	provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
		return this.store.forFile(document.uri).flatMap((finding) => {
			const line = Math.max(0, Math.min(document.lineCount - 1, finding.start.line - 1));
			const range = new vscode.Range(line, 0, line, document.lineAt(line).text.length);
			const lenses = [
				new vscode.CodeLens(range, {
					title: '$(shield) BATATS: ' + finding.severity + ' · Explain',
					command: 'batats.explainFinding',
					arguments: [finding],
				}),
			];
			if (canGenerateSecureFix(document.languageId, document.fileName, finding.packId, finding.sensitive)) {
				lenses.push(new vscode.CodeLens(range, {
					title: 'Suggest Secure Fix',
					command: 'batats.generateSecureFix',
					arguments: [finding],
				}));
			}
			return lenses;
		});
	}

	dispose(): void {
		this.subscription.dispose();
		this.emitter.dispose();
	}
}
