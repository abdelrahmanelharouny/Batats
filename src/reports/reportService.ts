import * as vscode from 'vscode';
import { FindingsStore } from '../findings/findingsStore';
import { createSarifLog } from './sarifService';

export function createReport(store: FindingsStore, scope: string): { json: string; markdown: string } {
	const findings = store.rawAll().map((finding) => ({
		ruleId: finding.ruleId,
		severity: finding.severity,
		category: finding.category,
		cwe: finding.cwe,
		confidence: finding.confidence,
		file: finding.uri.fsPath,
		line: finding.start.line,
		message: finding.message,
	}));
	const counts = { ERROR: 0, WARNING: 0, INFO: 0 };
	for (const finding of findings) { counts[finding.severity]++; }
	const report = {
		batatsVersion: '1.0.0',
		generatedAt: new Date().toISOString(),
		scope,
		lastScan: store.lastScan,
		recentScans: store.recentScans,
		baselineDelta: store.lastDelta,
		counts,
		findings,
		limitations: 'Findings are produced by the enabled local Semgrep rules and do not prove the absence of vulnerabilities. Suppressed findings remain included and must be reviewed separately.',
	};
	const markdown = '# BATATS Security Report\n\n'
		+ 'Generated: ' + report.generatedAt + '\n\n'
		+ 'Scope: ' + scope + '\n\n'
		+ '## Findings\n\n'
		+ '- Errors: ' + counts.ERROR + '\n'
		+ '- Warnings: ' + counts.WARNING + '\n'
		+ '- Information: ' + counts.INFO + '\n'
		+ '- New since baseline: ' + store.lastDelta.added + '\n'
		+ '- Resolved since baseline: ' + store.lastDelta.resolved + '\n\n'
		+ (findings.length
			? findings.map((finding) => '- **' + finding.severity + '** ' + finding.ruleId
				+ (finding.cwe ? ' (' + finding.cwe + ')' : '')
				+ ' — ' + finding.file + ':' + finding.line + ' — ' + finding.message).join('\n')
			: 'No findings are currently recorded.')
		+ '\n\n## Limitations\n\n' + report.limitations + '\n';
	return { json: JSON.stringify(report, null, 2), markdown };
}

export async function exportReport(store: FindingsStore): Promise<void> {
	const formats = ['JSON', 'Markdown', 'SARIF 2.1.0'] as const;
	const format = await vscode.window.showQuickPick([...formats], { placeHolder: 'Select report format' });
	if (!format) { return; }

	const isJson = format === 'JSON';
	const isMarkdown = format === 'Markdown';
	const uri = await vscode.window.showSaveDialog({
		filters: isJson ? { JSON: ['json'] } : isMarkdown ? { Markdown: ['md'] } : { SARIF: ['sarif'] },
		saveLabel: 'Export BATATS Report',
	});
	if (!uri) { return; }

	const folders = vscode.workspace.workspaceFolders ?? [];
	const report = createReport(store, folders.map((folder) => folder.name).join(', ') || 'No workspace');
	let content: string;
	if (format === 'JSON') {
		content = report.json;
	} else if (format === 'Markdown') {
		content = report.markdown;
	} else {
		content = JSON.stringify(createSarifLog(store.rawAll(), folders, store.lastScan), null, 2);
	}
	await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
	void vscode.window.showInformationMessage('BATATS: Exported ' + format + ' report.');
}
