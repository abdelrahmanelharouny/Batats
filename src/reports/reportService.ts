import * as vscode from 'vscode';
import { FindingsStore } from '../findings/findingsStore';

export function createReport(store: FindingsStore, scope: string): { json: string; markdown: string } {
	// Reports intentionally ignore interactive Explorer filters so exported results are complete.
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
	const findingLines = findings.length
		? findings.map((finding) => '- **' + finding.severity + '** ' + finding.ruleId
			+ (finding.cwe ? ' (' + finding.cwe + ')' : '')
			+ ' — ' + finding.file + ':' + finding.line + ' — ' + finding.message)
		: ['No findings are currently recorded.'];
	const markdown = [
		'# BATATS Security Report',
		'',
		'Generated: ' + report.generatedAt,
		'',
		'Scope: ' + scope,
		'',
		'## Findings',
		'',
		'- Errors: ' + counts.ERROR,
		'- Warnings: ' + counts.WARNING,
		'- Information: ' + counts.INFO,
		'- New since baseline: ' + store.lastDelta.added,
		'- Resolved since baseline: ' + store.lastDelta.resolved,
		'',
		...findingLines,
		'',
		'## Limitations',
		'',
		report.limitations,
		'',
	].join('\n');
	return { json: JSON.stringify(report, null, 2), markdown };
}

export async function exportReport(store: FindingsStore): Promise<void> {
	const format = await vscode.window.showQuickPick(['JSON', 'Markdown'], { placeHolder: 'Select report format' }); if (!format) { return; }
	const uri = await vscode.window.showSaveDialog({ filters: format === 'JSON' ? { JSON: ['json'] } : { Markdown: ['md'] }, saveLabel: 'Export BATATS Report' }); if (!uri) { return; }
	const report = createReport(store, vscode.workspace.workspaceFolders?.map((folder) => folder.name).join(', ') ?? 'No workspace');
	await vscode.workspace.fs.writeFile(uri, Buffer.from(format === 'JSON' ? report.json : report.markdown, 'utf8'));
	void vscode.window.showInformationMessage(`BATATS: Exported ${format} report.`);
}
