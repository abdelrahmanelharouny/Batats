import * as vscode from 'vscode';
import { FindingsStore } from '../findings/findingsStore';

export function createReport(store: FindingsStore, scope: string): { json: string; markdown: string } {
	const findings = store.all().map((finding) => ({ ruleId: finding.ruleId, severity: finding.severity, category: finding.category, cwe: finding.cwe, confidence: finding.confidence, file: finding.uri.fsPath, line: finding.start.line, message: finding.message }));
	const counts = store.counts();
	const report = { batatsVersion: '1.0.0', generatedAt: new Date().toISOString(), scope, lastScan: store.lastScan, counts, findings, limitations: 'Findings are produced by the enabled local Semgrep rules and do not prove the absence of vulnerabilities.' };
	const markdown = `# BATATS Security Report\n\nGenerated: ${report.generatedAt}\n\nScope: ${scope}\n\n## Findings\n\n- Errors: ${counts.ERROR}\n- Warnings: ${counts.WARNING}\n- Information: ${counts.INFO}\n\n${findings.length ? findings.map((f) => `- **${f.severity}** ${f.ruleId}${f.cwe ? ` (${f.cwe})` : ''} — ${f.file}:${f.line} — ${f.message}`).join('\n') : 'No findings are currently recorded.'}\n\n## Limitations\n\n${report.limitations}\n`;
	return { json: JSON.stringify(report, null, 2), markdown };
}

export async function exportReport(store: FindingsStore): Promise<void> {
	const format = await vscode.window.showQuickPick(['JSON', 'Markdown'], { placeHolder: 'Select report format' }); if (!format) { return; }
	const uri = await vscode.window.showSaveDialog({ filters: format === 'JSON' ? { JSON: ['json'] } : { Markdown: ['md'] }, saveLabel: 'Export BATATS Report' }); if (!uri) { return; }
	const report = createReport(store, vscode.workspace.workspaceFolders?.map((folder) => folder.name).join(', ') ?? 'No workspace');
	await vscode.workspace.fs.writeFile(uri, Buffer.from(format === 'JSON' ? report.json : report.markdown, 'utf8'));
	void vscode.window.showInformationMessage(`BATATS: Exported ${format} report.`);
}
