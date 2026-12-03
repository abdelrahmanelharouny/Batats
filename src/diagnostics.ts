import * as vscode from 'vscode';
import { SemgrepFinding } from './scanner/semgrepScanner';

export function findingToDiagnostic(document: vscode.TextDocument, finding: SemgrepFinding): vscode.Diagnostic {
	const lastLine = Math.max(0, document.lineCount - 1);
	const startLine = Math.min(Math.max(0, finding.start.line - 1), lastLine);
	const endLine = Math.min(Math.max(startLine, finding.end.line - 1), lastLine);
	const startCharacter = Math.min(Math.max(0, finding.start.column - 1), document.lineAt(startLine).text.length);
	const endCharacter = Math.min(Math.max(startLine === endLine ? startCharacter : 0, finding.end.column - 1), document.lineAt(endLine).text.length);
	const severity = finding.severity === 'ERROR' ? vscode.DiagnosticSeverity.Error : finding.severity === 'WARNING' ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
	const diagnostic = new vscode.Diagnostic(new vscode.Range(new vscode.Position(startLine, startCharacter), new vscode.Position(endLine, endCharacter)), `[${finding.ruleId}] ${finding.message}`, severity);
	diagnostic.source = 'BATATS';
	if (finding.dataflow) {
		const traceItems = [
			...(finding.dataflow.source ? [{ ...finding.dataflow.source, label: 'Taint source' }] : []),
			...finding.dataflow.intermediate.map((item) => ({ ...item, label: 'Intermediate dataflow step' })),
			...(finding.dataflow.sink ? [{ ...finding.dataflow.sink, label: 'Taint sink' }] : []),
		];
		diagnostic.relatedInformation = traceItems.map((item) => {
			const line = Math.min(Math.max(0, item.line - 1), lastLine);
			const column = Math.min(Math.max(0, item.column - 1), document.lineAt(line).text.length);
			const position = new vscode.Position(line, column);
			return new vscode.DiagnosticRelatedInformation(new vscode.Location(document.uri, position), item.label);
		});
	}

	diagnostic.code = finding.cwe ? { value: finding.cwe, target: vscode.Uri.parse(`https://cwe.mitre.org/data/definitions/${finding.cwe.replace('CWE-', '')}.html`) } : finding.ruleId;
	return diagnostic;
}
