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
	diagnostic.code = finding.cwe ? { value: finding.cwe, target: vscode.Uri.parse(`https://cwe.mitre.org/data/definitions/${finding.cwe.replace('CWE-', '')}.html`) } : finding.ruleId;
	return diagnostic;
}
