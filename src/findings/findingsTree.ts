import * as path from 'path';
import * as vscode from 'vscode';
import { FindingsStore, StoredFinding } from './findingsStore';
import { canGenerateSecureFix } from '../fixes/languageAdapters';

type Node = GroupNode | FileNode | FindingNode;
class GroupNode { constructor(readonly severity: 'ERROR' | 'WARNING' | 'INFO', readonly findings: StoredFinding[]) {} }
class FileNode { constructor(readonly severity: string, readonly uri: vscode.Uri, readonly findings: StoredFinding[]) {} }
export class FindingNode extends vscode.TreeItem {
	constructor(readonly finding: StoredFinding) {
		super(`${finding.ruleId}${finding.cwe ? ` (${finding.cwe})` : ''}`, vscode.TreeItemCollapsibleState.None);
		this.id = finding.id;
		this.contextValue = canGenerateSecureFix('', finding.uri.fsPath, finding.packId, finding.sensitive)
			? 'batatsFindingFixable' : 'batatsFinding';
		this.description = `${path.basename(finding.uri.fsPath)}:${finding.start.line} · ${(finding.analysisMode ?? (finding.dataflow ? 'taint' : 'pattern')).toUpperCase()} · ${finding.confidence ?? 'UNKNOWN'}`;
		this.tooltip = `${finding.message}\nRule: ${finding.ruleId}${finding.cwe ? `\n${finding.cwe}` : ''}${finding.confidence ? `\nConfidence: ${finding.confidence}` : ''}${finding.dataflow?.source && finding.dataflow?.sink ? `\nDataflow: source line ${finding.dataflow.source.line} → sink line ${finding.dataflow.sink.line} (${finding.dataflow.intermediate.length} intermediate step(s))` : `\nAnalysis: ${finding.analysisMode ?? 'pattern'}`}`;
		this.command = { command: 'batats.openFinding', title: 'Open Finding', arguments: [this] };
		this.iconPath = new vscode.ThemeIcon(finding.severity === 'ERROR' ? 'error' : finding.severity === 'WARNING' ? 'warning' : 'info');
	}
}

export class FindingsTreeProvider implements vscode.TreeDataProvider<Node>, vscode.Disposable {
	private readonly emitter = new vscode.EventEmitter<Node | undefined>();
	readonly onDidChangeTreeData = this.emitter.event;
	constructor(private readonly store: FindingsStore) { store.onDidChange(() => this.refresh()); }
	refresh(): void { this.emitter.fire(undefined); }
	getTreeItem(node: Node): vscode.TreeItem {
		if (node instanceof FindingNode) { return node; }
		if (node instanceof GroupNode) { const item = new vscode.TreeItem(node.severity, vscode.TreeItemCollapsibleState.Expanded); item.id = `severity:${node.severity}`; item.description = String(node.findings.length); item.iconPath = new vscode.ThemeIcon(node.severity === 'ERROR' ? 'error' : node.severity === 'WARNING' ? 'warning' : 'info'); return item; }
		const item = new vscode.TreeItem(path.basename(node.uri.fsPath), vscode.TreeItemCollapsibleState.Expanded); item.id = `file:${node.severity}:${node.uri.toString()}`; item.description = String(node.findings.length); item.resourceUri = node.uri; return item;
	}
	getChildren(node?: Node): Node[] {
		const findings = this.store.all();
		if (!node) { return (['ERROR', 'WARNING', 'INFO'] as const).map((severity) => new GroupNode(severity, findings.filter((f) => f.severity === severity))).filter((group) => group.findings.length > 0); }
		if (node instanceof GroupNode) { const byFile = new Map<string, StoredFinding[]>(); for (const finding of node.findings) { const current = byFile.get(finding.uri.toString()) ?? []; current.push(finding); byFile.set(finding.uri.toString(), current); } return [...byFile.values()].map((items) => new FileNode(node.severity, items[0].uri, items)); }
		if (node instanceof FileNode) { return node.findings.map((finding) => new FindingNode(finding)); }
		return [];
	}
	dispose(): void { this.emitter.dispose(); }
}
