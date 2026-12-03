import * as vscode from 'vscode';
import { SemgrepFinding } from '../scanner/semgrepScanner';

export interface StoredFinding extends SemgrepFinding {
	uri: vscode.Uri;
	id: string;
}

export interface ScanSummary {
	scope: 'file' | 'workspace';
	startedAt: string;
	completedAt?: string;
	filesScanned: number;
	error?: string;
}

export class FindingsStore implements vscode.Disposable {
	private readonly byFile = new Map<string, StoredFinding[]>();
	private readonly emitter = new vscode.EventEmitter<void>();
	private generation = 0;
	private filter: { severity?: string; category?: string } = {};
	private _lastScan?: ScanSummary;
	readonly onDidChange = this.emitter.event;

	get lastScan(): ScanSummary | undefined { return this._lastScan; }
	beginScan(scope: 'file' | 'workspace', filesScanned: number): number {
		this._lastScan = { scope, startedAt: new Date().toISOString(), filesScanned };
		return ++this.generation;
	}
	completeScan(token: number, summary: Partial<ScanSummary> = {}): boolean {
		if (token !== this.generation || !this._lastScan) { return false; }
		this._lastScan = { ...this._lastScan, ...summary, completedAt: new Date().toISOString() };
		this.emitter.fire();
		return true;
	}
	replaceFile(uri: vscode.Uri, findings: SemgrepFinding[], token?: number): boolean {
		if (token !== undefined && token !== this.generation) { return false; }
		this.byFile.set(uri.toString(), findings.map((finding) => ({ ...finding, uri, id: this.idFor(uri, finding) })));
		this.emitter.fire();
		return true;
	}
	replaceWorkspace(entries: Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>, token: number): boolean {
		if (token !== this.generation) { return false; }
		this.byFile.clear();
		for (const { uri, findings } of entries.values()) { this.byFile.set(uri.toString(), findings.map((finding) => ({ ...finding, uri, id: this.idFor(uri, finding) }))); }
		this.emitter.fire();
		return true;
	}
	clearFile(uri: vscode.Uri): void { this.byFile.delete(uri.toString()); this.emitter.fire(); }
	clear(): void { this.byFile.clear(); this.emitter.fire(); }
	removeMissingFile(uri: vscode.Uri): void { if (this.byFile.delete(uri.toString())) { this.emitter.fire(); } }
	setFilter(filter: { severity?: string; category?: string }): void { this.filter = filter; this.emitter.fire(); }
	clearFilter(): void { this.filter = {}; this.emitter.fire(); }
	all(): StoredFinding[] {
		return [...this.byFile.values()].flat().filter((finding) => (!this.filter.severity || finding.severity === this.filter.severity) && (!this.filter.category || finding.category === this.filter.category));
	}
	forFile(uri: vscode.Uri): StoredFinding[] {
		return [...(this.byFile.get(uri.toString()) ?? [])];
	}
	counts(): Record<'ERROR' | 'WARNING' | 'INFO', number> {
		const counts = { ERROR: 0, WARNING: 0, INFO: 0 };
		for (const finding of this.all()) { counts[finding.severity]++; }
		return counts;
	}
	private idFor(uri: vscode.Uri, finding: SemgrepFinding): string { return `${uri.toString()}|${finding.ruleId}|${finding.start.line}|${finding.start.column}`; }
	dispose(): void { this.emitter.dispose(); this.byFile.clear(); }
}
