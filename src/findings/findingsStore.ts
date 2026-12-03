import * as path from 'path';
import * as vscode from 'vscode';
import { findingFingerprint } from './findingIdentity';
import { SemgrepFinding } from '../scanner/semgrepScanner';

export interface StoredFinding extends SemgrepFinding {
	uri: vscode.Uri;
	id: string;
}

export interface FindingDelta {
	added: number;
	resolved: number;
}

export interface ScanSummary {
	scope: 'file' | 'folder' | 'workspace';
	startedAt: string;
	completedAt?: string;
	filesScanned: number;
	error?: string;
	status: 'running' | 'complete' | 'failed' | 'cancelled';
	completedFiles?: number;
	currentTarget?: string;
}

export class FindingsStore implements vscode.Disposable {
	private readonly byFile = new Map<string, StoredFinding[]>();
	private readonly emitter = new vscode.EventEmitter<void>();
	private generation = 0;
	private filter: { severity?: string; category?: string } = {};
	private _lastScan?: ScanSummary;
	private _recentScans: ScanSummary[] = [];
	private _lastDelta: FindingDelta = { added: 0, resolved: 0 };
	private readonly changed = new Map<string, vscode.Uri>();
	readonly onDidChange = this.emitter.event;

	get lastScan(): ScanSummary | undefined { return this._lastScan; }
	get recentScans(): readonly ScanSummary[] { return this._recentScans; }
	get lastDelta(): Readonly<FindingDelta> { return this._lastDelta; }
	setLastDelta(delta: FindingDelta): void { this._lastDelta = { ...delta }; this.emitter.fire(); }
	changedFiles(): vscode.Uri[] { return [...this.changed.values()]; }
	knownFileUris(): vscode.Uri[] { return [...this.byFile.keys()].map((key) => vscode.Uri.parse(key)); }
	markChanged(uri: vscode.Uri): void { this.changed.set(uri.toString(), uri); this.emitter.fire(); }
	clearChanged(uri: vscode.Uri): void { if (this.changed.delete(uri.toString())) { this.emitter.fire(); } }
	hasFile(uri: vscode.Uri): boolean { return this.byFile.has(uri.toString()); }

	beginScan(scope: 'file' | 'folder' | 'workspace', filesScanned: number): number {
		this._lastScan = { scope, startedAt: new Date().toISOString(), filesScanned, completedFiles: 0, status: 'running' };
		this._recentScans = [this._lastScan, ...this._recentScans].slice(0, 5);
		this.emitter.fire();
		return ++this.generation;
	}

	completeScan(token: number, summary: Partial<ScanSummary> = {}): boolean {
		if (token !== this.generation || !this._lastScan) { return false; }
		const error = summary.error;
		const status: ScanSummary['status'] = !error
			? 'complete'
			: /cancel/i.test(error) ? 'cancelled' : 'failed';
		this._lastScan = { ...this._lastScan, ...summary, status, completedAt: new Date().toISOString() };
		this._recentScans[0] = this._lastScan;
		this.emitter.fire();
		return true;
	}

	replaceFile(uri: vscode.Uri, findings: SemgrepFinding[], token?: number): boolean {
		if (token !== undefined && token !== this.generation) { return false; }
		const previous = this.byFile.get(uri.toString()) ?? [];
		const next = findings.map((finding) => ({ ...finding, uri, id: this.idFor(uri, finding) }));
		this._lastDelta = this.compare(previous, next);
		this.byFile.set(uri.toString(), next);
		this.changed.delete(uri.toString());
		this.emitter.fire();
		return true;
	}

	replaceWorkspace(
		entries: Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>,
		token: number,
		replaceAll = true,
		scopeRoot?: vscode.Uri,
	): boolean {
		if (token !== this.generation) { return false; }
		const previous = this.rawAll();
		const nextByFile = new Map<string, StoredFinding[]>(replaceAll ? [] : this.byFile);
		if (!replaceAll && scopeRoot) {
			const root = path.resolve(scopeRoot.fsPath);
			for (const key of this.byFile.keys()) {
				const filePath = vscode.Uri.parse(key).fsPath;
				const relative = path.relative(root, path.resolve(filePath));
				const outside = relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative);
				if (!outside) {
					nextByFile.delete(key);
					this.changed.delete(key);
				}
			}
		}
		for (const { uri, findings } of entries.values()) {
			nextByFile.set(uri.toString(), findings.map((finding) => ({ ...finding, uri, id: this.idFor(uri, finding) })));
			this.changed.delete(uri.toString());
		}
		const next = [...nextByFile.values()].flat();
		this._lastDelta = this.compare(previous, next);
		this.byFile.clear();
		for (const [key, findings] of nextByFile) { this.byFile.set(key, findings); }
		this.emitter.fire();
		return true;
	}

	clearFile(uri: vscode.Uri): void {
		this.changed.delete(uri.toString());
		this.byFile.delete(uri.toString());
		this.emitter.fire();
	}
	clear(): void {
		this.byFile.clear();
		this.changed.clear();
		this._lastDelta = { added: 0, resolved: 0 };
		this.emitter.fire();
	}
	updateScanProgress(token: number, completedFiles: number, currentTarget?: string): void {
		if (token !== this.generation || !this._lastScan || this._lastScan.status !== 'running') { return; }
		this._lastScan = { ...this._lastScan, completedFiles: Math.max(0, completedFiles), ...(currentTarget ? { currentTarget } : {}) };
		this._recentScans[0] = this._lastScan;
		this.emitter.fire();
	}

	removeMissingFile(uri: vscode.Uri): void {
		this.changed.delete(uri.toString());
		if (this.byFile.delete(uri.toString())) { this.emitter.fire(); }
	}
	setFilter(filter: { severity?: string; category?: string }): void { this.filter = filter; this.emitter.fire(); }
	clearFilter(): void { this.filter = {}; this.emitter.fire(); }

	/** Findings before the active tree filters are applied. */
	rawAll(): StoredFinding[] { return [...this.byFile.values()].flat(); }

	all(): StoredFinding[] {
		return this.rawAll().filter((finding) =>
			(!this.filter.severity || finding.severity === this.filter.severity)
			&& (!this.filter.category || finding.category === this.filter.category),
		);
	}

	forFile(uri: vscode.Uri): StoredFinding[] {
		return [...(this.byFile.get(uri.toString()) ?? [])];
	}

	counts(): Record<'ERROR' | 'WARNING' | 'INFO', number> {
		const counts = { ERROR: 0, WARNING: 0, INFO: 0 };
		for (const finding of this.all()) { counts[finding.severity]++; }
		return counts;
	}

	private compare(before: readonly StoredFinding[], after: readonly StoredFinding[]): FindingDelta {
		const count = (items: readonly StoredFinding[]) => {
			const values = new Map<string, number>();
			for (const item of items) {
				const fingerprint = findingFingerprint(item);
				values.set(fingerprint, (values.get(fingerprint) ?? 0) + 1);
			}
			return values;
		};
		const oldCounts = count(before);
		const newCounts = count(after);
		let added = 0;
		let resolved = 0;
		for (const [fingerprint, amount] of newCounts) {
			added += Math.max(0, amount - (oldCounts.get(fingerprint) ?? 0));
		}
		for (const [fingerprint, amount] of oldCounts) {
			resolved += Math.max(0, amount - (newCounts.get(fingerprint) ?? 0));
		}
		return { added, resolved };
	}

	private idFor(uri: vscode.Uri, finding: SemgrepFinding): string {
		return uri.toString() + '|' + finding.ruleId + '|' + finding.start.line + '|' + finding.start.column;
	}

	dispose(): void {
		this.emitter.dispose();
		this.byFile.clear();
	}
}
