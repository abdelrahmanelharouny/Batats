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

export interface PackScanOutcome {
	packId: string;
	status: 'complete' | 'failed' | 'skipped';
	filesScanned: number;
	reason?: string;
	error?: string;
}

export interface ScanSummary {
	scope: 'file' | 'folder' | 'workspace';
	packId?: string;
	startedAt: string;
	completedAt?: string;
	filesScanned: number;
	error?: string;
	status: 'running' | 'complete' | 'failed' | 'cancelled';
	completedFiles?: number;
	currentTarget?: string;
	unified?: boolean;
	packResults?: PackScanOutcome[];
}

export class FindingsStore implements vscode.Disposable {
	private readonly byFile = new Map<string, StoredFinding[]>();
	private readonly emitter = new vscode.EventEmitter<void>();
	private generation = 0;
	private filter: { severity?: string; category?: string } = {};
	private _lastScan?: ScanSummary;
	private _recentScans: ScanSummary[] = [];
	private _lastDelta: FindingDelta = { added: 0, resolved: 0 };
	private changeSequence = 0;
	private readonly changed = new Map<string, { uri: vscode.Uri; revision: number }>();
	readonly onDidChange = this.emitter.event;

	get lastScan(): ScanSummary | undefined { return this._lastScan; }
	get recentScans(): readonly ScanSummary[] { return this._recentScans; }
	clearScanHistory(): void {
		this._lastScan = undefined;
		this._recentScans = [];
		this._lastDelta = { added: 0, resolved: 0 };
		this.emitter.fire();
	}

	recordUnifiedScan(startedAt: string, packResults: readonly PackScanOutcome[]): void {
		const results = packResults.map((result) => ({ ...result }));
		const failed = results.filter((result) => result.status === 'failed');
		const completed = results.filter((result) => result.status === 'complete');
		const status: ScanSummary['status'] = failed.length > 0 || completed.length === 0 ? 'failed' : 'complete';
		this._lastScan = {
			scope: 'workspace',
			startedAt,
			completedAt: new Date().toISOString(),
			filesScanned: results.reduce((total, result) => total + Math.max(0, result.filesScanned), 0),
			status,
			unified: true,
			packResults: results,
			...(failed.length ? { error: failed.map((item) => item.packId + ': ' + (item.error ?? 'scan failed')).join('; ') } : {}),
		};
		this._recentScans = [this._lastScan, ...this._recentScans].slice(0, 5);
		this.emitter.fire();
	}
	get lastDelta(): Readonly<FindingDelta> { return this._lastDelta; }
	setLastDelta(delta: FindingDelta): void { this._lastDelta = { ...delta }; this.emitter.fire(); }
	changedFiles(): vscode.Uri[] { return [...this.changed.values()].map((item) => item.uri); }
	changedSnapshot(): Array<{ uri: vscode.Uri; revision: number }> {
		return [...this.changed.values()].map((item) => ({ ...item }));
	}
	changeRevision(uri: vscode.Uri): number | undefined {
		return this.changed.get(uri.toString())?.revision;
	}
	knownFileUris(): vscode.Uri[] { return [...this.byFile.keys()].map((key) => vscode.Uri.parse(key)); }
	markChanged(uri: vscode.Uri): void {
		this.changed.set(uri.toString(), { uri, revision: ++this.changeSequence });
		this.emitter.fire();
	}
	clearChanged(uri: vscode.Uri, expectedRevision?: number): void {
		const current = this.changed.get(uri.toString());
		if (!current || (expectedRevision !== undefined && current.revision !== expectedRevision)) { return; }
		if (this.changed.delete(uri.toString())) { this.emitter.fire(); }
	}
	hasFile(uri: vscode.Uri): boolean { return this.byFile.has(uri.toString()); }

	beginScan(scope: 'file' | 'folder' | 'workspace', filesScanned: number, packId?: string): number {
		this._lastScan = { scope, ...(packId ? { packId } : {}), startedAt: new Date().toISOString(), filesScanned, completedFiles: 0, status: 'running' };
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
		return this.replacePackFile('python-sast', uri, findings, token);
	}

	replacePackFile(packId: string, uri: vscode.Uri, findings: SemgrepFinding[], token?: number): boolean {
		if (token !== undefined && token !== this.generation) { return false; }
		const previous = this.rawAll();
		const key = uri.toString();
		const preserved = (this.byFile.get(key) ?? []).filter((finding) => finding.packId !== packId);
		const next = findings.map((finding) => ({ ...finding, uri, packId, id: this.idFor(uri, finding) }));
		this.byFile.set(key, [...preserved, ...next]);
		this._lastDelta = this.compare(previous, this.rawAll());
		// Updating one scanner pack does not mean every enabled pack re-scanned this file.
		this.emitter.fire();
		return true;
	}

	replaceWorkspace(
		entries: Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>,
		token: number,
		replaceAll = true,
		scopeRoot?: vscode.Uri,
	): boolean {
		return this.replacePackResults('python-sast', entries, token, replaceAll, scopeRoot);
	}

	/**
	 * Replaces one scanner pack without deleting findings produced by other packs.
	 * A full run replaces that pack across the workspace; a scoped run only replaces it below scopeRoot.
	 */
	replacePackResults(
		packId: string,
		entries: Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>,
		token: number,
		replaceAll = true,
		scopeRoot?: vscode.Uri,
	): boolean {
		return this.replacePackResultsBatch([{ packId, entries, replaceAll, scopeRoot }], token);
	}

	/**
	 * Commits several scanner packs as one FindingsStore transaction and emits one change event.
	 * Staging belongs to the caller: no pack is changed unless every scan has already succeeded.
	 */
	replacePackResultsBatch(
		replacements: readonly {
			packId: string;
			entries: Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>;
			replaceAll?: boolean;
			scopeRoot?: vscode.Uri;
		}[],
		token: number,
	): boolean {
		if (token !== this.generation) { return false; }
		if (replacements.length === 0) { return true; }
		const packIds = replacements.map((replacement) => replacement.packId);
		if (new Set(packIds).size !== packIds.length) {
			throw new Error('A FindingsStore batch cannot replace the same security pack more than once.');
		}

		const previous = this.rawAll();
		let nextByFile = new Map<string, StoredFinding[]>(
			[...this.byFile].map(([key, findings]) => [key, [...findings]]),
		);

		for (const replacement of replacements) {
			const { packId, entries } = replacement;
			const replaceAll = replacement.replaceAll ?? true;
			const root = replacement.scopeRoot ? path.resolve(replacement.scopeRoot.fsPath) : undefined;
			const next = new Map<string, StoredFinding[]>();

			for (const [key, existing] of nextByFile) {
				const uri = vscode.Uri.parse(key);
				const relative = root ? path.relative(root, path.resolve(uri.fsPath)) : '';
				const withinScope = !root || !(relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative));
				const preservePack = replacement.scopeRoot ? !withinScope : !replaceAll;
				const preserved = existing.filter((finding) => finding.packId !== packId || preservePack);
				if (preserved.length > 0) { next.set(key, preserved); }
			}

			for (const [key, entry] of entries) {
				const preserved = next.get(key) ?? [];
				const nextPackFindings = entry.findings.map((finding) => ({
					...finding,
					uri: entry.uri,
					packId,
					id: this.idFor(entry.uri, finding),
				}));
				const combined = [...preserved, ...nextPackFindings];
				if (combined.length > 0 || entry.findings.length === 0) { next.set(key, combined); }
			}
			nextByFile = next;
		}

		this._lastDelta = this.compare(previous, [...nextByFile.values()].flat());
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
		const changed = this.changed.delete(uri.toString());
		const removed = this.byFile.delete(uri.toString());
		if (changed || removed) { this.emitter.fire(); }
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
