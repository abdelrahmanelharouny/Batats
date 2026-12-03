import * as vscode from 'vscode';
import { findingFingerprint } from '../findings/findingIdentity';
import { StoredFinding } from '../findings/findingsStore';

export interface BaselineFindingRecord {
	fingerprint: string;
	ruleId: string;
	packId: string;
	severity: string;
	cwe?: string;
	file: string;
	line: number;
	message: string;
}

export interface SecurityBaselineSnapshot {
	version: 1;
	createdAt: string;
	workspaceFolders: string[];
	findings: BaselineFindingRecord[];
}

export interface BaselineComparison {
	hasBaseline: boolean;
	baselineCreatedAt?: string;
	added: BaselineFindingRecord[];
	resolved: BaselineFindingRecord[];
	unchanged: number;
}

const BASELINE_KEY = 'batats.securityBaseline.v1';

export class SecurityBaselineStore {
	private snapshot?: SecurityBaselineSnapshot;

	constructor(private readonly state: vscode.Memento) {
		const saved = state.get<unknown>(BASELINE_KEY);
		if (saved && typeof saved === 'object') {
			const item = saved as Partial<SecurityBaselineSnapshot>;
			if (item.version === 1 && typeof item.createdAt === 'string' && Array.isArray(item.findings)) {
				this.snapshot = item as SecurityBaselineSnapshot;
			}
		}
	}

	get current(): SecurityBaselineSnapshot | undefined {
		return this.snapshot;
	}

	async save(
		findings: readonly StoredFinding[],
		workspaceFolders: readonly vscode.WorkspaceFolder[],
	): Promise<SecurityBaselineSnapshot> {
		const snapshot: SecurityBaselineSnapshot = {
			version: 1,
			createdAt: new Date().toISOString(),
			workspaceFolders: workspaceFolders.map((folder) => folder.uri.toString()),
			findings: findings.map((finding): BaselineFindingRecord => ({
				fingerprint: findingFingerprint(finding),
				ruleId: finding.ruleId,
				packId: finding.packId ?? 'python-sast',
				severity: finding.severity,
				cwe: finding.cwe,
				file: finding.uri.fsPath,
				line: finding.start.line,
				message: finding.message,
			})),
		};
		await this.state.update(BASELINE_KEY, snapshot);
		this.snapshot = snapshot;
		return snapshot;
	}

	compare(findings: readonly StoredFinding[]): BaselineComparison {
		if (!this.snapshot) {
			return { hasBaseline: false, added: [], resolved: [], unchanged: 0 };
		}
		const current = findings.map((finding): BaselineFindingRecord => ({
			fingerprint: findingFingerprint(finding),
			ruleId: finding.ruleId,
			packId: finding.packId ?? 'python-sast',
			severity: finding.severity,
			cwe: finding.cwe,
			file: finding.uri.fsPath,
			line: finding.start.line,
			message: finding.message,
		}));
		const baselineCounts = new Map<string, number>();
		const currentCounts = new Map<string, number>();
		for (const finding of this.snapshot.findings) {
			baselineCounts.set(finding.fingerprint, (baselineCounts.get(finding.fingerprint) ?? 0) + 1);
		}
		for (const finding of current) {
			currentCounts.set(finding.fingerprint, (currentCounts.get(finding.fingerprint) ?? 0) + 1);
		}
		const seenCurrent = new Map<string, number>();
		const added = current.filter((finding) => {
			const count = (seenCurrent.get(finding.fingerprint) ?? 0) + 1;
			seenCurrent.set(finding.fingerprint, count);
			return count > (baselineCounts.get(finding.fingerprint) ?? 0);
		});
		const seenBaseline = new Map<string, number>();
		const resolved = this.snapshot.findings.filter((finding) => {
			const count = (seenBaseline.get(finding.fingerprint) ?? 0) + 1;
			seenBaseline.set(finding.fingerprint, count);
			return count > (currentCounts.get(finding.fingerprint) ?? 0);
		});
		return {
			hasBaseline: true,
			baselineCreatedAt: this.snapshot.createdAt,
			added,
			resolved,
			unchanged: current.length - added.length,
		};
	}

	async clear(): Promise<void> {
		await this.state.update(BASELINE_KEY, undefined);
		this.snapshot = undefined;
	}
}
