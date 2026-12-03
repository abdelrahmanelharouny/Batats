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
		const baselineMap = new Map(this.snapshot.findings.map((finding) => [finding.fingerprint, finding]));
		const currentMap = new Map(current.map((finding) => [finding.fingerprint, finding]));
		const added = current.filter((finding) => !baselineMap.has(finding.fingerprint));
		const resolved = this.snapshot.findings.filter((finding) => !currentMap.has(finding.fingerprint));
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
