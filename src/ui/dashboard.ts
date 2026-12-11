import { randomBytes } from 'crypto';
import * as vscode from 'vscode';
import { StoredFinding, FindingsStore, PackScanOutcome } from '../findings/findingsStore';
import { findingFingerprint } from '../findings/findingIdentity';
import { SupplyChainRiskDashboardSummary } from '../security/riskEngine';
import { canGenerateSecureFix } from '../fixes/languageAdapters';

interface SuppressionRecord {
	fingerprint: string;
	reason: string;
	createdAt: string;
}

export class FindingSuppressionStore implements vscode.Disposable {
	private readonly records = new Map<string, SuppressionRecord>();
	private readonly emitter = new vscode.EventEmitter<void>();
	readonly onDidChange = this.emitter.event;
	readonly ready: Promise<void>;

	constructor(private readonly state: vscode.Memento) {
		this.ready = this.load();
	}

	private async load(): Promise<void> {
		const saved = this.state.get<unknown>('batats.findingSuppressions', []);
		if (!Array.isArray(saved)) { return; }
		for (const item of saved) {
			if (item && typeof item === 'object') {
				const record = item as Partial<SuppressionRecord>;
				if (typeof record.fingerprint === 'string' && typeof record.reason === 'string'
					&& typeof record.createdAt === 'string') {
					this.records.set(record.fingerprint, {
						fingerprint: record.fingerprint,
						reason: record.reason,
						createdAt: record.createdAt,
					});
				}
			}
		}
	}

	isSuppressed(finding: StoredFinding): boolean {
		return this.records.has(findingFingerprint(finding));
	}
	recordFor(finding: StoredFinding): SuppressionRecord | undefined {
		return this.records.get(findingFingerprint(finding));
	}
	all(): SuppressionRecord[] { return [...this.records.values()]; }

	async suppress(finding: StoredFinding, reason: string): Promise<void> {
		await this.ready;
		const fingerprint = findingFingerprint(finding);
		this.records.set(fingerprint, {
			fingerprint,
			reason: reason.trim().slice(0, 300) || 'Accepted risk / reviewed manually',
			createdAt: new Date().toISOString(),
		});
		await this.persist();
	}
	async unsuppress(finding: StoredFinding): Promise<void> {
		await this.ready;
		this.records.delete(findingFingerprint(finding));
		await this.persist();
	}
	private async persist(): Promise<void> {
		await this.state.update('batats.findingSuppressions', this.all());
		this.emitter.fire();
	}
	dispose(): void { this.emitter.dispose(); }
}

interface DashboardFinding {
	id: string; fingerprint: string; ruleId: string; message: string; severity: string;
	cwe: string; category: string; confidence: string; file: string; line: number;
	packId: string; technology: string; maskedValue: string;
	analysisMode: string; dataflowTraceStatus: string; sourceType: string; sinkType: string;
	dataflow?: { sourceLine?: number; sinkLine?: number; intermediateLines: number[] };
	dependency?: { name: string; version: string; ecosystem: string; directness: 'direct' | 'transitive' | 'unknown'; scope?: string; dependencyPath?: string[] };
	vulnerabilityId?: string; fixedVersion?: string; vulnerabilityCvssVectors?: string[];
	suppressed: boolean; suppressionReason: string; canGenerateFix: boolean;
}
interface DashboardSnapshot {
	findings: DashboardFinding[];
	counts: { ERROR: number; WARNING: number; INFO: number };
	categoryCounts: Array<{ category: string; count: number }>;
	total: number;
	score: number | null;
	delta: { added: number; resolved: number };
	scan?: { scope: string; packId?: string; status: string; startedAt: string; completedAt?: string; filesScanned: number; error?: string; unified?: boolean; packResults?: PackScanOutcome[] };
	suppressionCount: number;
	changedFiles: number;
	supplyChain: {
		findingCount: number; vulnerableDependencyCount: number;
		directCount: number; transitiveCount: number; unknownCount: number;
		severityCounts: { ERROR: number; WARNING: number; INFO: number };
		ecosystems: string[];
	};
	riskIntelligence?: SupplyChainRiskDashboardSummary;
	recentScans: Array<{ scope: string; packId?: string; status: string; startedAt: string; completedAt?: string; filesScanned: number }>;
}

export class DashboardViewProvider implements vscode.WebviewViewProvider, vscode.Disposable {
	private view?: vscode.WebviewView;
	private riskIntelligence?: SupplyChainRiskDashboardSummary;
	private readonly workspaceState: vscode.Memento;
	private readonly subscriptions: vscode.Disposable[] = [];
	private readonly suppressions: FindingSuppressionStore;

	constructor(
		private readonly extensionUri: vscode.Uri,
		private readonly store: FindingsStore,
		context: vscode.ExtensionContext,
	) {
		this.workspaceState = context.workspaceState;
		this.riskIntelligence = this.readRiskIntelligence(context.workspaceState.get<unknown>('batats.sca.lastRiskDashboard'));
		this.suppressions = new FindingSuppressionStore(context.workspaceState);
		this.subscriptions.push(
			store.onDidChange(() => this.refresh()),
			this.suppressions.onDidChange(() => this.refresh()),
		);
	}

	resolveWebviewView(view: vscode.WebviewView): void {
		this.view = view;
		view.webview.options = {
			enableScripts: true,
			localResourceRoots: [vscode.Uri.joinPath(this.extensionUri, 'media')],
		};
		view.webview.html = this.getHtml(view.webview);
		this.subscriptions.push(view.webview.onDidReceiveMessage((message: unknown) => {
			void this.handleMessage(message);
		}));
		view.onDidDispose(() => { if (this.view === view) { this.view = undefined; } });
		void this.suppressions.ready.then(() => this.refresh());
	}

	private readRiskIntelligence(value: unknown): SupplyChainRiskDashboardSummary | undefined {
		if (!value || typeof value !== 'object' || Array.isArray(value)) { return undefined; }
		const item = value as Record<string, unknown>;
		const statuses = ['available', 'partial', 'unavailable'];
		if (typeof item.generatedAt !== 'string' || !statuses.includes(String(item.kevStatus))
			|| !statuses.includes(String(item.epssStatus))
			|| typeof item.requestedCves !== 'number' || !Number.isInteger(item.requestedCves) || item.requestedCves < 0
			|| typeof item.enrichedCves !== 'number' || !Number.isInteger(item.enrichedCves) || item.enrichedCves < 0
			|| typeof item.truncatedCves !== 'number' || !Number.isInteger(item.truncatedCves) || item.truncatedCves < 0
			|| typeof item.findingCount !== 'number' || !Number.isInteger(item.findingCount) || item.findingCount < 0
			|| !item.priorityCounts || typeof item.priorityCounts !== 'object' || Array.isArray(item.priorityCounts)
			|| !Array.isArray(item.findings)) { return undefined; }
		const counts = item.priorityCounts as Record<string, unknown>;
		if (!['P0', 'P1', 'P2', 'P3'].every((priority) => typeof counts[priority] === 'number' && Number.isInteger(counts[priority]) && Number(counts[priority]) >= 0)) { return undefined; }
		const findings = item.findings.filter((finding): finding is Record<string, unknown> => Boolean(finding && typeof finding === 'object' && !Array.isArray(finding)));
		if (findings.length !== item.findings.length || findings.some((finding) =>
			typeof finding.name !== 'string' || typeof finding.version !== 'string' || typeof finding.ecosystem !== 'string'
			|| typeof finding.vulnerabilityId !== 'string' || !['P0', 'P1', 'P2', 'P3'].includes(String(finding.priority))
			|| typeof finding.score !== 'number' || !Number.isFinite(finding.score) || finding.score < 0 || finding.score > 100
			|| (finding.epss !== undefined && (typeof finding.epss !== 'number' || !Number.isFinite(finding.epss) || finding.epss < 0 || finding.epss > 1))
			|| !['yes', 'no', 'unknown'].includes(String(finding.kev))
			|| !['direct', 'transitive', 'unknown'].includes(String(finding.directness))
			|| typeof finding.scope !== 'string')) { return undefined; }
		return value as SupplyChainRiskDashboardSummary;
	}

	async updateSupplyChainRiskIntelligence(summary: SupplyChainRiskDashboardSummary): Promise<void> {
		this.riskIntelligence = summary;
		this.refresh();
		try {
			await this.workspaceState.update('batats.sca.lastRiskDashboard', summary);
		} catch {
			void vscode.window.showWarningMessage('BATATS: Risk intelligence was reviewed, but its dashboard summary could not be persisted for this workspace.');
		}
	}

	private snapshot(): DashboardSnapshot {
		const findings = this.store.rawAll();
		const counts = { ERROR: 0, WARNING: 0, INFO: 0 };
		const categories = new Map<string, number>();
		const items = findings.map((finding): DashboardFinding => {
			counts[finding.severity]++;
			const category = finding.category ?? 'uncategorized';
			categories.set(category, (categories.get(category) ?? 0) + 1);
			const suppression = this.suppressions.recordFor(finding);
			return {
				id: finding.id,
				fingerprint: findingFingerprint(finding),
				ruleId: finding.ruleId,
				message: finding.message,
				severity: finding.severity,
				cwe: finding.cwe ?? 'Not mapped',
				category,
				confidence: finding.confidence ?? 'Unknown',
				packId: finding.packId ?? 'python-sast',
				technology: finding.technology ?? 'Unknown',
				maskedValue: finding.maskedValue ?? '',
				analysisMode: finding.analysisMode ?? (finding.dataflow ? 'taint' : 'pattern'),
				dataflowTraceStatus: finding.dataflowTraceStatus ?? (finding.dataflow ? 'available' : (finding.analysisMode === 'taint' ? 'not-emitted' : 'not-applicable')),
				sourceType: finding.sourceType ?? 'Not modeled',
				sinkType: finding.sinkType ?? 'Not modeled',
				...(finding.dataflow ? { dataflow: {
					sourceLine: finding.dataflow.source?.line,
					sinkLine: finding.dataflow.sink?.line,
					intermediateLines: finding.dataflow.intermediate.map((item) => item.line),
				} } : {}),
				...(finding.supplyChainDependency ? { dependency: { ...finding.supplyChainDependency } } : {}),
				...(finding.vulnerabilityId ? { vulnerabilityId: finding.vulnerabilityId } : {}),
				...(finding.fixedVersion ? { fixedVersion: finding.fixedVersion } : {}),
				...(finding.vulnerabilityCvssVectors?.length ? { vulnerabilityCvssVectors: [...finding.vulnerabilityCvssVectors] } : {}),
				file: vscode.workspace.asRelativePath(finding.uri, false),
				line: finding.start.line,
				suppressed: Boolean(suppression),
				suppressionReason: suppression?.reason ?? '',
				canGenerateFix: canGenerateSecureFix('', finding.uri.fsPath, finding.packId, finding.sensitive),
			};
		});
		const scan = this.store.lastScan;
		const supplyChainFindings = findings.filter((finding) => finding.packId === 'sca' && finding.supplyChainDependency);
		const dependencyEvidence = new Map<string, 'direct' | 'transitive' | 'unknown'>();
		const supplyChainSeverity = { ERROR: 0, WARNING: 0, INFO: 0 };
		const ecosystems = new Set<string>();
		for (const finding of supplyChainFindings) {
			const dependency = finding.supplyChainDependency!;
			const key = [dependency.ecosystem, dependency.name.toLowerCase(), dependency.version].join('|');
			const current = dependencyEvidence.get(key);
			const next = dependency.directness;
			if (!current || (current === 'unknown' && next !== 'unknown') || (current === 'transitive' && next === 'direct')) {
				dependencyEvidence.set(key, next);
			}
			supplyChainSeverity[finding.severity]++;
			ecosystems.add(dependency.ecosystem);
		}
		const supplyChain = {
			findingCount: supplyChainFindings.length,
			vulnerableDependencyCount: dependencyEvidence.size,
			directCount: [...dependencyEvidence.values()].filter((value) => value === 'direct').length,
			transitiveCount: [...dependencyEvidence.values()].filter((value) => value === 'transitive').length,
			unknownCount: [...dependencyEvidence.values()].filter((value) => value === 'unknown').length,
			severityCounts: supplyChainSeverity,
			ecosystems: [...ecosystems].sort(),
		};
		const completedPackIds = new Set(
			(scan?.packResults ?? []).filter((result) => result.status === 'complete').map((result) => result.packId),
		);
		const scoredCounts = { ERROR: 0, WARNING: 0, INFO: 0 };
		for (const finding of findings) {
			if (completedPackIds.has(finding.packId ?? 'python-sast')) { scoredCounts[finding.severity]++; }
		}
		// This rule-weighted indicator only reflects packs completed in the latest unified scan.
		// It is not a probability or a security certification.
		const hasUnscannedChanges = this.store.changedFiles().length > 0;
		const score = scan?.unified === true && scan.status === 'complete' && !hasUnscannedChanges
			? Math.max(0, 100 - scoredCounts.ERROR * 15 - scoredCounts.WARNING * 6 - scoredCounts.INFO * 2)
			: null;
		return {
			findings: items,
			counts,
			categoryCounts: [...categories.entries()].map(([category, count]) => ({ category, count })),
			total: findings.length,
			score,
			delta: { ...this.store.lastDelta },
			...(scan ? { scan: { ...scan } } : {}),
			suppressionCount: this.suppressions.all().length,
			changedFiles: this.store.changedFiles().length,
			supplyChain,
			...(this.riskIntelligence ? { riskIntelligence: this.riskIntelligence } : {}),
			recentScans: this.store.recentScans.map((item) => ({ scope: item.scope, packId: item.packId, status: item.status, startedAt: item.startedAt, completedAt: item.completedAt, filesScanned: item.filesScanned })),
		};
	}

	private refresh(): void {
		if (this.view) {
			void this.view.webview.postMessage({ type: 'snapshot', data: this.snapshot() });
		}
	}

	private async handleMessage(raw: unknown): Promise<void> {
		if (!raw || typeof raw !== 'object') { return; }
		const message = raw as { type?: unknown; action?: unknown; findingId?: unknown };
		if (message.type === 'ready') {
			await this.suppressions.ready;
			this.refresh();
			return;
		}
		if (message.type !== 'action' || typeof message.action !== 'string') { return; }
		const allowed = new Set([
			'scanWorkspace', 'scanCurrentFile', 'scanFolder', 'rescanChangedFiles', 'scanSecurityPacks', 'scanDependencies', 'scanSecrets', 'scanInfrastructure', 'scanJavaScript', 'saveSecurityBaseline', 'compareSecurityBaseline', 'saveHistoricalReport', 'openReportHistory', 'exportReport', 'exportSbom', 'auditLicenses',
			'openFinding', 'explainFinding', 'generateSecureFix', 'suppressFinding',
			'unsuppressFinding', 'reviewSupplyChainRisks', 'planDependencyRemediation', 'refresh',
		]);
		if (!allowed.has(message.action)) { return; }
		try {
			if (message.action === 'refresh') { this.refresh(); return; }
			const commandMap: Record<string, string> = {
				scanWorkspace: 'batats.scanSecurityPacks',
				scanCurrentFile: 'batats.scanCurrentFile',
				scanFolder: 'batats.scanFolder',
				rescanChangedFiles: 'batats.rescanChangedFiles',
				scanSecurityPacks: 'batats.scanSecurityPacks',
				scanDependencies: 'batats.scanDependencies',
				scanSecrets: 'batats.scanSecrets',
				scanInfrastructure: 'batats.scanInfrastructure',
				scanJavaScript: 'batats.scanJavaScript',
				saveSecurityBaseline: 'batats.saveSecurityBaseline',
				compareSecurityBaseline: 'batats.compareSecurityBaseline',
				saveHistoricalReport: 'batats.saveHistoricalReport',
				openReportHistory: 'batats.openReportHistory',
				exportReport: 'batats.exportReport',
				exportSbom: 'batats.exportSbom',
				auditLicenses: 'batats.auditLicenses',
				reviewSupplyChainRisks: 'batats.reviewSupplyChainRisks',
				planDependencyRemediation: 'batats.planDependencyRemediation',
			};
			if (commandMap[message.action]) {
				await vscode.commands.executeCommand(commandMap[message.action]);
				return;
			}
			if (typeof message.findingId !== 'string') { return; }
			const finding = this.store.rawAll().find((item) => item.id === message.findingId);
			if (!finding) { return; }
			if (message.action === 'openFinding') {
				await vscode.commands.executeCommand('batats.openFinding', finding);
			} else if (message.action === 'explainFinding') {
				await vscode.commands.executeCommand('batats.explainFinding', finding);
			} else if (message.action === 'generateSecureFix') {
				if (!canGenerateSecureFix('', finding.uri.fsPath, finding.packId, finding.sensitive)) { return; }
				await vscode.commands.executeCommand('batats.generateSecureFix', finding);
			} else if (message.action === 'suppressFinding') {
				const reason = await vscode.window.showInputBox({
					prompt: 'Why is this finding being suppressed? This is stored in the current workspace.',
					value: 'Reviewed and accepted risk',
					validateInput: (value) => value.trim().length > 300 ? 'Keep the reason under 300 characters.' : undefined,
				});
				if (reason !== undefined) { await this.suppressions.suppress(finding, reason); }
			} else if (message.action === 'unsuppressFinding') {
				await this.suppressions.unsuppress(finding);
			}
		} catch (error) {
			const text = error instanceof Error ? error.message : String(error);
			void vscode.window.showErrorMessage('BATATS: ' + text);
		}
	}

	private getHtml(webview: vscode.Webview): string {
		const nonce = randomBytes(18).toString('base64');
		const mascot = webview.asWebviewUri(vscode.Uri.joinPath(this.extensionUri, 'media', 'batats-icon.png'));
		return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src ${webview.cspSource} data:; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
<title>BATATS Security Dashboard</title>
<style nonce="${nonce}">
*{box-sizing:border-box}body{padding:14px 12px 24px;color:var(--vscode-foreground);background:var(--vscode-sideBar-background);font:13px var(--vscode-font-family)}header{display:flex;align-items:center;gap:10px;margin-bottom:14px}header img{width:34px;height:34px;object-fit:contain}h1{font-size:16px;margin:0;font-weight:650}small,.muted{color:var(--vscode-descriptionForeground)}.toolbar{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin:8px 0 10px}.action-group{border:1px solid var(--vscode-panel-border);border-radius:5px;padding:7px 9px;margin:8px 0}.action-group summary{cursor:pointer;font-size:11px;font-weight:650;color:var(--vscode-descriptionForeground);padding:2px}.action-group .toolbar{margin-bottom:2px}.toolbar button,.finding button{border:1px solid var(--vscode-button-border,transparent);border-radius:4px;padding:6px 8px;color:var(--vscode-button-foreground);background:var(--vscode-button-background);cursor:pointer}.toolbar button.secondary,.finding button.secondary{background:var(--vscode-button-secondaryBackground);color:var(--vscode-button-secondaryForeground)}button:hover{background:var(--vscode-button-hoverBackground)}.metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.metric{border:1px solid var(--vscode-panel-border);border-radius:6px;padding:9px;background:var(--vscode-editor-background)}.metric strong{display:block;font-size:22px;line-height:1.2}.metric span{font-size:11px;color:var(--vscode-descriptionForeground)}.score{display:flex;justify-content:space-between;align-items:center;margin:9px 0;padding:10px;border:1px solid var(--vscode-panel-border);border-radius:6px}.score strong{font-size:24px}.score p{margin:3px 0 0;font-size:10px;color:var(--vscode-descriptionForeground)}.section-title{font-size:12px;font-weight:650;margin:17px 0 8px}.chips{display:flex;gap:5px;flex-wrap:wrap}.chip{padding:4px 7px;border-radius:20px;background:var(--vscode-badge-background);color:var(--vscode-badge-foreground);font-size:11px}.scan-info{padding:8px 9px;border-left:2px solid var(--vscode-focusBorder);background:var(--vscode-editor-background);font-size:11px;line-height:1.5}.filters{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin:8px 0}.filters input,.filters select{min-width:0;width:100%;padding:6px;border:1px solid var(--vscode-input-border);border-radius:4px;color:var(--vscode-input-foreground);background:var(--vscode-input-background)}.filters input{grid-column:1/-1}.check{grid-column:1/-1;display:flex;gap:6px;align-items:center;color:var(--vscode-descriptionForeground);font-size:11px}.group{margin-top:9px}.group h3{font-size:11px;font-weight:650;color:var(--vscode-descriptionForeground);border-bottom:1px solid var(--vscode-panel-border);padding-bottom:5px}.finding{border:1px solid var(--vscode-panel-border);border-radius:5px;padding:8px;margin:6px 0;background:var(--vscode-editor-background)}.finding-head{display:flex;justify-content:space-between;gap:6px}.finding-head strong{font-size:12px;overflow-wrap:anywhere}.finding p{margin:5px 0;font-size:11px;line-height:1.4;overflow-wrap:anywhere}.meta{font-size:10px;color:var(--vscode-descriptionForeground)}.finding-actions{display:flex;gap:5px;flex-wrap:wrap;margin-top:7px}.detail-panel{padding:10px;margin:8px 0;border:1px solid var(--vscode-focusBorder);border-radius:5px;background:var(--vscode-editor-background);font-size:11px;line-height:1.5;overflow-wrap:anywhere}.detail-panel h3{margin:0 0 7px;font-size:12px}.detail-panel p{margin:5px 0}.finding button{font-size:10px;padding:4px 6px}.tag{border-radius:3px;padding:2px 5px;font-size:10px;background:var(--vscode-input-background)}.error{color:var(--vscode-errorForeground)}.warning{color:var(--vscode-editorWarning-foreground)}.info{color:var(--vscode-editorInfo-foreground)}.empty{text-align:center;padding:20px 10px;border:1px dashed var(--vscode-panel-border);border-radius:6px}.empty img{width:58px;height:58px;object-fit:contain}.empty strong{display:block;margin:8px 0}.foot{margin-top:14px;font-size:10px;line-height:1.5;color:var(--vscode-descriptionForeground)}
</style>
</head>
<body>
<header><img src="${mascot}" alt="BATATS mascot"><div><h1>BATATS Security</h1><small>Local-first multi-language security overview</small></div></header>
<div class="toolbar"><button data-action="scanCurrentFile">Scan Current File</button><button data-action="scanSecurityPacks">Scan Enabled Packs</button><button class="secondary" data-action="scanFolder">Scan Python Folder</button><button class="secondary" data-action="rescanChangedFiles">Re-scan Changed</button></div>
<details class="action-group"><summary>Dependencies &amp; Supply Chain</summary><div class="toolbar"><button data-action="scanDependencies">Check Dependencies (OSV)</button><button class="secondary" data-action="reviewSupplyChainRisks">KEV / EPSS Risk Review</button><button class="secondary" data-action="planDependencyRemediation">Safe Fix Plan</button><button class="secondary" data-action="exportSbom">Export CycloneDX 1.7 SBOM</button><button class="secondary" data-action="auditLicenses">Review Licenses</button></div></details>
<details class="action-group"><summary>Baselines &amp; Reports</summary><div class="toolbar"><button data-action="saveSecurityBaseline">Save Baseline</button><button class="secondary" data-action="compareSecurityBaseline">Compare Baseline</button><button class="secondary" data-action="saveHistoricalReport">Save Report History</button><button class="secondary" data-action="openReportHistory">Open Report History</button><button class="secondary" data-action="exportReport">Export Report</button></div></details>
<div id="overview"><div class="muted">Loading security overview…</div></div>
<div class="section-title">Findings Explorer</div>
<div class="filters"><input id="search" placeholder="Search rule, message, file or CWE…" aria-label="Search findings"><select id="severity"><option value="">All severities</option><option>ERROR</option><option>WARNING</option><option>INFO</option></select><select id="groupBy"><option value="severity">Group: Severity</option><option value="category">Group: Category</option><option value="file">Group: File</option><option value="cwe">Group: CWE</option></select><select id="category"><option value="">All categories</option></select><select id="analysisMode"><option value="">All analysis modes</option><option value="taint">Dataflow / taint</option><option value="pattern">Pattern match</option></select><select id="confidence"><option value="">All confidence levels</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select><label class="check"><input id="showSuppressed" type="checkbox"> Show suppressed findings</label></div>
<div id="findings"></div>
<div id="detailPanel" class="detail-panel" hidden></div>
<div class="foot">The security signal is a simple rule-weighted indicator, not a probability, compliance score, or proof that code is secure. A clean scan only means the enabled BATATS rules did not match within the scanned scope.</div>
<script nonce="${nonce}">
const vscode = acquireVsCodeApi();
let snapshot = null;
const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function action(name, id) { vscode.postMessage({type:'action', action:name, ...(id ? {findingId:id} : {})}); }
document.addEventListener('click', (event) => {
 const detailButton = event.target.closest('[data-details]');
 if (detailButton && snapshot) {
  const finding = snapshot.findings.find((item) => item.id === detailButton.dataset.details);
  if (finding) {
   const panel = $('detailPanel');
   panel.hidden = false;
   panel.innerHTML = '<h3>' + esc(finding.ruleId) + '</h3>'
    + '<p><strong>Severity:</strong> ' + esc(finding.severity) + ' · <strong>CWE:</strong> ' + esc(finding.cwe) + '</p>'
    + '<p><strong>Category:</strong> ' + esc(finding.category) + ' · <strong>Pack:</strong> ' + esc(finding.packId) + ' · <strong>Technology:</strong> ' + esc(finding.technology) + ' · <strong>Confidence:</strong> ' + esc(finding.confidence) + '</p>'
    + (finding.maskedValue ? '<p><strong>Masked value:</strong> ' + esc(finding.maskedValue) + '</p>' : '')
    + '<p><strong>Location:</strong> ' + esc(finding.file) + ':' + finding.line + '</p>'
    + '<p><strong>Analysis:</strong> ' + esc(finding.analysisMode) + '</p>'
    + (finding.analysisMode === 'taint' ? '<p><strong>Modeled source:</strong> ' + esc(finding.sourceType) + ' · <strong>Modeled sink:</strong> ' + esc(finding.sinkType) + '</p>' : '')
    + (finding.analysisMode === 'taint' ? '<p><strong>Line-level trace:</strong> ' + (finding.dataflowTraceStatus === 'available' ? 'available' : 'not emitted by the active Semgrep engine') + '</p>' : '')
    + (finding.dataflow ? '<p><strong>Observed dataflow:</strong> ' + (finding.dataflow.sourceLine ? 'source line ' + finding.dataflow.sourceLine : 'source location unavailable') + ' → ' + (finding.dataflow.sinkLine ? 'sink line ' + finding.dataflow.sinkLine : 'sink location unavailable') + (finding.dataflow.intermediateLines.length ? '<br><strong>Intermediate lines:</strong> ' + esc(finding.dataflow.intermediateLines.join(', ')) : '') + '</p>' : '')
    + '<p><strong>Fingerprint:</strong> ' + esc(finding.fingerprint) + '</p>'
    + '<p>' + esc(finding.message) + '</p>'
    + (finding.dependency ? '<p><strong>Dependency:</strong> ' + esc(finding.dependency.name + '@' + finding.dependency.version) + ' · ' + esc(finding.dependency.ecosystem) + ' · ' + esc(finding.dependency.directness) + (finding.dependency.scope ? ' · ' + esc(finding.dependency.scope) : '') + '</p>' : '')
    + (finding.dependency?.dependencyPath ? '<p><strong>Observed dependency path:</strong> ' + esc(finding.dependency.dependencyPath.join(' → ')) + '</p>' : '')
    + (finding.vulnerabilityId ? '<p><strong>Vulnerability:</strong> ' + esc(finding.vulnerabilityId) + '</p>' : '')
    + (finding.fixedVersion ? '<p><strong>OSV fixed version:</strong> ' + esc(finding.fixedVersion) + '</p>' : '')
    + (finding.vulnerabilityCvssVectors?.length ? '<p><strong>Upstream CVSS vectors:</strong> ' + esc(finding.vulnerabilityCvssVectors.join(' · ')) + '</p>' : '')
    + (finding.suppressed ? '<p><strong>Suppression reason:</strong> ' + esc(finding.suppressionReason) + '</p>' : '');
   panel.scrollIntoView({behavior:'smooth',block:'nearest'});
  }
  return;
 }
 const button = event.target.closest('[data-action]'); if (button) action(button.dataset.action, button.dataset.id);
});
['search','severity','groupBy','category','analysisMode','confidence','showSuppressed'].forEach((id) => $(id).addEventListener('input', renderFindings));
window.addEventListener('message', (event) => { const message = event.data; if (message?.type === 'snapshot') { snapshot = message.data; renderOverview(); renderFindings(); } });
function renderOverview() {
 if (!snapshot) return;
 const scan = snapshot.scan;
 const score = snapshot.score === null ? '—' : snapshot.score + '/100';
 const scanDetails = scan
  ? esc(scan.status.toUpperCase()) + ' · ' + esc(scan.scope) + (scan.packId ? ' · ' + esc(scan.packId) + ' pack' : '') + ' · ' + scan.filesScanned + ' file(s)'
    + '<br>Started ' + esc(new Date(scan.startedAt).toLocaleString())
    + (scan.status === 'running' ? '<br>Progress: ' + (scan.completedFiles ?? 0) + ' / ' + scan.filesScanned + (scan.currentTarget ? ' · ' + esc(scan.currentTarget) : '') + ' · Potato patrol active' : '')
    + (scan.completedAt ? '<br>Finished ' + esc(new Date(scan.completedAt).toLocaleString()) : '')
    + (scan.packResults?.length ? '<br>Pack status: ' + esc(scan.packResults.map((item) => item.packId + ' = ' + item.status).join(' · ')) : '')
    + (scan.error ? '<br>' + esc(scan.error) : '')
  : 'No scan recorded yet. Run a local scan to populate this dashboard.';
 const recentHtml = snapshot.recentScans.length
  ? snapshot.recentScans.slice(0, 4).map((item) => esc(item.status.toUpperCase()) + ' · ' + esc(item.scope) + ' · ' + item.filesScanned + ' file(s) · ' + esc(new Date(item.startedAt).toLocaleString())).join('<br>')
  : 'No scan history yet.';
 const categoryHtml = snapshot.categoryCounts.length
  ? snapshot.categoryCounts.map((x) => '<span class="chip">' + esc(x.category) + ': ' + x.count + '</span>').join('')
  : '<span class="muted">No category data</span>';
 $('overview').innerHTML =
  '<div class="metrics">'
  + '<div class="metric"><strong>' + snapshot.total + '</strong><span>Total findings</span></div>'
  + '<div class="metric"><strong>' + snapshot.suppressionCount + '</strong><span>Suppressed / accepted</span></div>'
  + '<div class="metric"><strong>' + snapshot.changedFiles + '</strong><span>Changed since last scan</span></div>'
  + '<div class="metric"><strong class="error">' + snapshot.counts.ERROR + '</strong><span>Errors</span></div>'
  + '<div class="metric"><strong class="warning">' + snapshot.counts.WARNING + '</strong><span>Warnings</span></div>'
  + '<div class="metric"><strong class="info">' + snapshot.counts.INFO + '</strong><span>Information</span></div>'
  + '<div class="metric"><strong>+' + snapshot.delta.added + ' / −' + snapshot.delta.resolved + '</strong><span>New / resolved since previous scan</span></div>'
  + '</div>'
  + '<div class="score"><div><strong>Enabled-pack signal · heuristic</strong><p>Available only after a complete unified scan with no pending file changes. Not a probability or security certification.</p></div><strong>' + score + '</strong></div>'
  + '<div class="section-title">Last scan</div><div class="scan-info">' + scanDetails + '</div>'
  + '<div class="section-title">Recent scans</div><div class="scan-info">' + recentHtml + '</div>'
  + '<div class="section-title">Supply-chain posture · OSV findings</div>'
  + '<div class="metrics">'
  + '<div class="metric"><strong>' + snapshot.supplyChain.vulnerableDependencyCount + '</strong><span>Vulnerable packages</span></div>'
  + '<div class="metric"><strong>' + snapshot.supplyChain.findingCount + '</strong><span>OSV findings</span></div>'
  + '<div class="metric"><strong>' + snapshot.supplyChain.directCount + '</strong><span>Direct</span></div>'
  + '<div class="metric"><strong>' + snapshot.supplyChain.transitiveCount + '</strong><span>Transitive</span></div>'
  + '<div class="metric"><strong>' + snapshot.supplyChain.unknownCount + '</strong><span>Unknown relationship</span></div>'
  + '<div class="metric"><strong>' + (snapshot.supplyChain.severityCounts.ERROR + snapshot.supplyChain.severityCounts.WARNING + snapshot.supplyChain.severityCounts.INFO) + '</strong><span>Classified findings</span></div>'
  + '</div>'
  + '<div class="chips" style="margin-top:7px">' + (snapshot.supplyChain.ecosystems.length ? snapshot.supplyChain.ecosystems.map((item) => '<span class="chip">' + esc(item) + '</span>').join('') : '<span class="muted">No structured OSV findings yet</span>') + '</div>'
  + '<p class="muted" style="font-size:10px">Counts cover vulnerable dependencies in the current OSV finding set, not the full dependency inventory. Unknown relationships stay unknown; graph paths do not prove runtime reachability.</p>'
  + '<div class="section-title">Risk intelligence · KEV / EPSS</div>'
  + (snapshot.riskIntelligence ? (function () {
    const risk = snapshot.riskIntelligence;
    const rows = risk.findings.map((item) => '<div class="scan-info" style="margin:5px 0"><strong>' + esc(item.priority) + '</strong> · ' + esc(item.name + '@' + item.version) + ' · ' + esc(item.ecosystem) + '<br>'
      + esc(item.vulnerabilityId) + ' · score ' + item.score + '/100 · KEV ' + esc(item.kev)
      + (item.epss === undefined ? ' · EPSS unknown' : ' · EPSS ' + item.epss.toFixed(4) + (item.epssDate ? ' (' + esc(item.epssDate) + ')' : ''))
      + ' · ' + esc(item.directness) + (item.fixedVersion ? ' · fix ' + esc(item.fixedVersion) : '') + '</div>').join('');
    return '<div class="scan-info">Last reviewed: ' + esc(new Date(risk.generatedAt).toLocaleString())
      + '<br>CISA KEV: ' + esc(risk.kevStatus) + (risk.kevDateReleased ? ' · catalog ' + esc(risk.kevDateReleased) : '')
      + '<br>FIRST EPSS: ' + esc(risk.epssStatus) + (risk.epssLatestDate ? ' · latest score ' + esc(risk.epssLatestDate) : '')
      + '<br>CVE identifiers: ' + risk.requestedCves + ' requested · ' + risk.enrichedCves + ' enriched · ' + risk.truncatedCves + ' truncated'
      + '</div><div class="metrics" style="margin-top:7px">'
      + '<div class="metric"><strong>' + risk.priorityCounts.P0 + '</strong><span>P0 · Critical</span></div>'
      + '<div class="metric"><strong>' + risk.priorityCounts.P1 + '</strong><span>P1 · High</span></div>'
      + '<div class="metric"><strong>' + risk.priorityCounts.P2 + '</strong><span>P2 · Medium</span></div>'
      + '<div class="metric"><strong>' + risk.priorityCounts.P3 + '</strong><span>P3 · Low</span></div>'
      + '</div>' + (rows || '<p class="muted">No current risk findings.</p>')
      + '<p class="muted" style="font-size:10px">Priorities are deterministic triage aids, not probabilities or runtime reachability proof.</p>';
   })() : '<div class="scan-info">No KEV/EPSS risk review has been completed yet. Run Risk Intelligence after an OSV scan.</div>')
  + '<div class="section-title">Findings by category</div><div class="chips">' + categoryHtml + '</div>';
}
function renderFindings() {
 if (!snapshot) return;
 const query = $('search').value.trim().toLowerCase();
 const severity = $('severity').value;
 const category = $('category').value;
 const groupBy = $('groupBy').value;
 const analysisMode = $('analysisMode').value;
 const confidence = $('confidence').value;
 const showSuppressed = $('showSuppressed').checked;
 const categoryOptions = [...new Set(snapshot.findings.map((f) => f.category))].sort();
 const currentCategory = $('category').value;
 $('category').innerHTML = '<option value="">All categories</option>' + categoryOptions.map((c) => '<option value="' + esc(c) + '">' + esc(c) + '</option>').join('');
 $('category').value = categoryOptions.includes(currentCategory) ? currentCategory : '';
 const filtered = snapshot.findings.filter((f) => {
  if (!showSuppressed && f.suppressed) return false;
  if (severity && f.severity !== severity) return false;
  if (category && f.category !== category) return false;
  if (analysisMode && (f.analysisMode ?? 'pattern') !== analysisMode) return false;
  if (confidence && f.confidence !== confidence) return false;
  return !query || [f.ruleId,f.message,f.file,f.cwe,f.category,f.analysisMode,f.sourceType,f.sinkType].join(' ').toLowerCase().includes(query);
 });
 if (!filtered.length) {
  $('findings').innerHTML = '<div class="empty"><img src="' + esc(document.querySelector('header img').src) + '" alt=""><strong>'
   + (snapshot.total ? 'No findings match these filters' : 'No security findings yet')
   + '</strong><span class="muted">'
   + (snapshot.total ? 'Try clearing a filter or search term.' : 'Run a unified scan to review the enabled workspace packs.')
   + '</span></div>';
  return;
 }
 const groups = new Map();
 for (const finding of filtered) {
  const key = groupBy === 'file' ? finding.file : groupBy === 'cwe' ? finding.cwe : groupBy === 'category' ? finding.category : finding.severity;
  const items = groups.get(key) || [];
  items.push(finding);
  groups.set(key, items);
 }
 $('findings').innerHTML = [...groups.entries()].sort((a,b) => String(a[0]).localeCompare(String(b[0]))).map(([key, items]) => {
  const cards = items.map((f) => {
   const severityClass = f.severity === 'ERROR' ? 'error' : f.severity === 'WARNING' ? 'warning' : 'info';
   const suppressionReason = f.suppressed ? '<div class="meta">Reason: ' + esc(f.suppressionReason) + '</div>' : '';
   const suppressionButton = f.suppressed
    ? '<button class="secondary" data-action="unsuppressFinding" data-id="' + esc(f.id) + '">Unsuppress</button>'
    : '<button class="secondary" data-action="suppressFinding" data-id="' + esc(f.id) + '">Suppress</button>';
   return '<article class="finding">'
    + '<div class="finding-head"><strong>' + esc(f.ruleId) + '</strong><span class="tag ' + severityClass + '">' + esc(f.severity) + '</span></div>'
    + '<p>' + esc(f.message) + '</p>'
    + '<div class="meta">' + esc(f.file) + ':' + f.line + ' · ' + esc(f.cwe) + ' · ' + esc(f.analysisMode ?? 'pattern') + ' · confidence ' + esc(f.confidence) + (f.suppressed ? ' · SUPPRESSED' : '') + '</div>'
    + suppressionReason
    + '<div class="finding-actions">'
    + '<button data-action="openFinding" data-id="' + esc(f.id) + '">Open</button>'
    + '<button class="secondary" data-details="' + esc(f.id) + '">Details</button>'
    + '<button class="secondary" data-action="explainFinding" data-id="' + esc(f.id) + '">Explain</button>'
    + (f.canGenerateFix ? '<button class="secondary" data-action="generateSecureFix" data-id="' + esc(f.id) + '">Suggest Fix</button>' : '')
    + suppressionButton
    + '</div></article>';
  }).join('');
  return '<section class="group"><h3>' + esc(key) + ' · ' + items.length + '</h3>' + cards + '</section>';
 }).join('');
}
vscode.postMessage({type:'ready'});
</script>
</body></html>`;
	}

	dispose(): void {
		for (const disposable of this.subscriptions) { disposable.dispose(); }
		this.suppressions.dispose();
		this.view = undefined;
	}
}
