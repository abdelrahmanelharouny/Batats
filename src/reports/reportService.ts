import * as vscode from 'vscode';
import { FindingsStore, StoredFinding } from '../findings/findingsStore';
import { BaselineComparison } from './baselineService';
import { createSarifLog } from './sarifService';
import { BATATS_VERSION } from '../version';

interface ReportFinding {
	ruleId: string;
	packId: string;
	severity: string;
	category?: string;
	technology?: string;
	cwe?: string;
	confidence?: string;
	file: string;
	line: number;
	message: string;
	maskedValue?: string;
	references: string[];
	vulnerabilityId?: string;
	vulnerabilityAliases?: string[];
	vulnerabilityCvssVectors?: string[];
	fixedVersion?: string;
	fixedVersions?: string[];
	supplyChainDependency?: {
		name: string; version: string; ecosystem: string; manifestPath: string;
		directness: 'direct' | 'transitive' | 'unknown'; dependencyPath?: string[]; scope?: string;
	};
	analysisMode?: string;
	dataflowTraceStatus?: string;
	sourceType?: string;
	sinkType?: string;
	dataflow?: { source?: { line: number; column: number }; sink?: { line: number; column: number }; intermediate: Array<{ line: number; column: number }> };
}

function reportFindings(store: FindingsStore): ReportFinding[] {
	return store.rawAll().map((finding: StoredFinding) => ({
		ruleId: finding.ruleId,
		packId: finding.packId ?? 'python-sast',
		severity: finding.severity,
		category: finding.category,
		technology: finding.technology,
		cwe: finding.cwe,
		confidence: finding.confidence,
		file: vscode.workspace.asRelativePath(finding.uri, false),
		line: finding.start.line,
		message: finding.message,
		maskedValue: finding.maskedValue,
		references: finding.references ?? [],
		vulnerabilityId: finding.vulnerabilityId,
		vulnerabilityAliases: finding.vulnerabilityAliases,
		vulnerabilityCvssVectors: finding.vulnerabilityCvssVectors,
		fixedVersion: finding.fixedVersion,
		fixedVersions: finding.fixedVersions,
		...(finding.supplyChainDependency ? { supplyChainDependency: {
			...finding.supplyChainDependency,
			manifestPath: vscode.workspace.asRelativePath(vscode.Uri.file(finding.supplyChainDependency.manifestPath), false),
		} } : {}),
		analysisMode: finding.analysisMode ?? (finding.dataflow ? 'taint' : 'pattern'),
		dataflowTraceStatus: finding.dataflowTraceStatus ?? (finding.dataflow ? 'available' : (finding.analysisMode === 'taint' ? 'not-emitted' : 'not-applicable')),
		sourceType: finding.sourceType,
		sinkType: finding.sinkType,
		...(finding.dataflow ? { dataflow: finding.dataflow } : {}),
	}));
}

function severityCounts(findings: readonly ReportFinding[]) {
	const counts = { ERROR: 0, WARNING: 0, INFO: 0 };
	for (const finding of findings) { counts[finding.severity as keyof typeof counts]++; }
	return counts;
}

function htmlEscape(value: unknown): string {
	return String(value ?? '').replace(/[&<>"']/g, (character) => ({
		'&': '&amp;',
		'<': '&lt;',
		'>': '&gt;',
		'"': '&quot;',
		"'": '&#39;',
	})[character] ?? character);
}

function baselineJson(baseline?: BaselineComparison): BaselineComparison | { hasBaseline: false; note: string } {
	return baseline ?? { hasBaseline: false, note: 'No saved baseline comparison was supplied.' };
}

export function createReport(
	store: FindingsStore,
	scope: string,
	baseline?: BaselineComparison,
): { json: string; markdown: string } {
	const findings = reportFindings(store);
	const counts = severityCounts(findings);
	const report = {
		batatsVersion: BATATS_VERSION,
		generatedAt: new Date().toISOString(),
		scope,
		lastScan: store.lastScan,
		recentScans: store.recentScans,
		baselineDelta: store.lastDelta,
		baselineComparison: baselineJson(baseline),
		counts,
		packCounts: Object.fromEntries([...new Set(findings.map((item) => item.packId))].sort().map((id) => [id, findings.filter((item) => item.packId === id).length])),
		findings,
		limitations: [
			'Findings represent matches from the enabled BATATS packs and external OSV data only where explicitly queried.',
			'No findings do not prove that source code, infrastructure or dependencies are secure.',
			'Taint traces are bounded to configured sources, sinks and sanitizers; they are not complete whole-program proof.',
			'Dataflow exports retain source/sink coordinates only and intentionally omit code snippets.',
			'Secret detection is best-effort and uses masked previews; it is not a complete secret scanner.',
			'SCA covers exact-pinned dependencies from the supported manifests and the OSV data available at scan time.',
			'Suppressed findings remain included in reports and baseline comparisons.',
		],
	};
	const baselineLines = baseline?.hasBaseline
		? [
			'## Baseline comparison',
			'',
			'- Baseline created: ' + baseline.baselineCreatedAt,
			'- New findings: ' + baseline.added.length,
			'- Resolved findings: ' + baseline.resolved.length,
			'- Unchanged findings: ' + baseline.unchanged,
			'',
		]
		: ['## Baseline comparison', '', 'No saved baseline is available for this report.', ''];
	const rows = findings.length
		? findings.map((finding) => '- **' + finding.severity + '** [' + finding.packId + '] ' + finding.ruleId
			+ (finding.cwe ? ' (' + finding.cwe + ')' : '')
			+ ' — ' + finding.file + ':' + finding.line + ' — ' + finding.message
			+ ' — analysis: ' + (finding.analysisMode ?? 'pattern')
			+ (finding.analysisMode === 'taint' ? ' — modeled source: ' + (finding.sourceType ?? 'source not specified') + ' → modeled sink: ' + (finding.sinkType ?? 'sink not specified') + ' — line-level trace: ' + (finding.dataflowTraceStatus === 'available' ? 'available' : 'not emitted by active engine') : '')
			+ (finding.dataflow?.source && finding.dataflow?.sink ? ' — dataflow: source ' + finding.dataflow.source.line + ' → sink ' + finding.dataflow.sink.line + ' (' + finding.dataflow.intermediate.length + ' intermediate step(s))' : '')
			+ (finding.vulnerabilityId ? ' — vulnerability: ' + finding.vulnerabilityId : '')
			+ (finding.fixedVersion ? ' — OSV fixed version: ' + finding.fixedVersion : '')
			+ (finding.supplyChainDependency ? ' — dependency: ' + finding.supplyChainDependency.name + '@' + finding.supplyChainDependency.version + ' (' + finding.supplyChainDependency.directness + ')' : '')
			+ (finding.supplyChainDependency?.dependencyPath ? ' — dependency path: ' + finding.supplyChainDependency.dependencyPath.join(' → ') : '')
			+ (finding.maskedValue ? ' — masked value: ' + finding.maskedValue : ''))
		: ['No findings are currently recorded.'];
	const markdown = [
		'# BATATS Security Report', '',
		'Generated: ' + report.generatedAt, '',
		'Scope: ' + scope, '',
		'## Summary', '',
		'- Total findings: ' + findings.length,
		'- Errors: ' + counts.ERROR,
		'- Warnings: ' + counts.WARNING,
		'- Information: ' + counts.INFO,
		'- New since latest scan baseline: ' + store.lastDelta.added,
		'- Resolved since latest scan baseline: ' + store.lastDelta.resolved,
		'',
		...baselineLines,
		'## Findings', '',
		...rows,
		'',
		'## Limitations', '',
		...report.limitations.map((item) => '- ' + item),
		'',
	].join('\n');
	return { json: JSON.stringify(report, null, 2), markdown };
}

/** Self-contained, escaped HTML report. No JavaScript, remote fonts, images or analytics are embedded. */
export function createHtmlReport(
	store: FindingsStore,
	scope: string,
	baseline?: BaselineComparison,
): string {
	const findings = reportFindings(store);
	const counts = severityCounts(findings);
	const packs = [...new Set(findings.map((item) => item.packId))].sort();
	const baselinePanel = baseline?.hasBaseline
		? '<section class="panel"><h2>Baseline comparison</h2><div class="metrics">'
			+ '<div><strong>' + baseline.added.length + '</strong><span>New</span></div>'
			+ '<div><strong>' + baseline.resolved.length + '</strong><span>Resolved</span></div>'
			+ '<div><strong>' + baseline.unchanged + '</strong><span>Unchanged</span></div>'
			+ '</div><p class="muted">Baseline created ' + htmlEscape(baseline.baselineCreatedAt) + '</p></section>'
		: '<section class="panel"><h2>Baseline comparison</h2><p>No saved baseline comparison was supplied.</p></section>';
	const packHtml = packs.length
		? packs.map((pack) => '<span class="chip">' + htmlEscape(pack) + ': ' + findings.filter((item) => item.packId === pack).length + '</span>').join('')
		: '<span class="muted">No pack findings.</span>';
	const findingRows = findings.map((finding) => {
		const severityClass = finding.severity === 'ERROR' ? 'error' : finding.severity === 'WARNING' ? 'warning' : 'info';
		const masked = finding.maskedValue
			? '<p class="masked"><strong>Masked value:</strong> <code>' + htmlEscape(finding.maskedValue) + '</code></p>'
			: '';
		const model = finding.analysisMode === 'taint' ? '<p class="muted"><strong>Modeled source:</strong> ' + htmlEscape(finding.sourceType ?? 'Not specified') + ' · <strong>Sink:</strong> ' + htmlEscape(finding.sinkType ?? 'Not specified') + '</p>' : '';
		const traceStatus = finding.analysisMode === 'taint' ? '<p class="muted"><strong>Line-level trace:</strong> ' + (finding.dataflowTraceStatus === 'available' ? 'available' : 'not emitted by the active Semgrep engine') + '</p>' : '';
		const flow = finding.dataflow?.source && finding.dataflow?.sink
			? '<p class="muted"><strong>Observed dataflow:</strong> source ' + finding.dataflow.source.line + ':' + finding.dataflow.source.column + ' → sink ' + finding.dataflow.sink.line + ':' + finding.dataflow.sink.column + ' · ' + finding.dataflow.intermediate.length + ' intermediate step(s)</p>'
			: '<p class="muted"><strong>Analysis:</strong> ' + htmlEscape(finding.analysisMode ?? 'pattern') + '</p>';
		const traceStatusHtml = traceStatus;
		const dependencyDetails = finding.supplyChainDependency
			? '<p class="muted"><strong>Dependency:</strong> ' + htmlEscape(finding.supplyChainDependency.name + '@' + finding.supplyChainDependency.version)
				+ ' · ' + htmlEscape(finding.supplyChainDependency.ecosystem) + ' · ' + htmlEscape(finding.supplyChainDependency.directness)
				+ (finding.supplyChainDependency.scope ? ' · scope ' + htmlEscape(finding.supplyChainDependency.scope) : '')
				+ (finding.supplyChainDependency.dependencyPath ? '<br><strong>Observed path:</strong> ' + htmlEscape(finding.supplyChainDependency.dependencyPath.join(' → ')) : '')
				+ (finding.fixedVersion ? '<br><strong>OSV fixed version:</strong> ' + htmlEscape(finding.fixedVersion) : '')
				+ (finding.vulnerabilityId ? '<br><strong>Vulnerability:</strong> ' + htmlEscape(finding.vulnerabilityId) : '')
				+ (finding.vulnerabilityCvssVectors?.length ? '<br><strong>CVSS vectors:</strong> ' + htmlEscape(finding.vulnerabilityCvssVectors.join(' · ')) : '')
				+ '</p>' : '';
		const references = finding.references.map((url) => {
			if (!/^https?:\/\//i.test(url)) { return ''; }
			return '<a href="' + htmlEscape(url) + '" rel="noopener noreferrer">' + htmlEscape(url) + '</a>';
		}).filter(Boolean).join(' · ');
		return '<tr><td><span class="severity ' + severityClass + '">' + htmlEscape(finding.severity) + '</span></td>'
			+ '<td><strong>' + htmlEscape(finding.ruleId) + '</strong><p class="muted">' + htmlEscape(finding.packId) + ' · ' + htmlEscape(finding.technology ?? 'Technology not mapped') + '</p></td>'
			+ '<td>' + htmlEscape(finding.file) + ':' + finding.line + '<p class="muted">' + htmlEscape(finding.cwe ?? 'CWE not mapped') + ' · confidence ' + htmlEscape(finding.confidence ?? 'Unknown') + '</p></td>'
			+ '<td><p>' + htmlEscape(finding.message) + '</p>' + dependencyDetails + model + flow + traceStatusHtml + masked + (references ? '<p class="references">' + references + '</p>' : '') + '</td></tr>';
	}).join('');
	const scan = store.lastScan;
	const scanHtml = scan
		? '<p><strong>Status:</strong> ' + htmlEscape(scan.status) + ' · <strong>Scope:</strong> ' + htmlEscape(scan.scope)
			+ ' · <strong>Files:</strong> ' + scan.filesScanned
			+ '<br><strong>Started:</strong> ' + htmlEscape(scan.startedAt)
			+ (scan.completedAt ? '<br><strong>Completed:</strong> ' + htmlEscape(scan.completedAt) : '')
			+ (scan.error ? '<br><strong>Note:</strong> ' + htmlEscape(scan.error) : '') + '</p>'
		: '<p>No scan has been recorded in this session.</p>';
	const limitations = [
		'Findings represent matches from the enabled BATATS packs and external OSV data only where explicitly queried.',
		'No findings do not prove that source code, infrastructure or dependencies are secure.',
		'Secret detection is best-effort and is not a complete secret scanner.',
		'Taint analysis depends on the configured source, sink and sanitizer models and may miss indirect or unsupported flows.',
		'SCA covers exact-pinned dependencies from supported manifests and the OSV data available at scan time.',
		'Suppressed findings remain included in reports.',
	].map((item) => '<li>' + htmlEscape(item) + '</li>').join('');
	return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
		+ '<meta name="viewport" content="width=device-width, initial-scale=1">'
		+ '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\';">'
		+ '<title>BATATS Security Report</title><style>'
		+ ':root{color-scheme:light dark;font-family:Inter,Segoe UI,Arial,sans-serif}*{box-sizing:border-box}body{margin:0;background:#0b1220;color:#e8edf6;line-height:1.5}main{max-width:1180px;margin:0 auto;padding:36px 24px 64px}header{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;margin-bottom:26px}h1{font-size:28px;margin:0}h2{font-size:16px;margin:0 0 14px}p{margin:7px 0}.muted{color:#9eabc0;font-size:12px}.meta{color:#9eabc0}.panel{background:#121d30;border:1px solid #263650;border-radius:12px;padding:18px;margin:16px 0}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px}.metrics div,.metric{background:#0d1728;border:1px solid #263650;border-radius:9px;padding:14px}.metrics strong{display:block;font-size:24px}.metrics span{font-size:12px;color:#9eabc0}.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.chip{display:inline-block;border:1px solid #354864;border-radius:20px;padding:5px 10px;margin:3px;font-size:12px}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:12px;border-bottom:1px solid #263650}th{color:#9eabc0;font-weight:600}td p{margin:5px 0}.severity{display:inline-block;border-radius:4px;padding:3px 7px;font-size:11px;font-weight:700}.error{background:#5c242d;color:#ffd8dd}.warning{background:#5b431b;color:#ffe5ad}.info{background:#183d59;color:#d3edff}a{color:#91c5ff;overflow-wrap:anywhere}.masked{color:#f5c66c}.references{font-size:11px}.footer{margin-top:24px;color:#9eabc0;font-size:12px}@media(max-width:650px){main{padding:22px 12px}header{display:block}h1{font-size:23px}th,td{padding:8px}}</style></head><body><main>'
		+ '<header><div><p class="muted">BATATS · SECURITY ENGINEERING REPORT</p><h1>Security Assessment</h1><p class="muted">Generated ' + htmlEscape(new Date().toISOString()) + ' · Scope: ' + htmlEscape(scope) + '</p></div><div class="chip">Local-first analysis</div></header>'
		+ '<section class="panel"><h2>Security overview</h2><div class="summary">'
		+ '<div class="metric"><strong>' + findings.length + '</strong><span>Total findings</span></div>'
		+ '<div class="metric"><strong>' + counts.ERROR + '</strong><span>Errors</span></div>'
		+ '<div class="metric"><strong>' + counts.WARNING + '</strong><span>Warnings</span></div>'
		+ '<div class="metric"><strong>' + counts.INFO + '</strong><span>Information</span></div>'
		+ '</div><h2 style="margin-top:18px">Pack breakdown</h2>' + packHtml + '</section>'
		+ '<section class="panel"><h2>Scan metadata</h2>' + scanHtml + '<p class="muted">Latest scan delta: +' + store.lastDelta.added + ' new · ' + store.lastDelta.resolved + ' resolved</p></section>'
		+ baselinePanel
		+ '<section class="panel"><h2>Findings (' + findings.length + ')</h2><div class="table-wrap"><table><thead><tr><th>Severity</th><th>Rule / Pack</th><th>Location</th><th>Details</th></tr></thead><tbody>'
		+ (findingRows || '<tr><td colspan="4">No findings are currently recorded.</td></tr>')
		+ '</tbody></table></div></section>'
		+ '<section class="panel"><h2>Limitations and interpretation</h2><ul>' + limitations + '</ul></section>'
		+ '<p class="footer">BATATS findings are bounded rule and database matches. They are not a proof of exploitability, complete coverage, or certification that the system is secure. Review all findings and validate remediation independently.</p>'
		+ '</main></body></html>';
}

export async function exportReport(store: FindingsStore, baseline?: BaselineComparison): Promise<void> {
	const formats = ['JSON', 'Markdown', 'HTML', 'SARIF 2.1.0'] as const;
	const format = await vscode.window.showQuickPick([...formats], { placeHolder: 'Select report format' });
	if (!format) { return; }

	const isJson = format === 'JSON';
	const isMarkdown = format === 'Markdown';
	const isHtml = format === 'HTML';
	const uri = await vscode.window.showSaveDialog({
		filters: isJson ? { JSON: ['json'] }
			: isMarkdown ? { Markdown: ['md'] }
				: isHtml ? { HTML: ['html'] }
					: { SARIF: ['sarif'] },
		saveLabel: 'Export BATATS Report',
	});
	if (!uri) { return; }

	const folders = vscode.workspace.workspaceFolders ?? [];
	const scope = folders.map((folder) => folder.name).join(', ') || 'No workspace';
	const report = createReport(store, scope, baseline);
	const content = format === 'JSON' ? report.json
		: format === 'Markdown' ? report.markdown
			: format === 'HTML' ? createHtmlReport(store, scope, baseline)
				: JSON.stringify(createSarifLog(store.rawAll(), folders, store.lastScan), null, 2);
	await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
	void vscode.window.showInformationMessage('BATATS: Exported ' + format + ' report.');
}
