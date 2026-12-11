import { createHash } from 'crypto';
import * as path from 'path';
import * as vscode from 'vscode';
import { BATATS_VERSION } from '../version';
import { ScanSummary, StoredFinding } from '../findings/findingsStore';

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const TOOL_URI = 'https://github.com/abdelrahmanelharouny/Batats';

function levelForSeverity(severity: StoredFinding['severity']): 'error' | 'warning' | 'note' {
	if (severity === 'ERROR') { return 'error'; }
	if (severity === 'WARNING') { return 'warning'; }
	return 'note';
}

function scoreForSeverity(severity: StoredFinding['severity']): string {
	if (severity === 'ERROR') { return '8.0'; }
	if (severity === 'WARNING') { return '5.0'; }
	return '2.0';
}

function hash(value: string): string {
	return createHash('sha256').update(value, 'utf8').digest('hex');
}

function isInside(root: string, target: string): boolean {
	const relative = path.relative(root, target);
	return relative === '' || (
		relative !== '..'
		&& !relative.startsWith('..' + path.sep)
		&& !path.isAbsolute(relative)
	);
}

function artifactFor(uri: vscode.Uri, workspaceFolders: readonly vscode.WorkspaceFolder[]): { uri: string; uriBaseId?: string } {
	const target = path.resolve(uri.fsPath);
	const matchingRoots = workspaceFolders
		.map((folder) => path.resolve(folder.uri.fsPath))
		.filter((root) => isInside(root, target))
		.sort((left, right) => right.length - left.length);

	if (matchingRoots.length) {
		const relative = path.relative(matchingRoots[0], target);
		const safeRelative = relative.split(path.sep).map((segment) => encodeURIComponent(segment)).join('/');
		return { uri: safeRelative || path.basename(target), uriBaseId: '%SRCROOT%' };
	}

	return { uri: uri.toString() };
}

export function createSarifLog(
	findings: readonly StoredFinding[],
	workspaceFolders: readonly vscode.WorkspaceFolder[],
	lastScan?: ScanSummary,
) {
	const sortedFindings = [...findings].sort((left, right) => {
		const fileOrder = left.uri.fsPath.localeCompare(right.uri.fsPath);
		if (fileOrder !== 0) { return fileOrder; }
		const lineOrder = left.start.line - right.start.line;
		if (lineOrder !== 0) { return lineOrder; }
		const columnOrder = left.start.column - right.start.column;
		if (columnOrder !== 0) { return columnOrder; }
		return left.ruleId.localeCompare(right.ruleId);
	});

	const ruleIds = [...new Set(sortedFindings.map((finding) => finding.ruleId))].sort();
	const ruleIndex = new Map(ruleIds.map((ruleId, index) => [ruleId, index]));
	const ruleById = new Map(sortedFindings.map((finding) => [finding.ruleId, finding]));
	const rules = ruleIds.map((ruleId) => {
		const finding = ruleById.get(ruleId)!;
		const tags = ['security'];
		if (finding.cwe) { tags.push('external/' + finding.cwe.toLowerCase().replace(/^cwe-/, 'cwe/cwe-')); }
		return {
			id: ruleId,
			name: ruleId,
			shortDescription: { text: finding.message },
			fullDescription: { text: finding.message },
			defaultConfiguration: { level: levelForSeverity(finding.severity) },
			properties: {
				tags,
				'security-severity': scoreForSeverity(finding.severity),
				precision: finding.confidence?.toLowerCase() ?? 'unknown',
				category: finding.category ?? 'security',
				packId: finding.packId ?? 'python-sast',
				technology: finding.technology,
				analysisMode: finding.analysisMode ?? (finding.dataflow ? 'taint' : 'pattern'),
				dataflowTraceStatus: finding.dataflowTraceStatus ?? (finding.dataflow ? 'available' : (finding.analysisMode === 'taint' ? 'not-emitted' : 'not-applicable')),
				sourceType: finding.sourceType,
				sinkType: finding.sinkType,
				cwe: finding.cwe,
				vulnerabilityId: finding.vulnerabilityId,
				vulnerabilityAliases: finding.vulnerabilityAliases,
				vulnerabilityCvssVectors: finding.vulnerabilityCvssVectors,
				fixedVersion: finding.fixedVersion,
			},
		};
	});

	const results = sortedFindings.map((finding) => {
		const artifact = artifactFor(finding.uri, workspaceFolders);
		const locationIdentity = artifact.uri + '|' + finding.start.line + '|' + finding.start.column;
		const fingerprint = hash(finding.ruleId + '|' + locationIdentity);
		const lineHash = hash(artifact.uri + '|' + finding.start.line);
		const flowLocations = finding.dataflow?.source && finding.dataflow?.sink
			? [
				{ line: finding.dataflow.source.line, column: finding.dataflow.source.column, label: 'Taint source' },
				...finding.dataflow.intermediate.map((item) => ({ line: item.line, column: item.column, label: 'Intermediate dataflow step' })),
				{ line: finding.dataflow.sink.line, column: finding.dataflow.sink.column, label: 'Taint sink' },
			]
			: [];
		const codeFlows = flowLocations.length >= 2 ? [{
			threadFlows: [{
				locations: flowLocations.map((item) => ({
					location: {
						physicalLocation: {
							artifactLocation: artifact,
							region: { startLine: Math.max(1, item.line), startColumn: Math.max(1, item.column) },
						},
						message: { text: item.label },
					},
				})),
			}],
		}] : undefined;
		return {
			ruleId: finding.ruleId,
			ruleIndex: ruleIndex.get(finding.ruleId),
			level: levelForSeverity(finding.severity),
			...(codeFlows ? { codeFlows } : {}),
			message: { text: finding.message },
			locations: [{
				physicalLocation: {
					artifactLocation: artifact,
					region: {
						startLine: Math.max(1, finding.start.line),
						startColumn: Math.max(1, finding.start.column),
						endLine: Math.max(1, finding.end.line),
						endColumn: Math.max(1, finding.end.column),
					},
				},
			}],
			partialFingerprints: {
				primaryLocationLineHash: lineHash,
				'batats/v1/findingFingerprint': fingerprint,
			},
			properties: {
				cwe: finding.cwe,
				confidence: finding.confidence,
				category: finding.category,
				packId: finding.packId ?? 'python-sast',
				technology: finding.technology,
				analysisMode: finding.analysisMode ?? (finding.dataflow ? 'taint' : 'pattern'),
				dataflowTraceStatus: finding.dataflowTraceStatus ?? (finding.dataflow ? 'available' : (finding.analysisMode === 'taint' ? 'not-emitted' : 'not-applicable')),
				sourceType: finding.sourceType,
				sinkType: finding.sinkType,
				dataflowEvidence: finding.dataflow ? {
					source: finding.dataflow.source,
					sink: finding.dataflow.sink,
					intermediateSteps: finding.dataflow.intermediate.length,
				} : undefined,
				references: finding.references,
				vulnerabilityId: finding.vulnerabilityId,
				vulnerabilityAliases: finding.vulnerabilityAliases,
				vulnerabilityCvssVectors: finding.vulnerabilityCvssVectors,
				fixedVersion: finding.fixedVersion,
				fixedVersions: finding.fixedVersions,
				supplyChainDependency: finding.supplyChainDependency ? {
					name: finding.supplyChainDependency.name,
					version: finding.supplyChainDependency.version,
					ecosystem: finding.supplyChainDependency.ecosystem,
					directness: finding.supplyChainDependency.directness,
					dependencyPath: finding.supplyChainDependency.dependencyPath,
					scope: finding.supplyChainDependency.scope,
				} : undefined,
			},
		};
	});

	const invocation = lastScan ? [{
		executionSuccessful: !lastScan.error,
		executionStartTimeUtc: lastScan.startedAt,
		...(lastScan.completedAt ? { endTimeUtc: lastScan.completedAt } : {}),
		...(lastScan.error ? { toolExecutionNotifications: [{ message: { text: lastScan.error }, level: 'error' }] } : {}),
	}] : [];

	return {
		$schema: SARIF_SCHEMA,
		version: '2.1.0',
		runs: [{
			tool: {
				driver: {
					name: 'BATATS',
					informationUri: TOOL_URI,
					semanticVersion: BATATS_VERSION,
					rules,
				},
			},
			originalUriBaseIds: { '%SRCROOT%': { uri: './' } },
			invocations: invocation,
			results,
			properties: {
				batats: {
					scanScope: lastScan?.scope,
					filesScanned: lastScan?.filesScanned,
					generatedAt: new Date().toISOString(),
					limitations: 'Findings represent matches from the enabled BATATS rules. No findings do not prove that code is secure.',
				},
			},
		}],
	};
}
