import * as path from 'path';
import * as vscode from 'vscode';
import { AiService, redactSecrets } from './ai/aiService';
import { runAiProviderWorkflowTest } from './ai/workflowTest';
import { findingToDiagnostic } from './diagnostics';
import { FindingsStore, PackScanOutcome, StoredFinding } from './findings/findingsStore';
import { FindingNode, FindingsTreeProvider } from './findings/findingsTree';
import {
	applyFixProposal,
	rollbackFixProposal,
	validateProposedDocument,
	buildProposedDocumentText,
	FIX_PREVIEW_SCHEME,
	FixPreviewContentProvider,
	isPathInsideWorkspace,
	rangeForFinding,
	validateWorkspaceFileUri,
	verifyPostFixFindings,
} from './fixes/fixService';
import { resolveFixLanguage } from './fixes/languageAdapters';
import { createReport, createHtmlReport, exportReport } from './reports/reportService';
import { createSarifLog } from './reports/sarifService';
import { SecurityBaselineStore } from './reports/baselineService';
import { getSemgrepVersion, isSemgrepVersionAtLeast, resolveSemgrepFindingPath, scanWithSemgrep, SemgrepFinding, SemgrepScannerError, TESTED_SEMGREP_BASELINE } from './scanner/semgrepScanner';
import { registerCopilotTools } from './copilot/copilotTools';
import { DashboardViewProvider } from './ui/dashboard';
import { BatatsCodeActionProvider, BatatsCodeLensProvider } from './ui/codeActions';
import { SECURITY_PACKS, isSecurityPackEnabled, SecurityPackId } from './security/packRegistry';
import { scanSecrets } from './security/secretsScanner';
import { isInfrastructureFile, scanInfrastructure } from './security/infrastructureScanner';
import { DependencyRecord, queryOsv } from './security/scaScanner';
import { auditLicenses, buildCycloneDxSbom, createLicenseReport, parseSupplyChainManifest, SupplyChainGraph, validateCycloneDxSbom } from './security/supplyChain';
import { enrichSupplyChainIntelligence, extractCveIds, SupplyChainIntelligence } from './security/supplyChainIntelligence';
import { assessDependencyRisk, buildSupplyChainRiskDashboardSummary, buildSupplyChainRiskReport, resolveKevMatchState, RiskReportItem } from './security/riskEngine';
import { buildSafeRemediationPlan, createRemediationPlanReport } from './security/remediationPlanner';
import { assertCompleteFileEnumeration, searchLimitWithSentinel } from './scanner/fileEnumeration';
import { fingerprintDependencyManifestSnapshot, isDependencyManifestSnapshotCurrent } from './security/manifestSnapshot';

export function activate(context: vscode.ExtensionContext): void {
	const diagnostics = vscode.languages.createDiagnosticCollection('batats');
	const store = new FindingsStore();
	const baselineStore = new SecurityBaselineStore(context.workspaceState);
	const tree = new FindingsTreeProvider(store);
	const status = vscode.window.createStatusBarItem('batats.status', vscode.StatusBarAlignment.Left, 100);
	const ai = new AiService(context.secrets);
	const previewProvider = new FixPreviewContentProvider();
	const dashboard = new DashboardViewProvider(context.extensionUri, store, context);
	const codeActions = new BatatsCodeActionProvider(store);
	const codeLenses = new BatatsCodeLensProvider(store);
	status.command = 'batats.scanUsingProfile';
	status.show();

	context.subscriptions.push(
		diagnostics,
		store,
		tree,
		status,
		previewProvider,
		dashboard,
		codeActions,
		codeLenses,
		vscode.workspace.registerTextDocumentContentProvider(FIX_PREVIEW_SCHEME, previewProvider),
		vscode.window.registerTreeDataProvider('batats.findings', tree),
		vscode.window.registerWebviewViewProvider('batats.dashboard', dashboard, { webviewOptions: { retainContextWhenHidden: true } }),
		vscode.languages.registerCodeActionsProvider(['python', 'javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'java', 'go'].map((language) => ({ language, scheme: 'file' })), codeActions, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
		vscode.languages.registerCodeLensProvider(['python', 'javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'java', 'go'].map((language) => ({ language, scheme: 'file' })), codeLenses),
	);

	const securityRelevantExtensions = new Set([
		'.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
		'.java', '.go', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg',
		'.conf', '.properties', '.tf', '.tfvars', '.sh', '.ps1', '.xml', '.kts', '.mod', '.lock',
		'.gradle', '.txt',
	]);
	const isSecurityRelevantFile = (uri: vscode.Uri): boolean => {
		const fileName = path.basename(uri.fsPath).toLowerCase();
		return securityRelevantExtensions.has(path.extname(uri.fsPath).toLowerCase())
			|| fileName.startsWith('.env')
			|| fileName.startsWith('dockerfile')
			|| ['requirements.txt', 'pipfile.lock', 'poetry.lock', 'uv.lock', 'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'libs.versions.toml', 'go.mod', 'cargo.lock', 'packages.lock.json', 'composer.lock'].includes(fileName);
	};

	const ensureSavedSecurityDocuments = async (): Promise<boolean> => {
		const dirtyDocuments = vscode.workspace.textDocuments.filter((document) =>
			document.isDirty
			&& document.uri.scheme === 'file'
			&& Boolean(vscode.workspace.getWorkspaceFolder(document.uri))
			&& isSecurityRelevantFile(document.uri),
		);
		if (dirtyDocuments.length === 0) { return true; }
		const choice = await vscode.window.showWarningMessage(
			'BATATS scans the saved workspace state. ' + dirtyDocuments.length
			+ ' supported open file(s) have unsaved changes. Save them before scanning?',
			{ modal: true },
			'Save and Continue',
		);
		if (choice !== 'Save and Continue') { return false; }
		for (const document of dirtyDocuments) {
			if (!(await document.save())) {
				void vscode.window.showErrorMessage('BATATS: A supported file could not be saved. The scan was cancelled to avoid stale results.');
				return false;
			}
		}
		return true;
	};

	const updateStatus = () => {
		const counts = store.counts();
		const total = counts.ERROR + counts.WARNING + counts.INFO;
		status.text = total ? `$(shield) BATATS: ${counts.ERROR} errors, ${counts.WARNING} warnings` : '$(shield) BATATS: Ready';
		status.tooltip = total ? `${total} BATATS finding(s)` : 'BATATS is ready to scan';
	};
	store.onDidChange(updateStatus);
	updateStatus();

	context.subscriptions.push(
		vscode.workspace.onDidChangeTextDocument((event) => {
			if (event.document.uri.scheme === 'file' && store.hasFile(event.document.uri)) {
				store.markChanged(event.document.uri);
			}
		}),
	);

	context.subscriptions.push(
		vscode.workspace.onDidCreateFiles((event) => {
			event.files.filter(isSecurityRelevantFile).forEach((uri) => store.markChanged(uri));
		}),
		vscode.workspace.onDidRenameFiles((event) => {
			event.files.forEach(({ oldUri, newUri }) => {
				store.removeMissingFile(oldUri);
				diagnostics.delete(oldUri);
				if (isSecurityRelevantFile(newUri)) { store.markChanged(newUri); }
			});
		}),
		vscode.workspace.onDidDeleteFiles((event) => {
			event.files.forEach((uri) => {
				store.removeMissingFile(uri);
				diagnostics.delete(uri);
			});
		}),
	);

	const semgrepExecutable = () => vscode.workspace.getConfiguration('batats').get<string>('semgrepPath', 'semgrep');
	const rulesPath = () => path.join(context.extensionPath, 'rules', 'python-security.yml');
	const scan = (targetPath: string, exclude?: string[], signal?: AbortSignal) =>
		scanWithSemgrep({
			executable: semgrepExecutable(),
			rulesPath: rulesPath(),
			targetPath,
			exclude,
			signal,
		});


	const packEnabled = (id: SecurityPackId): boolean => {
		const pack = SECURITY_PACKS.find((item) => item.id === id);
		if (!pack) { return false; }
		return isSecurityPackEnabled(pack, (key, fallback) => vscode.workspace.getConfiguration().get<boolean>(key, fallback));
	};

	const findPackFiles = async (patterns: string[]): Promise<vscode.Uri[]> => {
		const folders = vscode.workspace.workspaceFolders ?? [];
		const excludes = vscode.workspace.getConfiguration('batats').get<string[]>('exclude', []);
		const excludeGlob = excludes.length ? '{' + excludes.join(',') + '}' : undefined;
		const configuredLimit = vscode.workspace.getConfiguration('batats.securityPacks').get<number>('maxFiles', 5000);
		const maxFiles = Math.max(100, Math.min(20000, Number.isFinite(configuredLimit) ? Math.floor(configuredLimit) : 5000));
		const searchLimit = searchLimitWithSentinel(maxFiles);
		const found = await Promise.all(patterns.flatMap((pattern) =>
			folders.map((folder) => vscode.workspace.findFiles(new vscode.RelativePattern(folder, pattern), excludeGlob, searchLimit)),
		));
		const unique = new Map<string, vscode.Uri>();
		for (const group of found) {
			for (const uri of group) { unique.set(uri.toString(), uri); }
		}
		return assertCompleteFileEnumeration([...unique.values()], maxFiles, 'workspace security-pack');
	};

	const refreshPackDiagnostics = async (uris: readonly vscode.Uri[]): Promise<void> => {
		const unique = new Map(uris.map((uri) => [uri.toString(), uri]));
		for (const uri of unique.values()) {
			const findings = store.forFile(uri);
			if (findings.length === 0) {
				diagnostics.delete(uri);
				continue;
			}
			try {
				const document = await vscode.workspace.openTextDocument(uri);
				diagnostics.set(uri, findings.map((finding) => findingToDiagnostic(document, finding)));
			} catch {
				diagnostics.delete(uri);
			}
		}
	};

	const scanLocalTextPack = async (
		packId: 'secrets' | 'infrastructure',
		globs: string[],
		scanner: (source: string, filePath: string) => SemgrepFinding[],
	): Promise<void> => {
		if (!packEnabled(packId)) {
			void vscode.window.showInformationMessage('BATATS: ' + packId + ' pack is disabled in Settings.');
			return;
		}
		const folders = vscode.workspace.workspaceFolders ?? [];
		if (folders.length === 0) { void vscode.window.showWarningMessage('BATATS: Open a workspace before scanning security packs.'); return; }
		if (!(await ensureSavedSecurityDocuments())) { return; }
		let files: vscode.Uri[];
		try {
			files = await findPackFiles(globs);
		} catch (error) {
			const detail = message(error);
			const token = store.beginScan('workspace', 0, packId);
			store.completeScan(token, { error: detail });
			void vscode.window.showErrorMessage('BATATS: ' + detail);
			return;
		}
		const previousUris = store.knownFileUris();
		await vscode.window.withProgress(
			{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Scanning ' + packId + ' pack…', cancellable: true },
			async (progress, progressToken) => {
				const controller = new AbortController();
				const cancellation = progressToken.onCancellationRequested(() => controller.abort());
				const token = store.beginScan('workspace', files.length, packId);
				const entries = new Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>();
				let totalFindings = 0;
				const maxBytesConfig = vscode.workspace.getConfiguration('batats.securityPacks').get<number>('maxFileBytes', 1048576);
				const maxBytes = Math.max(16384, Math.min(5 * 1024 * 1024, Number.isFinite(maxBytesConfig) ? Math.floor(maxBytesConfig) : 1048576));
				try {
					for (const uri of files) { entries.set(uri.toString(), { uri, findings: [] }); }
					for (let index = 0; index < files.length; index++) {
						if (controller.signal.aborted) { throw new SemgrepScannerError('Scan cancelled.', 'cancelled'); }
						const uri = files[index];
						const stat = await vscode.workspace.fs.stat(uri);
						if (stat.size > maxBytes) {
							throw new Error('A file exceeded the configured security scan size limit (' + vscode.workspace.asRelativePath(uri, false) + '). Previous findings were kept; increase maxFileBytes or exclude the file.');
						}
						const bytes = await vscode.workspace.fs.readFile(uri);
						if (bytes.includes(0)) { throw new Error('A binary file was matched by the text scan patterns (' + vscode.workspace.asRelativePath(uri, false) + '). Previous findings were kept.'); }
						const source = Buffer.from(bytes).toString('utf8');
						const entry = entries.get(uri.toString());
						if (entry) {
							entry.findings = scanner(source, uri.fsPath);
							totalFindings += entry.findings.length;
						}
						store.updateScanProgress(token, index + 1, vscode.workspace.asRelativePath(uri, false));
						progress.report({ increment: files.length ? 100 / files.length : 100, message: 'Scanned ' + (index + 1) + ' of ' + files.length + ' files' });
					}
					if (!store.replacePackResults(packId, entries, token)) { return; }
					await refreshPackDiagnostics([...previousUris, ...files]);
					store.completeScan(token);
					const summary = 'BATATS: ' + packId + ' scan completed. ' + totalFindings + ' finding(s) across ' + files.length + ' file(s).';
					void vscode.window.showInformationMessage(summary);
				} catch (error) {
					store.completeScan(token, { error: message(error) });
					if (controller.signal.aborted || (error instanceof SemgrepScannerError && error.kind === 'cancelled')) {
						void vscode.window.showInformationMessage('BATATS: ' + packId + ' scan cancelled. Previous findings were kept.');
					} else {
						void vscode.window.showErrorMessage('BATATS: ' + message(error));
					}
				} finally {
					cancellation.dispose();
					updateStatus();
				}
			},
		);
	};

	const scanLanguagePack = async (
		packId: 'javascript' | 'java' | 'go',
		label: string,
		pattern: string,
		rulesFile: string,
		extensions: string[],
	): Promise<void> => {
		if (!packEnabled(packId)) {
			void vscode.window.showInformationMessage('BATATS: ' + label + ' pack is disabled in Settings.');
			return;
		}
		const folders = vscode.workspace.workspaceFolders ?? [];
		if (folders.length === 0) { void vscode.window.showWarningMessage('BATATS: Open a workspace before scanning ' + label + '.'); return; }
		if (!(await ensureSavedSecurityDocuments())) { return; }
		const excludes = vscode.workspace.getConfiguration('batats').get<string[]>('exclude', []);
		const excludeGlob = excludes.length ? '{' + excludes.join(',') + '}' : undefined;
		const configuredMaxFiles = vscode.workspace.getConfiguration('batats.securityPacks').get<number>('maxFiles', 5000);
		const maxFiles = Math.max(100, Math.min(20000, Number.isFinite(configuredMaxFiles) ? Math.floor(configuredMaxFiles) : 5000));
		let filesByFolder: Array<{ folder: { uri: vscode.Uri; name: string }; files: vscode.Uri[] }>;
		let files: vscode.Uri[];
		try {
			const searchLimit = searchLimitWithSentinel(maxFiles);
			filesByFolder = await Promise.all(folders.map(async (folder) => ({
				folder,
				files: await vscode.workspace.findFiles(new vscode.RelativePattern(folder, pattern), excludeGlob, searchLimit),
			})));
			files = assertCompleteFileEnumeration(filesByFolder.flatMap((item) => item.files), maxFiles, label + ' workspace');
		} catch (error) {
			const detail = message(error);
			const token = store.beginScan('workspace', 0, packId);
			store.completeScan(token, { error: detail });
			void vscode.window.showErrorMessage('BATATS: ' + detail);
			return;
		}
		const previousUris = store.knownFileUris();
		await vscode.window.withProgress(
			{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Scanning ' + label + '…', cancellable: true },
			async (progress, progressToken) => {
				const controller = new AbortController();
				const cancellation = progressToken.onCancellationRequested(() => controller.abort());
				const token = store.beginScan('workspace', files.length, packId);
				const entries = new Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>();
				let totalFindings = 0;
				try {
					for (const uri of files) { entries.set(uri.toString(), { uri, findings: [] }); }
					const languageRulesPath = path.join(context.extensionPath, 'rules', rulesFile);
					let completedFiles = 0;
					for (const { folder, files: folderFiles } of filesByFolder) {
						if (folderFiles.length === 0) { continue; }
						if (controller.signal.aborted) { throw new SemgrepScannerError('Scan cancelled.', 'cancelled'); }
						const findings = await scanWithSemgrep({
							executable: semgrepExecutable(),
							rulesPath: languageRulesPath,
							targetPath: folder.uri.fsPath,
							exclude: excludes,
							signal: controller.signal,
						});
						for (const finding of findings) {
							const filePath = finding.filePath ? resolveSemgrepFindingPath(folder.uri.fsPath, finding.filePath) : folder.uri.fsPath;
							if (!isPathInsideWorkspace(filePath, [folder.uri.fsPath])) { continue; }
							const uri = vscode.Uri.file(filePath);
							const entry = entries.get(uri.toString());
							if (entry) {
								const extension = path.extname(filePath).toLowerCase();
								const technology = extensions.includes(extension) ? (packId === 'javascript' ? (['.ts', '.tsx', '.mts', '.cts'].includes(extension) ? 'TypeScript' : 'JavaScript') : label) : label;
								entry.findings.push({ ...finding, packId, technology });
								totalFindings++;
							}
						}
						completedFiles += folderFiles.length;
						store.updateScanProgress(token, completedFiles, folder.name);
						progress.report({ increment: files.length ? folderFiles.length / files.length * 100 : 100, message: 'Scanned ' + completedFiles + ' of ' + files.length + ' ' + label + ' files' });
					}
					if (!store.replacePackResults(packId, entries, token)) { return; }
					await refreshPackDiagnostics([...previousUris, ...files]);
					store.completeScan(token);
					void vscode.window.showInformationMessage('BATATS: ' + label + ' scan completed. ' + totalFindings + ' finding(s) across ' + files.length + ' file(s).');
				} catch (error) {
					store.completeScan(token, { error: message(error) });
					if (controller.signal.aborted || (error instanceof SemgrepScannerError && error.kind === 'cancelled')) {
						void vscode.window.showInformationMessage('BATATS: ' + label + ' scan cancelled. Previous findings were kept.');
					} else {
						void vscode.window.showErrorMessage('BATATS: ' + message(error));
					}
				} finally {
					cancellation.dispose();
					updateStatus();
				}
			},
		);
	};

	const scanJavaScriptPack = (): Promise<void> => scanLanguagePack(
		'javascript', 'JavaScript/TypeScript', '**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}',
		'javascript-security.yml', ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts'],
	);
	const scanJavaPack = (): Promise<void> => scanLanguagePack(
		'java', 'Java', '**/*.java', 'java-security.yml', ['.java'],
	);
	const scanGoPack = (): Promise<void> => scanLanguagePack(
		'go', 'Go', '**/*.go', 'go-security.yml', ['.go'],
	);

	const isDependencyManifestFile = (uri: vscode.Uri): boolean => {
		const fileName = path.basename(uri.fsPath).toLowerCase();
		return fileName === 'requirements.txt'
			|| fileName.endsWith('.requirements.txt')
			|| fileName === 'package-lock.json'
			|| fileName === 'npm-shrinkwrap.json'
			|| fileName === 'pipfile.lock'
			|| fileName === 'poetry.lock'
			|| fileName === 'uv.lock'
			|| fileName === 'pom.xml'
			|| fileName === 'build.gradle'
			|| fileName === 'build.gradle.kts'
			|| fileName === 'gradle.lockfile'
			|| fileName === 'libs.versions.toml'
			|| fileName === 'go.mod'
			|| fileName === 'cargo.lock'
			|| fileName === 'pnpm-lock.yaml'
			|| fileName === 'yarn.lock'
			|| fileName === 'packages.lock.json'
			|| fileName === 'composer.lock'
			|| fileName.endsWith('.gradle');
	};

	const dependencyManifestPatterns = [
		'**/requirements.txt', '**/*.requirements.txt', '**/package-lock.json', '**/npm-shrinkwrap.json',
		'**/Pipfile.lock', '**/poetry.lock', '**/uv.lock', '**/pom.xml', '**/build.gradle',
		'**/build.gradle.kts', '**/*.gradle', '**/gradle.lockfile', '**/gradle/libs.versions.toml',
		'**/go.mod', '**/Cargo.lock', '**/pnpm-lock.yaml', '**/yarn.lock', '**/packages.lock.json', '**/composer.lock',
	];

	// In-memory evidence binding: risk reports and remediation plans must match the exact manifests last queried.
	let lastSuccessfulScaManifestFingerprint: string | undefined;

	const currentDependencyManifestFingerprint = async (): Promise<string> => {
		const files = await findPackFiles(dependencyManifestPatterns);
		const snapshots: Array<{ path: string; content: Uint8Array }> = [];
		for (const uri of files) {
			const stat = await vscode.workspace.fs.stat(uri);
			if (stat.size > 2 * 1024 * 1024) {
				throw new Error('SCA manifest exceeds 2 MB: ' + vscode.workspace.asRelativePath(uri, false));
			}
			const bytes = await vscode.workspace.fs.readFile(uri);
			if (bytes.length > 2 * 1024 * 1024) {
				throw new Error('SCA manifest changed while it was being read: ' + vscode.workspace.asRelativePath(uri, false));
			}
			if (bytes.includes(0)) {
				throw new Error('Binary dependency manifest refused: ' + vscode.workspace.asRelativePath(uri, false));
			}
			snapshots.push({ path: uri.fsPath, content: bytes });
		}
		return fingerprintDependencyManifestSnapshot(snapshots);
	};

	const ensureScaEvidenceIsCurrent = async (): Promise<boolean> => {
		if (!(await ensureSavedSecurityDocuments())) { return false; }
		if (!lastSuccessfulScaManifestFingerprint) {
			void vscode.window.showWarningMessage('BATATS: No successful OSV scan is bound to the current manifest set. Run Scan Dependency Vulnerabilities (OSV) first.');
			return false;
		}
		try {
			const current = await currentDependencyManifestFingerprint();
			if (!isDependencyManifestSnapshotCurrent(lastSuccessfulScaManifestFingerprint, current)) {
				void vscode.window.showWarningMessage('BATATS: Dependency manifests differ from the last successful OSV scan. Re-run Scan Dependency Vulnerabilities (OSV) and approve a fresh OSV query before reviewing risk or planning fixes.');
				return false;
			}
			return true;
		} catch (error) {
			void vscode.window.showErrorMessage('BATATS: Could not verify the dependency-manifest snapshot. ' + message(error));
			return false;
		}
	};
	const collectSupplyChainGraphs = async (): Promise<SupplyChainGraph[]> => {
		const files = await findPackFiles(dependencyManifestPatterns);
		const graphs: SupplyChainGraph[] = [];
		for (const uri of files) {
			const stat = await vscode.workspace.fs.stat(uri);
			if (stat.size > 2 * 1024 * 1024) { throw new Error('SCA manifest exceeds 2 MB: ' + vscode.workspace.asRelativePath(uri, false)); }
			const bytes = await vscode.workspace.fs.readFile(uri);
			if (bytes.includes(0)) { throw new Error('Binary dependency manifest refused: ' + vscode.workspace.asRelativePath(uri, false)); }
			graphs.push(parseSupplyChainManifest(uri.fsPath, Buffer.from(bytes).toString('utf8')));
		}
		return graphs;
	};

	const scanDependencyPack = async (): Promise<void> => {
		try {
		if (!packEnabled('sca')) {
			void vscode.window.showInformationMessage('BATATS: SCA pack is disabled in Settings.');
			return;
		}
		if ((vscode.workspace.workspaceFolders ?? []).length === 0) {
			void vscode.window.showWarningMessage('BATATS: Open a workspace before scanning dependencies.');
			return;
		}
		if (!(await ensureSavedSecurityDocuments())) { return; }
		const files = await findPackFiles(dependencyManifestPatterns);
		const manifestRevisions = new Map<string, number | undefined>();
		const manifests = new Map<string, { uri: vscode.Uri; dependencies: DependencyRecord[] }>();
		const manifestSnapshots: Array<{ path: string; content: Uint8Array }> = [];
		for (const uri of files) {
			manifestRevisions.set(uri.toString(), store.changeRevision(uri));
			const stat = await vscode.workspace.fs.stat(uri);
			if (stat.size > 2 * 1024 * 1024) { throw new Error('SCA manifest exceeds 2 MB: ' + vscode.workspace.asRelativePath(uri, false)); }
			const bytes = await vscode.workspace.fs.readFile(uri);
			if (bytes.length > 2 * 1024 * 1024) { throw new Error('SCA manifest changed while it was being read: ' + vscode.workspace.asRelativePath(uri, false)); }
			if (bytes.includes(0)) { throw new Error('Binary dependency manifest refused: ' + vscode.workspace.asRelativePath(uri, false)); }
			manifestSnapshots.push({ path: uri.fsPath, content: bytes });
			const source = Buffer.from(bytes).toString('utf8');
			manifests.set(uri.toString(), { uri, dependencies: parseSupplyChainManifest(uri.fsPath, source).components });
		}
		const manifestFingerprint = fingerprintDependencyManifestSnapshot(manifestSnapshots);
		const dependencies = [...manifests.values()].flatMap((item) => item.dependencies);
		const maxDependencies = vscode.workspace.getConfiguration('batats.securityPacks.sca').get<number>('maxDependencies', 5000);
		if (dependencies.length > maxDependencies) {
			void vscode.window.showErrorMessage('BATATS: SCA found ' + dependencies.length + ' exact-pinned dependencies, above the configured limit of ' + maxDependencies + '. Increase the bounded SCA limit or split the workspace.');
			return;
		}
		if (dependencies.length === 0) {
			const token = store.beginScan('workspace', files.length, 'sca');
			const entries = new Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>();
			for (const uri of files) { entries.set(uri.toString(), { uri, findings: [] }); }
			if (!store.replacePackResults('sca', entries, token)) { return; }
			store.completeScan(token);
			lastSuccessfulScaManifestFingerprint = manifestFingerprint;
			for (const uri of files) {
				const revision = manifestRevisions.get(uri.toString());
				if (revision !== undefined) { store.clearChanged(uri, revision); }
			}
			void vscode.window.showInformationMessage('BATATS: No exact-pinned dependencies were found in supported manifests. Version ranges are not guessed.');
			return;
		}
		const preview = dependencies.slice(0, 6).map((item) => item.ecosystem + ' ' + item.name + '@' + item.version).join(', ');
		const accepted = await vscode.window.showWarningMessage(
			'BATATS SCA will send only package names, ecosystems and exact versions to the public OSV vulnerability database. No source code or manifest contents are sent. ' + dependencies.length + ' package(s): ' + preview + (dependencies.length > 6 ? ', …' : ''),
			{ modal: true },
			'Query OSV',
		);
		if (accepted !== 'Query OSV') { return; }

		const previousUris = store.knownFileUris();
		await vscode.window.withProgress(
			{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Querying OSV for dependency risks…', cancellable: true },
			async (progress, progressToken) => {
				const controller = new AbortController();
				const cancellation = progressToken.onCancellationRequested(() => controller.abort());
				const token = store.beginScan('workspace', dependencies.length, 'sca');
				try {
					const requestTimeoutMs = vscode.workspace.getConfiguration('batats.securityPacks.sca').get<number>('requestTimeoutMs', 15_000);
					const findings = await queryOsv(dependencies, { signal: controller.signal, requestTimeoutMs });
					const byManifest = new Map<string, SemgrepFinding[]>();
					for (const finding of findings) {
						const uri = vscode.Uri.file(finding.filePath ?? '');
						const key = uri.toString();
						const values = byManifest.get(key) ?? [];
						values.push(finding);
						byManifest.set(key, values);
					}
					const entries = new Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>();
					for (const manifest of manifests.values()) {
						entries.set(manifest.uri.toString(), { uri: manifest.uri, findings: byManifest.get(manifest.uri.toString()) ?? [] });
					}
					if (!store.replacePackResults('sca', entries, token)) { return; }
					lastSuccessfulScaManifestFingerprint = manifestFingerprint;
					await refreshPackDiagnostics([...previousUris, ...files]);
					for (const uri of files) {
						const revision = manifestRevisions.get(uri.toString());
						if (revision !== undefined) { store.clearChanged(uri, revision); }
					}
					store.updateScanProgress(token, dependencies.length, 'OSV vulnerability query');
					store.completeScan(token);
					void vscode.window.showInformationMessage('BATATS: OSV checked ' + dependencies.length + ' exact dependency version(s) and reported ' + findings.length + ' known vulnerability finding(s).');
				} catch (error) {
					store.completeScan(token, { error: message(error) });
					if (controller.signal.aborted) {
						void vscode.window.showInformationMessage('BATATS: SCA query cancelled. Previous dependency findings were kept.');
					} else {
						void vscode.window.showErrorMessage('BATATS: ' + message(error));
					}
				} finally {
					cancellation.dispose();
					updateStatus();
				}
			},
		);
		} catch (error) {
			void vscode.window.showErrorMessage('BATATS SCA: ' + message(error));
		}
	};

	const reviewSupplyChainRisks = async (): Promise<void> => {
		const workspace = vscode.workspace.workspaceFolders?.[0];
		if (!workspace) { void vscode.window.showWarningMessage('BATATS: Open a workspace before reviewing supply-chain risk intelligence.'); return; }
		if (!(await ensureScaEvidenceIsCurrent())) { return; }
		const findings = store.rawAll().filter((finding) => finding.packId === 'sca' && finding.supplyChainDependency);
		if (findings.length === 0) {
			void vscode.window.showInformationMessage('BATATS: No current SCA findings with structured dependency evidence. Run Scan Dependency Vulnerabilities (OSV) first.');
			return;
		}
		const identifiers = findings.flatMap((finding) => [
			finding.vulnerabilityId ?? '',
			...(finding.vulnerabilityAliases ?? []),
			...(finding.references ?? []),
		]);
		const cveIds = extractCveIds(identifiers);
		if (cveIds.length === 0) {
			void vscode.window.showWarningMessage('BATATS: Current OSV findings contain no CVE identifiers to enrich with CISA KEV or FIRST EPSS. Existing OSV findings were not changed.');
			return;
		}
		const accepted = await vscode.window.showWarningMessage(
			'BATATS will send only ' + cveIds.length + ' CVE identifier(s) to CISA KEV and FIRST EPSS for risk enrichment. No source code, package coordinates, manifest contents, API keys or workspace paths are sent. Continue?',
			{ modal: true },
			'Enrich CVE Intelligence',
		);
		if (accepted !== 'Enrich CVE Intelligence') { return; }
		if (!(await ensureScaEvidenceIsCurrent())) { return; }
		let intelligence: SupplyChainIntelligence | undefined;
		await vscode.window.withProgress(
			{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Enriching supply-chain risk intelligence…', cancellable: true },
			async (progress, token) => {
				const controller = new AbortController();
				const cancellation = token.onCancellationRequested(() => controller.abort());
				try {
					const configuration = vscode.workspace.getConfiguration('batats.securityPacks.sca');
					const timeoutMs = configuration.get<number>('intelligenceRequestTimeoutMs', 12000);
					const maxCves = configuration.get<number>('intelligenceMaxCves', 500);
					const cacheTtlMs = configuration.get<number>('intelligenceCacheTtlMs', 43200000);
					progress.report({ message: 'Querying CISA KEV and FIRST EPSS using CVE identifiers only.' });
					intelligence = await enrichSupplyChainIntelligence(cveIds, {
						signal: controller.signal, requestTimeoutMs: timeoutMs, maxCves, cacheTtlMs,
						cache: {
							get: async (key) => context.globalState.get(key),
							set: async (key, value) => { await context.globalState.update(key, value); },
						},
					});
				} finally {
					cancellation.dispose();
				}
			},
		);
		if (!intelligence) { return; }
		const enrichedIntelligence = intelligence;
		const reportItems: RiskReportItem[] = findings.map((finding) => {
			const dependency = finding.supplyChainDependency!;
			const cveIds = extractCveIds([finding.vulnerabilityId ?? '', ...(finding.vulnerabilityAliases ?? []), ...(finding.references ?? [])]);
			const kevMatches = cveIds.map((id) => enrichedIntelligence.kev[id]).filter((entry): entry is NonNullable<typeof entry> => Boolean(entry));
			const kevEntry = kevMatches.sort((a, b) => (a.dateAdded ?? '').localeCompare(b.dateAdded ?? ''))[0];
			const kev = resolveKevMatchState(cveIds, enrichedIntelligence);
			const epss = cveIds.map((id) => enrichedIntelligence.epss[id]).filter((entry): entry is NonNullable<typeof entry> => Boolean(entry))
				.sort((a, b) => b.epss - a.epss)[0];
			const assessment = assessDependencyRisk({
				severity: finding.severity,
				cveIds,
				kev,
				...(epss ? { epss: epss.epss, epssDate: epss.date } : {}),
				directness: dependency.directness,
				scope: dependency.scope,
				fixedVersion: finding.fixedVersion,
			});
			return {
				name: dependency.name,
				version: dependency.version,
				ecosystem: dependency.ecosystem,
				vulnerabilityId: finding.vulnerabilityId ?? 'OSV vulnerability',
				severity: finding.severity,
				file: vscode.workspace.asRelativePath(finding.uri, false),
				assessment,
				...(finding.fixedVersion ? { fixedVersion: finding.fixedVersion } : {}),
				...(dependency.dependencyPath ? { dependencyPath: dependency.dependencyPath } : {}),
				references: finding.references ?? [],
				cveIds,
				cvssVectors: finding.vulnerabilityCvssVectors ?? [],
				...(kevEntry?.dateAdded ? { kevDateAdded: kevEntry.dateAdded } : {}),
				...(kevEntry?.vendorProject ? { kevVendorProject: kevEntry.vendorProject } : {}),
				...(kevEntry?.product ? { kevProduct: kevEntry.product } : {}),
				...(kevEntry?.knownRansomwareCampaignUse ? { knownRansomwareCampaignUse: kevEntry.knownRansomwareCampaignUse } : {}),
			};
		});
		const graphs = await collectSupplyChainGraphs();
		const dashboardSummary = buildSupplyChainRiskDashboardSummary(reportItems, enrichedIntelligence);
		await dashboard.updateSupplyChainRiskIntelligence(dashboardSummary);
		const report = buildSupplyChainRiskReport(reportItems, enrichedIntelligence, workspace.name, graphs);
		const document = await vscode.workspace.openTextDocument({ content: report, language: 'markdown' });
		await vscode.window.showTextDocument(document, { preview: true });
	};

	const planDependencyRemediation = async (): Promise<void> => {
		const workspace = vscode.workspace.workspaceFolders?.[0];
		if (!workspace) { void vscode.window.showWarningMessage('BATATS: Open a workspace before planning dependency remediation.'); return; }
		if (!(await ensureScaEvidenceIsCurrent())) { return; }
		const findings = store.rawAll().filter((finding) => finding.packId === 'sca' && finding.supplyChainDependency);
		const candidates = findings.flatMap((finding) => {
			const dependency = finding.supplyChainDependency!;
			const base = {
				name: dependency.name, version: dependency.version, ecosystem: dependency.ecosystem,
				vulnerabilityId: finding.vulnerabilityId ?? 'OSV vulnerability',
				manifestPath: dependency.manifestPath, directness: dependency.directness,
				dependencyPath: dependency.dependencyPath, references: finding.references ?? [],
			};
			const versions = finding.fixedVersions ?? (finding.fixedVersion ? [finding.fixedVersion] : []);
			return versions.length > 0
				? versions.map((fixedVersion) => ({ ...base, fixedVersion }))
				: [base];
		});
		const plan = buildSafeRemediationPlan(candidates);
		const report = createRemediationPlanReport(plan, workspace.name);
		const document = await vscode.workspace.openTextDocument({ content: report, language: 'markdown' });
		await vscode.window.showTextDocument(document, { preview: true });
	};

	const scanChangedFile = async (
		uri: vscode.Uri,
		signal: AbortSignal,
	): Promise<{ error?: string; cancelled?: boolean; needsSca?: boolean; added: number; resolved: number }> => {
		const extension = path.extname(uri.fsPath).toLowerCase();
		const fileName = path.basename(uri.fsPath).toLowerCase();
		const isPython = extension === '.py';
		const isJavaScript = ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts'].includes(extension);
		const isJava = extension === '.java';
		const isGo = extension === '.go';
		const isDependencyManifest = isDependencyManifestFile(uri);
		const changeRevisionAtStart = store.changeRevision(uri);
		let added = 0;
		let resolved = 0;
		let scannedAny = false;

		if (signal.aborted) { return { cancelled: true, added, resolved }; }

		if (isPython && vscode.workspace.getConfiguration('batats.securityPacks').get<boolean>('python.enabled', true)) {
			const document = await vscode.workspace.openTextDocument(uri);
			const result = await scanFileWithStatus(document, signal);
			if (result.cancelled) { return { cancelled: true, added, resolved }; }
			if (result.error) { return { error: result.error, added, resolved }; }
			added += store.lastDelta.added;
			resolved += store.lastDelta.resolved;
			scannedAny = true;
		}

		const textEligible = /\.(?:py|js|jsx|mjs|cjs|ts|tsx|mts|cts|java|go|json|ya?ml|toml|ini|cfg|conf|properties|tf|tfvars|sh|ps1|xml|gradle|txt)$/i.test(uri.fsPath)
			|| fileName.startsWith('.env')
			|| fileName.startsWith('dockerfile');
		if (textEligible && packEnabled('secrets')) {
			const maxBytes = Math.max(16384, Math.min(5 * 1024 * 1024, vscode.workspace.getConfiguration('batats.securityPacks').get<number>('maxFileBytes', 1048576)));
			const stat = await vscode.workspace.fs.stat(uri);
			if (stat.size > maxBytes) { return { error: 'File exceeds the configured security pack size limit.', added, resolved }; }
			const bytes = await vscode.workspace.fs.readFile(uri);
			if (bytes.includes(0)) { return { error: 'Binary file was not re-scanned as text.', added, resolved }; }
			const source = Buffer.from(bytes).toString('utf8');
			store.replacePackFile('secrets', uri, scanSecrets(source, uri.fsPath));
			added += store.lastDelta.added;
			resolved += store.lastDelta.resolved;
			scannedAny = true;

			if (packEnabled('infrastructure') && isInfrastructureFile(uri.fsPath)) {
				store.replacePackFile('infrastructure', uri, scanInfrastructure(source, uri.fsPath));
				added += store.lastDelta.added;
				resolved += store.lastDelta.resolved;
				scannedAny = true;
			}
		} else if (packEnabled('infrastructure') && isInfrastructureFile(uri.fsPath)) {
			const bytes = await vscode.workspace.fs.readFile(uri);
			const source = Buffer.from(bytes).toString('utf8');
			store.replacePackFile('infrastructure', uri, scanInfrastructure(source, uri.fsPath));
			added += store.lastDelta.added;
			resolved += store.lastDelta.resolved;
			scannedAny = true;
		}

		if (isJavaScript && packEnabled('javascript')) {
			const targetFindings = await scanWithSemgrep({
				executable: semgrepExecutable(),
				rulesPath: path.join(context.extensionPath, 'rules', 'javascript-security.yml'),
				targetPath: uri.fsPath,
				signal,
			});
			store.replacePackFile('javascript', uri, targetFindings.map((finding) => ({
				...finding,
				filePath: uri.fsPath,
				technology: ['.ts', '.tsx', '.mts', '.cts'].includes(extension) ? 'TypeScript' : 'JavaScript',
			})));
			added += store.lastDelta.added;
			resolved += store.lastDelta.resolved;
			scannedAny = true;
		}

		if ((isJava || isGo) && packEnabled(isJava ? 'java' : 'go')) {
			const packId = isJava ? 'java' : 'go';
			const rulesFile = isJava ? 'java-security.yml' : 'go-security.yml';
			const targetFindings = await scanWithSemgrep({
				executable: semgrepExecutable(),
				rulesPath: path.join(context.extensionPath, 'rules', rulesFile),
				targetPath: uri.fsPath,
				signal,
			});
			store.replacePackFile(packId, uri, targetFindings.map((finding) => ({ ...finding, filePath: uri.fsPath, packId, technology: isJava ? 'Java' : 'Go' })));
			added += store.lastDelta.added;
			resolved += store.lastDelta.resolved;
			scannedAny = true;
		}

		await refreshPackDiagnostics([uri]);
		if (isDependencyManifest && packEnabled('sca')) {
			store.markChanged(uri);
			return { needsSca: true, added, resolved };
		}
		if (scannedAny && changeRevisionAtStart !== undefined) {
			store.clearChanged(uri, changeRevisionAtStart);
		}
		return { added, resolved, ...(scannedAny ? {} : { error: 'No enabled security pack supports this changed file type.' }) };
	};

	const saveHistoricalReports = async (): Promise<void> => {
		const workspace = vscode.workspace.workspaceFolders?.[0];
		if (!workspace) { void vscode.window.showWarningMessage('BATATS: Open a workspace before saving historical reports.'); return; }
		const reportDirectory = vscode.Uri.joinPath(workspace.uri, '.batats', 'reports');
		await vscode.workspace.fs.createDirectory(reportDirectory);
		const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
		const scope = (vscode.workspace.workspaceFolders ?? []).map((folder) => folder.name).join(', ') || 'No workspace';
		const comparison = baselineStore.compare(store.rawAll());
		const report = createReport(store, scope, comparison);
		const html = createHtmlReport(store, scope, comparison);
		const sarif = JSON.stringify(createSarifLog(store.rawAll(), vscode.workspace.workspaceFolders ?? [], store.lastScan), null, 2);
		const outputs: Array<[string, string]> = [
			['.json', report.json],
			['.md', report.markdown],
			['.html', html],
			['.sarif', sarif],
		];
		for (const [extension, content] of outputs) {
			const target = vscode.Uri.joinPath(reportDirectory, 'batats-' + timestamp + extension);
			await vscode.workspace.fs.writeFile(target, Buffer.from(content, 'utf8'));
		}
		void vscode.window.showInformationMessage('BATATS: Saved 4 historical reports to .batats/reports.');
	};

	const openHistoricalReports = async (): Promise<void> => {
		const workspace = vscode.workspace.workspaceFolders?.[0];
		if (!workspace) { void vscode.window.showWarningMessage('BATATS: Open a workspace before opening report history.'); return; }
		const reportDirectory = vscode.Uri.joinPath(workspace.uri, '.batats', 'reports');
		let entries: [string, vscode.FileType][];
		try {
			entries = await vscode.workspace.fs.readDirectory(reportDirectory);
		} catch {
			void vscode.window.showInformationMessage('BATATS: No historical reports have been saved in this workspace yet.');
			return;
		}
		const files = entries.filter((entry) => entry[1] === vscode.FileType.File && /\.(?:json|md|html|sarif)$/i.test(entry[0]));
		if (files.length === 0) { void vscode.window.showInformationMessage('BATATS: Report history is empty.'); return; }
		const choice = await vscode.window.showQuickPick(
			files.sort((left, right) => right[0].localeCompare(left[0])).map(([name]) => ({ label: name, uri: vscode.Uri.joinPath(reportDirectory, name) })),
			{ placeHolder: 'Choose a historical BATATS report' },
		);
		if (!choice) { return; }
		if (choice.uri.path.toLowerCase().endsWith('.html')) {
			await vscode.env.openExternal(choice.uri);
			return;
		}
		const document = await vscode.workspace.openTextDocument(choice.uri);
		await vscode.window.showTextDocument(document, { preview: true });
	};

	const showBaselineComparison = async (): Promise<void> => {
		const comparison = baselineStore.compare(store.rawAll());
		if (!comparison.hasBaseline) {
			void vscode.window.showWarningMessage('BATATS: No saved baseline exists. Run Save Security Baseline first.');
			return;
		}
		const lines = [
			'# BATATS Baseline Comparison',
			'',
			'Baseline created: ' + comparison.baselineCreatedAt,
			'',
			'- New findings: ' + comparison.added.length,
			'- Resolved findings: ' + comparison.resolved.length,
			'- Unchanged findings: ' + comparison.unchanged,
			'',
			'## New Findings',
			'',
			...(comparison.added.length ? comparison.added.map((item) => '- **' + item.severity + '** [' + item.packId + '] ' + item.ruleId + ' — ' + item.file + ':' + item.line + ' — ' + item.message) : ['None.']),
			'',
			'## Resolved Findings',
			'',
			...(comparison.resolved.length ? comparison.resolved.map((item) => '- **' + item.severity + '** [' + item.packId + '] ' + item.ruleId + ' — ' + item.file + ':' + item.line + ' — ' + item.message) : ['None.']),
		];
		const document = await vscode.workspace.openTextDocument({ content: lines.join('\n'), language: 'markdown' });
		await vscode.window.showTextDocument(document, { preview: true });
	};

const scanEnabledSecurityPacks = async (): Promise<void> => {
		const startedAt = new Date().toISOString();
		const changedAtStart = store.changedSnapshot();
		const pythonEnabled = vscode.workspace.getConfiguration('batats.securityPacks').get<boolean>('python.enabled', true);
		const active = SECURITY_PACKS.filter((pack) => pack.id !== 'sca'
			&& isSecurityPackEnabled(pack, (key, fallback) => vscode.workspace.getConfiguration().get<boolean>(key, fallback)));
		const outcomes: PackScanOutcome[] = [];

		const runAndCapture = async (packId: string, action: () => PromiseLike<unknown>): Promise<void> => {
			const previousScan = store.lastScan;
			try {
				await action();
			} catch (error) {
				outcomes.push({ packId, status: 'failed', filesScanned: 0, error: message(error) });
				return;
			}
			const result = store.lastScan;
			if (!result || result === previousScan) {
				outcomes.push({ packId, status: 'failed', filesScanned: 0, error: 'Scanner did not produce a fresh scan result.' });
				return;
			}
			outcomes.push({
				packId,
				status: result.status === 'complete' ? 'complete' : 'failed',
				filesScanned: result.filesScanned,
				...(result.error ? { error: result.error } : {}),
			});
		};

		if (pythonEnabled) {
			await runAndCapture('python-sast', () => vscode.commands.executeCommand('batats.scanWorkspace'));
		} else {
			outcomes.push({ packId: 'python-sast', status: 'skipped', filesScanned: 0, reason: 'Disabled in settings.' });
		}

		for (const pack of active) {
			if (pack.id === 'secrets') {
				await runAndCapture(pack.id, () => scanLocalTextPack('secrets', ['**/*.{py,js,jsx,mjs,cjs,ts,tsx,mts,cts,java,go,json,yaml,yml,toml,ini,cfg,conf,properties,tf,tfvars,sh,ps1,xml,gradle,txt}', '**/.env*', '**/Dockerfile*'], scanSecrets));
			} else if (pack.id === 'infrastructure') {
				await runAndCapture(pack.id, () => scanLocalTextPack('infrastructure', ['**/Dockerfile*', '**/*.tf', '**/*.tfvars', '**/*.yaml', '**/*.yml'], scanInfrastructure));
			} else if (pack.id === 'javascript') {
				await runAndCapture(pack.id, () => scanJavaScriptPack());
			} else if (pack.id === 'java') {
				await runAndCapture(pack.id, () => scanJavaPack());
			} else if (pack.id === 'go') {
				await runAndCapture(pack.id, () => scanGoPack());
			}
		}

		for (const packId of ['secrets', 'infrastructure', 'javascript', 'java', 'go']) {
			if (!active.some((pack) => pack.id === packId)) {
				outcomes.push({ packId, status: 'skipped', filesScanned: 0, reason: 'Disabled in settings.' });
			}
		}
		outcomes.push({ packId: 'sca', status: 'skipped', filesScanned: 0, reason: 'Requires a separate explicit OSV network-consent action.' });

		store.recordUnifiedScan(startedAt, outcomes);
		const failed = outcomes.filter((result) => result.status === 'failed');
		const hasCompletedLocalPack = outcomes.some((result) => result.status === 'complete');
		if (failed.length === 0 && hasCompletedLocalPack) {
			for (const { uri, revision } of changedAtStart) {
				if (packEnabled('sca') && isDependencyManifestFile(uri)) { continue; }
				store.clearChanged(uri, revision);
			}
		}
		if (failed.length || outcomes.every((result) => result.status !== 'complete')) {
			const detail = failed.length
				? 'Incomplete packs: ' + failed.map((item) => item.packId).join(', ') + '. Previous successful results were preserved.'
				: 'No enabled local security pack completed.';
			void vscode.window.showWarningMessage('BATATS: Unified workspace scan is incomplete. ' + detail + ' The dashboard signal is unavailable.');
		} else {
			void vscode.window.showInformationMessage('BATATS: Unified workspace scan completed. Enabled local packs were checked; SCA remains a separate consent-gated scan.');
		}
	};

	const scanFileWithStatus = async (document: vscode.TextDocument, signal?: AbortSignal): Promise<{ findings?: SemgrepFinding[]; error?: string; cancelled?: boolean }> => {
		const profile = resolveFixLanguage(document.languageId, document.fileName);
		if (!profile) {
			return { error: 'BATATS has no single-file SAST profile for this language. Supported languages are Python, JavaScript/TypeScript, Java and Go.' };
		}
		if (!vscode.workspace.getWorkspaceFolder(document.uri) || document.isUntitled) {
			return { error: 'Save a supported source file in an open workspace before scanning.' };
		}
		const profileEnabled = profile.packId === 'python-sast'
			? vscode.workspace.getConfiguration('batats.securityPacks').get<boolean>('python.enabled', true)
			: packEnabled(profile.packId as SecurityPackId);
		if (!profileEnabled) {
			return { error: 'The ' + profile.label + ' SAST pack is disabled. Enable it before scanning or applying an AI fix.' };
		}
		if (document.isDirty && !(await document.save())) {
			return { error: 'Scan cancelled because the file could not be saved.' };
		}
		const token = store.beginScan('file', 1, profile.packId);
		status.text = '$(sync~spin) BATATS: Scanning…';
		try {
			const rawFindings = await scanWithSemgrep({
				executable: semgrepExecutable(),
				rulesPath: path.join(context.extensionPath, 'rules', profile.rulesFile),
				targetPath: document.uri.fsPath,
				signal,
			});
			const technology = profile.language === 'typescript' ? 'TypeScript' : profile.label;
			const findings = rawFindings.map((finding) => ({ ...finding, packId: profile.packId, technology, filePath: document.uri.fsPath }));
			store.updateScanProgress(token, 1, vscode.workspace.asRelativePath(document.uri, false));
			if (!store.replacePackFile(profile.packId, document.uri, findings, token)) {
				return { findings };
			}
			await refreshPackDiagnostics([document.uri]);
			store.completeScan(token);
			return { findings };
		} catch (error) {
			if (error instanceof SemgrepScannerError && error.kind === 'cancelled') {
				store.completeScan(token, { error: 'Scan cancelled.' });
				return { cancelled: true };
			}
			const errorMessage = message(error);
			store.completeScan(token, { error: errorMessage });
			return { error: errorMessage };
		} finally {
			updateStatus();
		}
	};

	const scanFile = async (document: vscode.TextDocument, signal?: AbortSignal): Promise<SemgrepFinding[] | undefined> => {
		const result = await scanFileWithStatus(document, signal);
		if (result.cancelled) {
			void vscode.window.showInformationMessage('BATATS: Scan cancelled. Previous findings were kept.');
			return undefined;
		}
		if (result.error) {
			void vscode.window.showErrorMessage(`BATATS: ${result.error}`);
			return undefined;
		}
		return result.findings;
	};

	const activeDocument = () => vscode.window.activeTextEditor?.document;
	const selectedFinding = (value?: FindingNode | StoredFinding) => (value instanceof FindingNode ? value.finding : value);
	const openFinding = async (value?: FindingNode | StoredFinding) => {
		const finding = selectedFinding(value);
		if (!finding) {
			return;
		}
		const document = await vscode.workspace.openTextDocument(finding.uri);
		const editor = await vscode.window.showTextDocument(document);
		const position = new vscode.Position(Math.max(0, finding.start.line - 1), Math.max(0, finding.start.column - 1));
		editor.selection = new vscode.Selection(position, position);
		editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
	};

	const consent = async (label: string): Promise<boolean> => {
		const provider = ai.provider();
		const choice = await vscode.window.showWarningMessage(
			`${label} sends the displayed finding context and a minimal source snippet externally to ${provider.id} (${provider.model}). Review your provider's privacy policy.`,
			{ modal: true },
			'Continue',
		);
		return choice === 'Continue';
	};


	// Register read-only, local-first tools for VS Code Copilot Agent mode.
	registerCopilotTools(context, {
		store,
		diagnostics,
		rulesPath,
		additionalRulesPaths: () => ['javascript-security.yml', 'java-security.yml', 'go-security.yml'].map((name) => path.join(context.extensionPath, 'rules', name)),
		semgrepExecutable,
	});

	context.subscriptions.push(
		vscode.commands.registerCommand('batats.scanCurrentFile', async () => {
			const document = activeDocument();
			if (!document) {
				void vscode.window.showErrorMessage('BATATS: Open a supported Python, JavaScript/TypeScript, Java or Go file before starting a scan.');
				return;
			}
			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Scanning current file…', cancellable: true },
				async (_, progressToken) => {
					const controller = new AbortController();
					const cancellation = progressToken.onCancellationRequested(() => controller.abort());
					try {
						const findings = await scanFile(document, controller.signal);
						if (findings) {
							void vscode.window.showInformationMessage(
								findings.length ? `BATATS: Found ${findings.length} issue(s).` : 'BATATS: No issues were detected by the currently enabled BATATS rules.',
							);
						}
					} finally {
						cancellation.dispose();
					}
				},
			);
		}),
		vscode.commands.registerCommand('batats.scanWorkspace', async (selectedFolderUri?: vscode.Uri) => {
			if (!vscode.workspace.getConfiguration('batats.securityPacks').get<boolean>('python.enabled', true)) {
				void vscode.window.showInformationMessage('BATATS: Python SAST is disabled in Security Packs settings.');
				return;
			}
			const workspaceFolders = vscode.workspace.workspaceFolders ?? [];
			if (!(await ensureSavedSecurityDocuments())) { return; }
			if (selectedFolderUri && !workspaceFolders.some((folder) => isPathInsideWorkspace(selectedFolderUri.fsPath, [folder.uri.fsPath]))) {
				void vscode.window.showErrorMessage('BATATS: The selected folder must be inside an open workspace folder.');
				return;
			}
			const folders = selectedFolderUri
				? [{ uri: selectedFolderUri, name: path.basename(selectedFolderUri.fsPath), index: 0 }]
				: workspaceFolders;
			if (!folders.length) {
				void vscode.window.showErrorMessage('BATATS: Open a workspace folder before scanning.');
				return;
			}
			const excludes = vscode.workspace.getConfiguration('batats').get<string[]>('exclude', []);
			const excludeGlob = excludes.length ? `{${excludes.join(',')}}` : undefined;
			const configuredLimit = vscode.workspace.getConfiguration('batats.securityPacks').get<number>('maxFiles', 5000);
			const maxFiles = Math.max(100, Math.min(20000, Number.isFinite(configuredLimit) ? Math.floor(configuredLimit) : 5000));
			let filesByFolder: Array<{ folder: { uri: vscode.Uri; name: string }; files: vscode.Uri[] }>;
			let files: vscode.Uri[];
			try {
				const searchLimit = searchLimitWithSentinel(maxFiles);
				filesByFolder = await Promise.all(folders.map(async (folder) => ({
					folder,
					files: await vscode.workspace.findFiles(new vscode.RelativePattern(folder, '**/*.py'), excludeGlob, searchLimit),
				})));
				files = assertCompleteFileEnumeration(filesByFolder.flatMap((entry) => entry.files), maxFiles, 'Python SAST workspace');
			} catch (error) {
				const detail = message(error);
				const token = store.beginScan(selectedFolderUri ? 'folder' : 'workspace', 0);
				store.completeScan(token, { error: detail });
				void vscode.window.showErrorMessage('BATATS: ' + detail);
				return;
			}
			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: selectedFolderUri ? 'BATATS: Scanning selected folder…' : 'BATATS: Scanning workspace…', cancellable: true },
				async (progress, progressToken) => {
					const controller = new AbortController();
					const cancellation = progressToken.onCancellationRequested(() => controller.abort());
					const token = store.beginScan(selectedFolderUri ? 'folder' : 'workspace', files.length);
					const entries = new Map<string, { uri: vscode.Uri; findings: SemgrepFinding[] }>();
					status.text = selectedFolderUri ? '$(sync~spin) BATATS: Scanning folder…' : '$(sync~spin) BATATS: Scanning workspace…';
					try {
						for (const file of files) {
							entries.set(file.toString(), { uri: file, findings: [] });
						}
						const allFindings: SemgrepFinding[] = [];
						let completedFiles = 0;
						for (const { folder, files: folderFiles } of filesByFolder) {
							if (!folderFiles.length) {
								continue;
							}
							if (controller.signal.aborted) {
								throw new SemgrepScannerError('Semgrep scan was cancelled.', 'cancelled');
							}
							store.updateScanProgress(token, completedFiles, folder.name);
							progress.report({ increment: 0, message: 'Semgrep is analysing ' + folder.name + ' (' + folderFiles.length + ' Python files)' });
							const folderFindings = await scan(folder.uri.fsPath, excludes, controller.signal);
							completedFiles += folderFiles.length;
							store.updateScanProgress(token, completedFiles, folder.name);
							progress.report({ increment: files.length ? (folderFiles.length / files.length) * 100 : 0, message: 'Scanned ' + completedFiles + ' of ' + files.length + ' Python files' });
							for (const finding of folderFindings) {
								const filePath = finding.filePath
									? resolveSemgrepFindingPath(folder.uri.fsPath, finding.filePath)
									: folder.uri.fsPath;
								if (!isPathInsideWorkspace(filePath, [folder.uri.fsPath])) {
									continue;
								}
								const uri = vscode.Uri.file(filePath);
								const entry = entries.get(uri.toString());
								if (!entry) {
									continue;
								}
								entry.findings.push(finding);
								allFindings.push(finding);
							}
						}
						const previouslyKnownInScope = selectedFolderUri
							? store.knownFileUris().filter((uri) => isPathInsideWorkspace(uri.fsPath, [selectedFolderUri.fsPath]))
							: store.knownFileUris();
						if (!store.replaceWorkspace(entries, token, !selectedFolderUri, selectedFolderUri)) {
							return;
						}
						await refreshPackDiagnostics([...previouslyKnownInScope, ...files]);
						store.completeScan(token);
						const count = allFindings.length;
						const scanLabel = selectedFolderUri ? 'selected folder' : 'workspace';
						void vscode.window.showInformationMessage(
							files.length === 0
								? 'BATATS: No supported Python files were found in the selected folder; previous folder findings were cleared.'
								: count
									? `BATATS: ${scanLabel} scan found ${count} issue(s) in ${files.length} Python file(s) across ${folders.length} folder(s).`
									: `BATATS: No issues were detected by the currently enabled BATATS rules in ${files.length} Python file(s) in the ${scanLabel}.`,
						);
					} catch (error) {
						if (error instanceof SemgrepScannerError && error.kind === 'cancelled') {
							store.completeScan(token, { error: 'Scan cancelled.' });
							void vscode.window.showInformationMessage('BATATS: Workspace scan cancelled. Previous findings were kept.');
							return;
						}
						store.completeScan(token, { error: message(error) });
						void vscode.window.showErrorMessage(`BATATS: ${message(error)}`);
					} finally {
						cancellation.dispose();
						updateStatus();
					}
				},
			);
		}),

		vscode.commands.registerCommand('batats.openDashboard', () => vscode.commands.executeCommand('workbench.view.extension.batats')),
		vscode.commands.registerCommand('batats.scanFolder', async () => {
			const folders = vscode.workspace.workspaceFolders ?? [];
			if (!folders.length) { void vscode.window.showWarningMessage('BATATS: Open a workspace folder first.'); return; }
			const selected = await vscode.window.showOpenDialog({
				canSelectFiles: false,
				canSelectFolders: true,
				canSelectMany: false,
				openLabel: 'Scan selected folder',
				title: 'BATATS: Select a folder inside the current workspace',
			});
			const uri = selected?.[0];
			if (!uri) { return; }
			if (!folders.some((folder) => isPathInsideWorkspace(uri.fsPath, [folder.uri.fsPath]))) {
				void vscode.window.showErrorMessage('BATATS: Choose a folder inside an open workspace folder.');
				return;
			}
			await vscode.commands.executeCommand('batats.scanWorkspace', uri);
		}),
		vscode.commands.registerCommand('batats.selectScanProfile', async () => {
			const selected = await vscode.window.showQuickPick([
				{ label: 'Quick — active supported source file', value: 'quick' },
				{ label: 'Workspace — all enabled security packs', value: 'workspace' },
			], { placeHolder: 'Choose the default BATATS scan profile' });
			if (selected) {
				await vscode.workspace.getConfiguration('batats').update('scanProfile', selected.value, vscode.ConfigurationTarget.Global);
				void vscode.window.showInformationMessage('BATATS: Default scan profile set to ' + selected.value + '.');
			}
		}),
		vscode.commands.registerCommand('batats.rescanChangedFiles', async () => {
			if (!(await ensureSavedSecurityDocuments())) { return; }
			const changed = store.changedFiles();
			if (!changed.length) {
				void vscode.window.showInformationMessage('BATATS: No previously scanned files have changed.');
				return;
			}
			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Re-scanning changed files…', cancellable: true },
				async (progress, progressToken) => {
					const controller = new AbortController();
					const cancellation = progressToken.onCancellationRequested(() => controller.abort());
					let completed = 0;
					let failed = 0;
					let added = 0;
					let resolved = 0;
					let needsScaRescan = false;
					try {
						for (const uri of changed) {
							if (controller.signal.aborted) { break; }
							try {
								const result = await scanChangedFile(uri, controller.signal);
								if (result.cancelled) { break; }
								if (result.error) { failed++; }
								if (result.needsSca) { needsScaRescan = true; }
								added += result.added;
								resolved += result.resolved;
							} catch {
								failed++;
							}
							completed++;
							progress.report({
								increment: changed.length ? 100 / changed.length : 0,
								message: 'Re-scanned ' + completed + ' of ' + changed.length + ' changed files',
							});
						}
						store.setLastDelta({ added, resolved });
						if (needsScaRescan && !controller.signal.aborted) {
							void vscode.window.showInformationMessage('BATATS: Dependency manifests changed. SCA requires a fresh OSV consent prompt.');
							await scanDependencyPack();
						}
						void vscode.window.showInformationMessage(
							'BATATS: Changed-file re-scan finished. ' + completed + ' processed, ' + failed + ' failed, '
							+ store.changedFiles().length + ' still pending. New: ' + added + ', resolved: ' + resolved + '.',
						);
					} finally {
						cancellation.dispose();
					}
				},
			);
		}),
		vscode.commands.registerCommand('batats.scanUsingProfile', () => {
			const profile = vscode.workspace.getConfiguration('batats').get<string>('scanProfile', 'workspace');
			return vscode.commands.executeCommand(profile === 'quick' ? 'batats.scanCurrentFile' : 'batats.scanSecurityPacks');
		}),
		vscode.commands.registerCommand('batats.showAiUsage', () => {
			const usage = ai.usageSummary;
			const last = ai.lastUsage;
			void vscode.window.showInformationMessage(
				'BATATS AI session usage — requests: ' + usage.requests
				+ ', failures: ' + usage.failures
				+ ', tokens (reported by provider): ' + usage.totalTokens
				+ ', average latency: ' + usage.averageLatencyMs + ' ms'
				+ (last?.totalTokens === undefined ? '' : ', last request tokens: ' + last.totalTokens),
			);
		}),
		vscode.commands.registerCommand('batats.checkSemgrepEnvironment', async () => {
			try {
				const version = await getSemgrepVersion(semgrepExecutable());
				if (isSemgrepVersionAtLeast(version)) {
					void vscode.window.showInformationMessage('BATATS: Semgrep ' + version + ' is available and meets the tested baseline ' + TESTED_SEMGREP_BASELINE + '.');
				} else {
					void vscode.window.showWarningMessage('BATATS: Semgrep ' + version + ' is older than the tested baseline ' + TESTED_SEMGREP_BASELINE + '. Upgrade Semgrep before relying on the latest BATATS rules.');
				}
			} catch (error) {
				void vscode.window.showErrorMessage('BATATS: ' + message(error));
			}
		}),
		vscode.commands.registerCommand('batats.refreshFindings', () => tree.refresh()),
		vscode.commands.registerCommand('batats.clearCurrentFileFindings', () => {
			const document = activeDocument();
			if (document) {
				store.clearFile(document.uri);
				diagnostics.delete(document.uri);
			}
		}),
		vscode.commands.registerCommand('batats.clearAllFindings', () => {
			store.clear();
			diagnostics.clear();
		}),
		vscode.commands.registerCommand('batats.filterFindings', async () => {
			const choice = await vscode.window.showQuickPick(['Clear filters', 'Errors', 'Warnings', 'Information', 'Category: security']);
			if (!choice || choice === 'Clear filters') {
				store.clearFilter();
			} else if (choice.startsWith('Category')) {
				store.setFilter({ category: 'security' });
			} else {
				store.setFilter({ severity: choice === 'Errors' ? 'ERROR' : choice === 'Warnings' ? 'WARNING' : 'INFO' });
			}
		}),
		vscode.commands.registerCommand('batats.openFinding', openFinding),
		vscode.commands.registerCommand('batats.showFindingDetails', async (value?: FindingNode | StoredFinding) => {
			const finding = selectedFinding(value);
			if (!finding) {
				return;
			}
			const text = `## ${finding.ruleId}\n\n${finding.message}\n\n- Severity: ${finding.severity}\n- CWE: ${finding.cwe ?? 'Not provided'}\n- Confidence: ${finding.confidence ?? 'Not provided'}\n- Location: ${finding.uri.fsPath}:${finding.start.line}`;
			const document = await vscode.workspace.openTextDocument({ content: text, language: 'markdown' });
			await vscode.window.showTextDocument(document, { preview: true });
		}),
		vscode.commands.registerCommand('batats.configureAi', async () => {
			try {
				await ai.configure();
				void vscode.window.showInformationMessage('BATATS: AI provider configured.');
			} catch (error) {
				void vscode.window.showWarningMessage(`BATATS: ${message(error)}`);
			}
		}),
		vscode.commands.registerCommand('batats.configureGroqKey', async () => {
			try {
				await ai.configure('groq');
				void vscode.window.showInformationMessage('BATATS: Groq API key configured.');
			} catch (error) {
				void vscode.window.showWarningMessage(`BATATS: ${message(error)}`);
			}
		}),
		vscode.commands.registerCommand('batats.configureOpenRouterKey', async () => {
			try {
				await ai.configure('openrouter');
				void vscode.window.showInformationMessage('BATATS: OpenRouter API key configured.');
			} catch (error) {
				void vscode.window.showWarningMessage(`BATATS: ${message(error)}`);
			}
		}),
		vscode.commands.registerCommand('batats.switchAiProvider', async () => {
			const provider = await ai.switchProvider();
			if (provider) {
				void vscode.window.showInformationMessage(`BATATS: Switched to ${provider}. Source will only be sent after fresh consent.`);
			}
		}),
		vscode.commands.registerCommand('batats.testAiConnection', async () => {
			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Testing AI provider…', cancellable: true },
				async (_, token) => {
					try {
						const provider = await ai.testConnection(token);
						void vscode.window.showInformationMessage(`BATATS: ${provider} connection succeeded.`);
					} catch (error) {
						void vscode.window.showErrorMessage(`BATATS: ${message(error)}`);
					}
				},
			);
		}),
		vscode.commands.registerCommand('batats.removeAiKey', async () => {
			await ai.removeKey();
			void vscode.window.showInformationMessage('BATATS: AI API key removed.');
		}),
		vscode.commands.registerCommand('batats.checkAiConfiguration', async () => {
			const statusResult = await ai.checkConfiguration();
			void vscode.window.showInformationMessage(
				statusResult.configured
					? `BATATS: ${statusResult.provider.id} (${statusResult.provider.model}) is configured.`
					: `BATATS: ${statusResult.provider.id} is not configured.`,
			);
		}),
		vscode.commands.registerCommand('batats.explainFinding', async (value?: FindingNode | StoredFinding) => {
			const finding = selectedFinding(value);
			if (!finding || !(await consent('Explain Finding with AI'))) {
				return;
			}
			const document = await vscode.workspace.openTextDocument(finding.uri);
			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Generating security explanation…', cancellable: true },
				async (_, token) => {
					try {
						const explanation = await ai.explain(finding, document, token);
						const markdown = Object.entries(explanation)
							.map(([key, text]) => `## ${key.replace(/([A-Z])/g, ' $1')}\n\n${text}`)
							.join('\n\n');
						const response = await vscode.workspace.openTextDocument({ content: markdown, language: 'markdown' });
						await vscode.window.showTextDocument(response, { preview: true });
					} catch (error) {
						void vscode.window.showErrorMessage(`BATATS: ${message(error)}`);
					}
				},
			);
		}),
		vscode.commands.registerCommand('batats.generateSecureFix', async (value?: FindingNode | StoredFinding) => {
			const finding = selectedFinding(value);
			if (!finding) { return; }
			const pathError = validateWorkspaceFileUri(finding.uri);
			if (pathError) {
				void vscode.window.showErrorMessage(`BATATS: ${pathError}`);
				return;
			}
			const document = await vscode.workspace.openTextDocument(finding.uri);
			const language = resolveFixLanguage(document.languageId, document.fileName);
			if (!language) {
				void vscode.window.showErrorMessage('BATATS: No language-specific AI fix validator is registered for this file type.');
				return;
			}
			if (finding.packId && finding.packId !== language.packId) {
				void vscode.window.showErrorMessage('BATATS: The selected finding does not match this file language security pack.');
				return;
			}
			if (document.isDirty) {
				void vscode.window.showWarningMessage('BATATS: Save the file before generating a fix. The selected finding must match the saved source.');
				return;
			}
			const refreshed = await scanFileWithStatus(document);
			if (refreshed.error || refreshed.cancelled || !refreshed.findings) {
				void vscode.window.showErrorMessage('BATATS: Could not revalidate the selected finding before preparing an AI fix. ' + (refreshed.error ?? 'Scan cancelled.'));
				return;
			}
			const currentFinding = store.forFile(finding.uri).find((item) =>
				item.ruleId === finding.ruleId
				&& item.cwe === finding.cwe
				&& item.start.line === finding.start.line
				&& item.start.column === finding.start.column,
			);
			if (!currentFinding) {
				void vscode.window.showWarningMessage('BATATS: This finding is stale or no longer detected at its original location. Select the refreshed finding and retry.');
				return;
			}
			if (!(await consent('Generate Secure Fix'))) { return; }
			const version = document.version;
			const beforeFindings = store.forFile(currentFinding.uri);
			const baseline = beforeFindings.filter((item) => item.packId === language.packId);
			const originalBaseline = baseline.length > 0 ? baseline : [currentFinding];

			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Generating secure fix…', cancellable: true },
				async (_, token) => {
					const previewUri = previewProvider.createPreviewUri(finding.uri);
					try {
						const proposal = await ai.proposeFix(currentFinding, document, token);
						const range = rangeForFinding(document, currentFinding);
						const proposedContent = buildProposedDocumentText(document, range, proposal.replacement);
						const preflight = await validateProposedDocument(document, proposedContent);
						if (!preflight.valid) {
							throw new Error('The proposed ' + language.label + ' patch failed local validation (' + preflight.validator + '): ' + (preflight.message ?? 'invalid syntax'));
						}
						previewProvider.setContent(previewUri, proposedContent);
						await vscode.commands.executeCommand(
							'vscode.diff',
							finding.uri,
							previewUri,
							`BATATS Fix Preview: ${path.basename(finding.uri.fsPath)}`,
							{ preview: true },
						);

						const choice = await vscode.window.showInformationMessage(
							`${proposal.explanation}\n\nSecurity improvement: ${proposal.securityImprovement}\nWhy this is safer: ${proposal.whySafe}\nCompatibility: ${proposal.compatibilityImpact}\nValidation: ${preflight.validator}\nValidation checklist: ${proposal.validationChecklist}`,
							{ modal: true },
							'Apply Fix',
							'Discard',
						);
						if (choice !== 'Apply Fix') { return; }

						const current = await vscode.workspace.openTextDocument(finding.uri);
						const receipt = await applyFixProposal(current, currentFinding, proposal, version);
						const afterResult = await scanFileWithStatus(await vscode.workspace.openTextDocument(finding.uri));
						const verification = verifyPostFixFindings(currentFinding, originalBaseline, afterResult.findings, afterResult.error);
						if (verification.status === 'resolved') {
							void vscode.window.showInformationMessage(`BATATS: Verification: ${verification.message}`);
							return;
						}

						try {
							const rollbackDocument = await vscode.workspace.openTextDocument(finding.uri);
							await rollbackFixProposal(rollbackDocument, receipt);
							const restoredResult = await scanFileWithStatus(await vscode.workspace.openTextDocument(finding.uri));
							if (restoredResult.error || restoredResult.cancelled) {
								const restoreToken = store.beginScan('file', 1, language.packId);
								store.replacePackFile(language.packId, finding.uri, originalBaseline, restoreToken);
								store.completeScan(restoreToken, { error: restoredResult.error ?? 'Post-rollback re-scan was cancelled; the pre-fix finding snapshot was restored.' });
								await refreshPackDiagnostics([finding.uri]);
							}
							const recovery = restoredResult.error
								? ' Original file restored; the SAST re-scan failed, so the pre-fix findings snapshot was restored.'
								: restoredResult.cancelled
									? ' Original file restored; the pre-fix findings snapshot was restored because the re-scan was cancelled.'
									: ' Original file restored and scanned again.';
							void vscode.window.showWarningMessage(`BATATS rejected the fix and automatically rolled it back. ${verification.message}${recovery}`);
						} catch (rollbackError) {
							void vscode.window.showErrorMessage(`BATATS: Verification failed: ${verification.message} Automatic rollback was not performed: ${message(rollbackError)}`);
						}
					} catch (error) {
						void vscode.window.showErrorMessage(`BATATS: ${message(error)}`);
					} finally {
						previewProvider.deleteContent(previewUri);
					}
				},
			);
		}),
		vscode.commands.registerCommand('batats.runAiProviderWorkflowTest', async () => {
			await runAiProviderWorkflowTest({
				ai,
				rulesPath: rulesPath(),
				semgrepExecutable: semgrepExecutable(),
			});
		}),
		vscode.commands.registerCommand('batats.scanSecurityPacks', () => scanEnabledSecurityPacks()),
		vscode.commands.registerCommand('batats.scanSecrets', () => scanLocalTextPack(
			'secrets',
			['**/*.{py,js,jsx,mjs,cjs,ts,tsx,mts,cts,java,go,json,yaml,yml,toml,ini,cfg,conf,properties,tf,tfvars,sh,ps1,xml,gradle,txt}', '**/.env*', '**/Dockerfile*'],
			scanSecrets,
		)),
		vscode.commands.registerCommand('batats.scanInfrastructure', () => scanLocalTextPack(
			'infrastructure',
			['**/Dockerfile*', '**/*.tf', '**/*.tfvars', '**/*.yaml', '**/*.yml'],
			scanInfrastructure,
		)),
		vscode.commands.registerCommand('batats.scanJavaScript', () => scanJavaScriptPack()),
		vscode.commands.registerCommand('batats.scanJava', () => scanJavaPack()),
		vscode.commands.registerCommand('batats.scanGo', () => scanGoPack()),
		vscode.commands.registerCommand('batats.scanDependencies', () => scanDependencyPack()),
		vscode.commands.registerCommand('batats.reviewSupplyChainRisks', () => reviewSupplyChainRisks()),
		vscode.commands.registerCommand('batats.planDependencyRemediation', () => planDependencyRemediation()),
		vscode.commands.registerCommand('batats.exportSbom', async () => {
			const workspace = vscode.workspace.workspaceFolders?.[0];
			if (!workspace) { void vscode.window.showWarningMessage('BATATS: Open a workspace before exporting an SBOM.'); return; }
			if (!(await ensureSavedSecurityDocuments())) { return; }
			try {
				const graphs = await collectSupplyChainGraphs();
				const sbom = buildCycloneDxSbom(graphs, workspace.name);
				if (!validateCycloneDxSbom(sbom)) { throw new Error('Generated CycloneDX document failed local structural validation.'); }
				const target = await vscode.window.showSaveDialog({
					defaultUri: vscode.Uri.joinPath(workspace.uri, 'batats.cdx.json'),
					filters: { 'CycloneDX JSON': ['json'] },
					saveLabel: 'Export CycloneDX SBOM',
					title: 'BATATS: Export local dependency inventory',
				});
				if (!target) { return; }
				await vscode.workspace.fs.writeFile(target, Buffer.from(JSON.stringify(sbom, null, 2), 'utf8'));
				void vscode.window.showInformationMessage('BATATS: Exported CycloneDX 1.7 SBOM with ' + sbom.components.length + ' component(s). Completeness metadata is included; no network request was made.');
			} catch (error) { void vscode.window.showErrorMessage('BATATS SBOM: ' + message(error)); }
		}),
		vscode.commands.registerCommand('batats.auditLicenses', async () => {
			const workspace = vscode.workspace.workspaceFolders?.[0];
			if (!workspace) { void vscode.window.showWarningMessage('BATATS: Open a workspace before reviewing dependency licenses.'); return; }
			if (!(await ensureSavedSecurityDocuments())) { return; }
			try {
				const graphs = await collectSupplyChainGraphs();
				const reviewList = vscode.workspace.getConfiguration('batats.securityPacks.sca').get<string[]>('licenseReviewList', [
					'GPL-3.0-only', 'GPL-3.0-or-later', 'AGPL-3.0-only', 'AGPL-3.0-or-later', 'SSPL-1.0',
				]);
				const report = createLicenseReport(auditLicenses(graphs, reviewList), workspace.name);
				const document = await vscode.workspace.openTextDocument({ content: report, language: 'markdown' });
				await vscode.window.showTextDocument(document, { preview: true });
			} catch (error) { void vscode.window.showErrorMessage('BATATS License Review: ' + message(error)); }
		}),
						vscode.commands.registerCommand('batats.saveSecurityBaseline', async () => {
			const snapshot = await baselineStore.save(store.rawAll(), vscode.workspace.workspaceFolders ?? []);
			void vscode.window.showInformationMessage('BATATS: Saved baseline with ' + snapshot.findings.length + ' finding(s).');
		}),
		vscode.commands.registerCommand('batats.compareSecurityBaseline', () => showBaselineComparison()),
		vscode.commands.registerCommand('batats.clearSecurityBaseline', async () => {
			const choice = await vscode.window.showWarningMessage('Clear the saved BATATS security baseline for this workspace?', { modal: true }, 'Clear Baseline');
			if (choice === 'Clear Baseline') {
				await baselineStore.clear();
				void vscode.window.showInformationMessage('BATATS: Security baseline cleared.');
			}
		}),
		vscode.commands.registerCommand('batats.saveHistoricalReport', () => saveHistoricalReports()),
		vscode.commands.registerCommand('batats.openReportHistory', () => openHistoricalReports()),
		vscode.commands.registerCommand('batats.exportReport', () => exportReport(store, baselineStore.compare(store.rawAll()))),
		vscode.commands.registerCommand('batats.clearHistory', async () => {
			await context.workspaceState.update('batats.history', undefined);
			void vscode.window.showInformationMessage('BATATS: Security history cleared.');
		}),
	);
}

function message(error: unknown): string {
	const raw = error instanceof SemgrepScannerError || error instanceof Error ? error.message : String(error);
	return redactSecrets(raw);
}

export function deactivate(): void {}
