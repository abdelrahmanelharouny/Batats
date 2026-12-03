import * as path from 'path';
import * as vscode from 'vscode';
import { AiService, redactSecrets } from './ai/aiService';
import { runAiProviderWorkflowTest } from './ai/workflowTest';
import { findingToDiagnostic } from './diagnostics';
import { FindingsStore, StoredFinding } from './findings/findingsStore';
import { FindingNode, FindingsTreeProvider } from './findings/findingsTree';
import {
	applyFixProposal,
	buildProposedDocumentText,
	FIX_PREVIEW_SCHEME,
	FixPreviewContentProvider,
	isPathInsideWorkspace,
	rangeForFinding,
	validateWorkspaceFileUri,
	verifyPostFixFindings,
} from './fixes/fixService';
import { exportReport } from './reports/reportService';
import { resolveSemgrepFindingPath, scanWithSemgrep, SemgrepFinding, SemgrepScannerError } from './scanner/semgrepScanner';
import { registerCopilotTools } from './copilot/copilotTools';
import { DashboardViewProvider } from './ui/dashboard';
import { BatatsCodeActionProvider, BatatsCodeLensProvider } from './ui/codeActions';

export function activate(context: vscode.ExtensionContext): void {
	const diagnostics = vscode.languages.createDiagnosticCollection('batats');
	const store = new FindingsStore();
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
		vscode.languages.registerCodeActionsProvider({ language: 'python', scheme: 'file' }, codeActions, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
		vscode.languages.registerCodeLensProvider({ language: 'python', scheme: 'file' }, codeLenses),
	);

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
			if (event.document.languageId === 'python' && event.document.uri.scheme === 'file'
				&& store.hasFile(event.document.uri)) {
				store.markChanged(event.document.uri);
			}
		}),
	);

	context.subscriptions.push(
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

	const scanFileWithStatus = async (document: vscode.TextDocument, signal?: AbortSignal): Promise<{ findings?: SemgrepFinding[]; error?: string; cancelled?: boolean }> => {
		if (document.languageId !== 'python') {
			return { error: 'BATATS currently supports Python files only.' };
		}
		if (!vscode.workspace.getWorkspaceFolder(document.uri) || document.isUntitled) {
			return { error: 'Save a Python file in a workspace before scanning.' };
		}
		if (document.isDirty && !(await document.save())) {
			return { error: 'Scan cancelled because the file could not be saved.' };
		}
		const token = store.beginScan('file', 1);
		status.text = '$(sync~spin) BATATS: Scanning…';
		try {
			const findings = await scan(document.uri.fsPath, undefined, signal);
			store.updateScanProgress(token, 1, vscode.workspace.asRelativePath(document.uri, false));
			if (!store.replaceFile(document.uri, findings, token)) {
				return { findings };
			}
			diagnostics.set(document.uri, findings.map((finding) => findingToDiagnostic(document, finding)));
			store.completeScan(token);
			return { findings };
		} catch (error) {
			if (error instanceof SemgrepScannerError && error.kind === 'cancelled') {
				store.completeScan(token, { error: 'Scan cancelled.' });
				return { cancelled: true };
			}
			const errorMessage = message(error);
			store.completeScan(token, { error: errorMessage });
			diagnostics.delete(document.uri);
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
		semgrepExecutable,
	});

	context.subscriptions.push(
		vscode.commands.registerCommand('batats.helloWorld', () => void vscode.window.showInformationMessage('BATATS is ready.')),
		vscode.commands.registerCommand('batats.scanCurrentFile', async () => {
			const document = activeDocument();
			if (!document) {
				void vscode.window.showErrorMessage('BATATS: Open a Python file before starting a scan.');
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
			const workspaceFolders = vscode.workspace.workspaceFolders ?? [];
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
			const filesByFolder = await Promise.all(folders.map(async (folder) => ({
				folder,
				files: await vscode.workspace.findFiles(new vscode.RelativePattern(folder, '**/*.py'), excludeGlob),
			})));
			const files = filesByFolder.flatMap((entry) => entry.files);
			if (!files.length && !selectedFolderUri) {
				void vscode.window.showWarningMessage('BATATS: No supported Python files were found in this workspace.');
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
							: [];
						if (!store.replaceWorkspace(entries, token, !selectedFolderUri, selectedFolderUri)) {
							return;
						}
						if (selectedFolderUri) {
							for (const uri of previouslyKnownInScope) {
								if (!entries.has(uri.toString())) { diagnostics.delete(uri); }
							}
						} else {
							diagnostics.clear();
						}
						for (const entry of entries.values()) {
							const document = await vscode.workspace.openTextDocument(entry.uri);
							diagnostics.set(entry.uri, entry.findings.map((finding) => findingToDiagnostic(document, finding)));
						}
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
				{ label: 'Quick — active Python file', value: 'quick' },
				{ label: 'Workspace — all open workspace folders', value: 'workspace' },
			], { placeHolder: 'Choose the default BATATS scan profile' });
			if (selected) {
				await vscode.workspace.getConfiguration('batats').update('scanProfile', selected.value, vscode.ConfigurationTarget.Global);
				void vscode.window.showInformationMessage('BATATS: Default scan profile set to ' + selected.value + '.');
			}
		}),
		vscode.commands.registerCommand('batats.rescanChangedFiles', async () => {
			const changed = store.changedFiles();
			if (!changed.length) {
				void vscode.window.showInformationMessage('BATATS: No previously scanned Python files have changed.');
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
					try {
						for (const uri of changed) {
							if (controller.signal.aborted) { break; }
							try {
								const document = await vscode.workspace.openTextDocument(uri);
								const result = await scanFileWithStatus(document, controller.signal);
								if (result.error) { failed++; }
								else { added += store.lastDelta.added; resolved += store.lastDelta.resolved; }
								if (result.cancelled) { break; }
							} catch {
								failed++;
							}
							completed++;
							progress.report({ increment: changed.length ? 100 / changed.length : 0, message: 'Re-scanned ' + completed + ' of ' + changed.length + ' changed files' });
						}
						store.setLastDelta({ added, resolved });
						void vscode.window.showInformationMessage('BATATS: Re-scan finished. ' + completed + ' processed, ' + failed + ' failed, ' + store.changedFiles().length + ' still pending. New: ' + added + ', resolved: ' + resolved + '.');
					} finally {
						cancellation.dispose();
					}
				},
			);
		}),
		vscode.commands.registerCommand('batats.scanUsingProfile', () => {
			const profile = vscode.workspace.getConfiguration('batats').get<string>('scanProfile', 'workspace');
			return vscode.commands.executeCommand(profile === 'quick' ? 'batats.scanCurrentFile' : 'batats.scanWorkspace');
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
			if (!finding) {
				return;
			}
			const pathError = validateWorkspaceFileUri(finding.uri);
			if (pathError) {
				void vscode.window.showErrorMessage(`BATATS: ${pathError}`);
				return;
			}
			if (!(await consent('Generate Secure Fix'))) {
				return;
			}
			const document = await vscode.workspace.openTextDocument(finding.uri);
			const version = document.version;
			const beforeFindings = store.forFile(finding.uri);
			const baseline = beforeFindings.length > 0 ? beforeFindings : [finding];

			await vscode.window.withProgress(
				{ location: vscode.ProgressLocation.Notification, title: 'BATATS: Generating secure fix…', cancellable: true },
				async (_, token) => {
					const previewUri = previewProvider.createPreviewUri(finding.uri);
					try {
						const proposal = await ai.proposeFix(finding, document, token);
						const range = rangeForFinding(document, finding);
						const proposedContent = buildProposedDocumentText(document, range, proposal.replacement);
						previewProvider.setContent(previewUri, proposedContent);
						await vscode.commands.executeCommand(
							'vscode.diff',
							finding.uri,
							previewUri,
							`BATATS Fix Preview: ${path.basename(finding.uri.fsPath)}`,
							{ preview: true },
						);

						const choice = await vscode.window.showInformationMessage(
							`${proposal.explanation}\n\nSecurity improvement: ${proposal.securityImprovement}\nWhy this is safer: ${proposal.whySafe}\nCompatibility: ${proposal.compatibilityImpact}\nValidation checklist: ${proposal.validationChecklist}`,
							{ modal: true },
							'Apply Fix',
							'Discard',
						);
						if (choice !== 'Apply Fix') {
							return;
						}

						const current = await vscode.workspace.openTextDocument(finding.uri);
						await applyFixProposal(current, finding, proposal, version);

						const afterResult = await scanFileWithStatus(await vscode.workspace.openTextDocument(finding.uri));
						const verification = verifyPostFixFindings(finding, baseline, afterResult.findings, afterResult.error);
						if (verification.status === 'scanner_error') {
							void vscode.window.showErrorMessage(`BATATS: ${verification.message}`);
						} else if (verification.status === 'resolved') {
							void vscode.window.showInformationMessage(`BATATS: Verification: ${verification.message}`);
						} else {
							void vscode.window.showWarningMessage(`BATATS: Verification: ${verification.message}`);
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
				vscode.commands.registerCommand('batats.exportReport', () => exportReport(store)),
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
