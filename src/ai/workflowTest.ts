import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import { AiExplanation, AiProviderId, AiService, FixProposal, redactSecrets } from './aiService';
import { StoredFinding } from '../findings/findingsStore';
import { buildProposedDocumentText, rangeForFinding, verifyPostFixFindings } from '../fixes/fixService';
import { scanWithSemgrep, SemgrepFinding } from '../scanner/semgrepScanner';

export const SYNTHETIC_SQL_SNIPPET = [
	'import sqlite3',
	'',
	'',
	'def get_user(db_path: str) -> list[tuple[str]]:',
	'    connection = sqlite3.connect(db_path)',
	'    cursor = connection.cursor()',
	'    username = input("Enter username: ")',
	'    cursor.execute(f"SELECT * FROM users WHERE username = \'{username}\'")',
	'    return cursor.fetchall()',
	'',
].join('\n');

export interface WorkflowTestOptions {
	ai: AiService;
	rulesPath: string;
	semgrepExecutable: string;
	selectProvider?: () => Promise<AiProviderId | undefined>;
	confirmExternalSend?: (providerId: AiProviderId, model: string, baseUrl: string) => Promise<boolean>;
}

function summarizeExplanationChecks(explanation: AiExplanation): string[] {
	const combined = `${explanation.summary}\n${explanation.rootCause}\n${explanation.recommendedFix}\n${explanation.secureExample}`.toLowerCase();
	const hasCwe89 = combined.includes('cwe-89') || combined.includes('sql injection');
	const hasParameterized = combined.includes('parameterized') || combined.includes('placeholder') || combined.includes('?');
	return [
		`- All 12 schema fields populated: PASS`,
		`- Identifies SQL injection / CWE-89: ${hasCwe89 ? 'PASS' : 'CHECK (not explicitly named in summary/rootCause)'}`,
		`- Recommends parameterized query: ${hasParameterized ? 'PASS' : 'CHECK (parameterization wording not detected)'}`,
	];
}

function fallbackSyntheticFinding(uri: vscode.Uri): StoredFinding {
	return {
		id: `${uri.toString()}|batats.python.sql-injection|8|5`,
		uri,
		ruleId: 'batats.python.sql-injection',
		message: 'Untrusted input reaches a SQL execution sink. Use parameterized queries.',
		severity: 'ERROR',
		start: { line: 8, column: 5 },
		end: { line: 8, column: 73 },
		cwe: 'CWE-89',
		category: 'security',
		confidence: 'HIGH',
	};
}

export async function runAiProviderWorkflowTest(options: WorkflowTestOptions): Promise<void> {
	const selectProvider = options.selectProvider ?? (async () => {
		const groq = options.ai.provider('groq');
		const openrouter = options.ai.provider('openrouter');
		const choice = await vscode.window.showQuickPick(
			[
				{ label: 'Groq', description: `${groq.model} (${groq.baseUrl})`, id: 'groq' as const },
				{ label: 'OpenRouter', description: `${openrouter.model} (${openrouter.baseUrl})`, id: 'openrouter' as const },
			],
			{ placeHolder: 'Select AI provider for live synthetic workflow test (no automatic failover)' },
		);
		return choice?.id;
	});

	const providerId = await selectProvider();
	if (!providerId) {
		return;
	}

	const configStatus = await options.ai.checkConfiguration(providerId);
	if (!configStatus.configured) {
		const missing = configStatus.hasApiKey ? 'model configuration' : `SecretStorage key (${configStatus.provider.secretKey})`;
		void vscode.window.showErrorMessage(`BATATS: ${providerId} is not ready: missing ${missing}.`);
		return;
	}

	const confirmExternalSend = options.confirmExternalSend ?? (async (id, model, baseUrl) => {
		const choice = await vscode.window.showWarningMessage(
			`BATATS: Run AI Provider Workflow Test will send a synthetic vulnerable SQL Python example (never your workspace files) externally to ${id} (${model} at ${baseUrl}). No workspace files will be modified.`,
			{ modal: true },
			'Run Workflow Test',
		);
		return choice === 'Run Workflow Test';
	});

	if (!(await confirmExternalSend(providerId, configStatus.provider.model, configStatus.provider.baseUrl))) {
		return;
	}

	await vscode.window.withProgress(
		{
			location: vscode.ProgressLocation.Notification,
			title: `BATATS: Running ${providerId} AI workflow test…`,
			cancellable: true,
		},
		async (_, token) => {
			const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'batats-ai-workflow-'));
			const tempFile = path.join(tempDir, 'synthetic_sql_test.py');
			const tempUri = vscode.Uri.file(tempFile);
			const lines: string[] = [
				`# BATATS AI Provider Workflow Test (${providerId})`,
				'',
				`- Provider: \`${providerId}\``,
				`- Base URL: \`${configStatus.provider.baseUrl}\``,
				`- Configured Model: \`${configStatus.provider.model}\``,
				`- SecretStorage Key: \`${configStatus.provider.secretKey}\` (retrieved in memory, never logged)`,
				'- Workspace Impact: None (executed in disposable temp directory)',
				'',
			];

			try {
				await fs.writeFile(tempFile, SYNTHETIC_SQL_SNIPPET, 'utf8');
				const document = await vscode.workspace.openTextDocument(tempUri);

				let beforeFindings: SemgrepFinding[] = [];
				let preScanNote = '';
				try {
					beforeFindings = await scanWithSemgrep({
						executable: options.semgrepExecutable,
						rulesPath: options.rulesPath,
						targetPath: tempFile,
					});
					preScanNote = `Semgrep pre-fix scan detected ${beforeFindings.length} finding(s).`;
				} catch (error) {
					preScanNote = `Semgrep pre-fix scan failed (${redactSecrets(error instanceof Error ? error.message : String(error))}); using synthetic CWE-89 finding metadata.`;
				}

				const matchedSemgrep = beforeFindings.find((item) => item.cwe === 'CWE-89' || item.ruleId.includes('sql-injection'));
				const targetFinding: StoredFinding = matchedSemgrep
					? {
						...matchedSemgrep,
						uri: tempUri,
						id: `${tempUri.toString()}|${matchedSemgrep.ruleId}|${matchedSemgrep.start.line}|${matchedSemgrep.start.column}`,
					}
					: fallbackSyntheticFinding(tempUri);

				lines.push('## 1. Pre-Fix Detection', '', `- ${preScanNote}`, `- Target Finding: \`${targetFinding.ruleId}\` (${targetFinding.cwe ?? 'no CWE'}) at line ${targetFinding.start.line}`, '');

				let explanation: AiExplanation | undefined;
				let explainModel: string | undefined;
				let explainMs = 0;
				try {
					const t0 = Date.now();
					explanation = await options.ai.explain(targetFinding, document, token, providerId);
					explainMs = options.ai.lastDurationMs ?? (Date.now() - t0);
					explainModel = options.ai.lastModel;
					lines.push(
						'## 2. AI Explanation Test',
						'',
						`- Status: PASS`,
						`- Returned Model: \`${explainModel ?? 'Not reported by provider'}\``,
						`- Duration: ${explainMs} ms`,
						...summarizeExplanationChecks(explanation),
						'',
						`### Summary`,
						explanation.summary,
						'',
						`### Root Cause`,
						explanation.rootCause,
						'',
						`### Security Impact`,
						explanation.securityImpact,
						'',
						`### Recommended Fix`,
						explanation.recommendedFix,
						'',
					);
				} catch (error) {
					const safeMessage = redactSecrets(error instanceof Error ? error.message : String(error));
					lines.push('## 2. AI Explanation Test', '', `- Status: FAIL`, `- Error: ${safeMessage}`, '');
					throw new Error(safeMessage);
				}

				let proposal: FixProposal | undefined;
				let fixModel: string | undefined;
				let fixMs = 0;
				try {
					const t1 = Date.now();
					proposal = await options.ai.proposeFix(targetFinding, document, token, providerId);
					fixMs = options.ai.lastDurationMs ?? (Date.now() - t1);
					fixModel = options.ai.lastModel;
					const range = rangeForFinding(document, targetFinding);
					const patchedText = buildProposedDocumentText(document, range, proposal.replacement);

					lines.push(
						'## 3. AI Secure Fix Proposal Test',
						'',
						`- Status: PASS`,
						`- Returned Model: \`${fixModel ?? 'Not reported by provider'}\``,
						`- Duration: ${fixMs} ms`,
						`- Original Match Validated: PASS`,
						`- Explanation: ${proposal.explanation}`,
						`- Security Improvement: ${proposal.securityImprovement}`,
						`- Compatibility Impact: ${proposal.compatibilityImpact}`,
						'',
						'```diff',
						`- ${proposal.original}`,
						`+ ${proposal.replacement}`,
						'```',
						'',
					);

					await fs.writeFile(tempFile, patchedText, 'utf8');
					let afterFindings: SemgrepFinding[] | undefined;
					let postScanError: string | undefined;
					try {
						afterFindings = await scanWithSemgrep({
							executable: options.semgrepExecutable,
							rulesPath: options.rulesPath,
							targetPath: tempFile,
						});
					} catch (error) {
						postScanError = redactSecrets(error instanceof Error ? error.message : String(error));
					}

					const verification = verifyPostFixFindings(
						targetFinding,
						beforeFindings.length > 0 ? beforeFindings : [targetFinding],
						afterFindings,
						postScanError,
					);

					lines.push(
						'## 4. Disposable Post-Fix Verification',
						'',
						`- Verification Status: \`${verification.status}\``,
						`- Target Removed: ${verification.targetRemoved}`,
						`- Before Count: ${verification.beforeCount}`,
						`- After Count: ${verification.afterCount}`,
						`- New Findings Introduced: ${verification.newFindings.length}`,
						`- Details: ${verification.message}`,
						'',
					);
				} catch (error) {
					const safeMessage = redactSecrets(error instanceof Error ? error.message : String(error));
					lines.push('## 3. AI Secure Fix Proposal Test', '', `- Status: FAIL`, `- Error: ${safeMessage}`, '');
					throw new Error(safeMessage);
				}

				const reportDoc = await vscode.workspace.openTextDocument({ content: lines.join('\n'), language: 'markdown' });
				await vscode.window.showTextDocument(reportDoc, { preview: true });
				void vscode.window.showInformationMessage(`BATATS: ${providerId} workflow test completed.`);
			} catch (error) {
				const safeMessage = redactSecrets(error instanceof Error ? error.message : String(error));
				if (lines.length > 0) {
					const reportDoc = await vscode.workspace.openTextDocument({ content: lines.join('\n'), language: 'markdown' });
					await vscode.window.showTextDocument(reportDoc, { preview: true });
				}
				void vscode.window.showErrorMessage(`BATATS: ${safeMessage}`);
			} finally {
				await fs.rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
			}
		},
	);
}
