import * as path from 'path';
import { execFile as nodeExecFile } from 'child_process';
import { promisify } from 'util';

const execFile = promisify(nodeExecFile);

export interface SemgrepFinding {
	ruleId: string;
	message: string;
	severity: 'ERROR' | 'WARNING' | 'INFO';
	start: { line: number; column: number };
	end: { line: number; column: number };
	cwe?: string;
	category?: string;
	confidence?: string;
	filePath?: string;
	packId?: string;
	sensitive?: boolean;
	maskedValue?: string;
	technology?: string;
	references?: string[];
}

interface SemgrepJsonResult {
	check_id?: unknown;
	extra?: { message?: unknown; severity?: unknown; metadata?: { cwe?: unknown; category?: unknown; confidence?: unknown } };
	path?: unknown;
	start?: { line?: unknown; col?: unknown };
	end?: { line?: unknown; col?: unknown };
}

interface SemgrepJsonPayload {
	results?: unknown;
	errors?: Array<{ message?: unknown }>;
}

export interface SemgrepRunOptions {
	executable: string;
	rulesPath: string;
	targetPath: string;
	timeoutMs?: number;
	maxBuffer?: number;
	exclude?: string[];
	signal?: AbortSignal;
}

export type SemgrepExecFile = (file: string, args: string[], options: { timeout: number; maxBuffer: number; windowsHide: boolean; signal?: AbortSignal }) => Promise<{ stdout: string; stderr: string }>;

export class SemgrepScannerError extends Error {
	constructor(message: string, public readonly kind: 'notFound' | 'timeout' | 'invalidJson' | 'execution' | 'cancelled') {
		super(message);
		this.name = 'SemgrepScannerError';
	}
}

function asPositiveInteger(value: unknown, fallback: number): number {
	return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : fallback;
}

/** Resolves Semgrep's relative result paths against the workspace root that was scanned. */
export function resolveSemgrepFindingPath(workspaceRoot: string, findingPath: string): string {
	return path.isAbsolute(findingPath) ? path.resolve(findingPath) : path.resolve(workspaceRoot, findingPath);
}

/** Parses Semgrep JSON while retaining its one-based source coordinates. */
export function parseSemgrepJson(output: string): SemgrepFinding[] {
	let payload: SemgrepJsonPayload;
	try { payload = JSON.parse(output) as SemgrepJsonPayload; }
	catch { throw new SemgrepScannerError('Semgrep returned invalid JSON output.', 'invalidJson'); }
	if (Array.isArray(payload.errors) && payload.errors.length > 0) {
		const detail = payload.errors.find((entry) => typeof entry.message === 'string')?.message;
		throw new SemgrepScannerError(`Semgrep reported an error${typeof detail === 'string' ? `: ${detail}` : '.'}`, 'execution');
	}
	if (!Array.isArray(payload.results)) {
		throw new SemgrepScannerError('Semgrep JSON output did not contain a results array.', 'invalidJson');
	}
	return payload.results.flatMap((item): SemgrepFinding[] => {
		const result = item as SemgrepJsonResult;
		if (typeof result.check_id !== 'string' || !result.start || !result.end) { return []; }
		const severity = result.extra?.severity;
		const cwe = result.extra?.metadata?.cwe;
		const category = result.extra?.metadata?.category;
		const confidence = result.extra?.metadata?.confidence;
		return [{
			ruleId: result.check_id,
			message: typeof result.extra?.message === 'string' ? result.extra.message : result.check_id,
			severity: severity === 'ERROR' || severity === 'WARNING' ? severity : 'INFO',
			start: { line: asPositiveInteger(result.start.line, 1), column: asPositiveInteger(result.start.col, 1) },
			end: { line: asPositiveInteger(result.end.line, 1), column: asPositiveInteger(result.end.col, 1) },
			cwe: typeof cwe === 'string' ? cwe : undefined,
			category: typeof category === 'string' ? category : undefined,
			confidence: typeof confidence === 'string' ? confidence : undefined,
			filePath: typeof result.path === 'string' ? result.path : undefined,
		}];
	});
}

export async function scanWithSemgrep(options: SemgrepRunOptions, execute: SemgrepExecFile = execFile): Promise<SemgrepFinding[]> {
	const timeout = options.timeoutMs ?? 30_000;
	const maxBuffer = options.maxBuffer ?? 10 * 1024 * 1024;
	if (options.signal?.aborted) {
		throw new SemgrepScannerError('Semgrep scan was cancelled.', 'cancelled');
	}
	try {
		const args = ['--config', options.rulesPath, '--json', '--no-git-ignore', ...((options.exclude ?? []).flatMap((pattern) => ['--exclude', pattern])), options.targetPath];
		const { stdout } = await execute(options.executable, args, {
			timeout,
			maxBuffer,
			windowsHide: true,
			...(options.signal ? { signal: options.signal } : {}),
		});
		return parseSemgrepJson(stdout);
	} catch (error: unknown) {
		const processError = error as NodeJS.ErrnoException & { stdout?: string; killed?: boolean; signal?: string; name?: string };
		if (options.signal?.aborted || processError.name === 'AbortError' || processError.code === 'ABORT_ERR') {
			throw new SemgrepScannerError('Semgrep scan was cancelled.', 'cancelled');
		}
		if (typeof processError.stdout === 'string' && processError.stdout.trim()) {
			try { return parseSemgrepJson(processError.stdout); }
			catch (parseError) { if (parseError instanceof SemgrepScannerError && parseError.kind === 'invalidJson') { throw parseError; } }
		}
		if (processError.code === 'ENOENT') {
			throw new SemgrepScannerError(`Could not find Semgrep executable "${options.executable}". Install Semgrep or set batats.semgrepPath to its executable path.`, 'notFound');
		}
		if (processError.killed || processError.signal === 'SIGTERM') {
			throw new SemgrepScannerError(`Semgrep scan timed out after ${Math.round(timeout / 1000)} seconds.`, 'timeout');
		}
		throw new SemgrepScannerError(`Semgrep execution failed${processError.message ? `: ${processError.message}` : '.'}`, 'execution');
	}
}
