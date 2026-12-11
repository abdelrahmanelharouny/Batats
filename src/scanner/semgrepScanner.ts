import * as path from 'path';
import { execFile as nodeExecFile } from 'child_process';
import { promisify } from 'util';

const execFile = promisify(nodeExecFile);

export interface SemgrepFlowLocation {
	line: number;
	column: number;
}

export interface SemgrepDataflowTrace {
	source?: SemgrepFlowLocation;
	sink?: SemgrepFlowLocation;
	intermediate: SemgrepFlowLocation[];
}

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
	vulnerabilityId?: string;
	vulnerabilityAliases?: string[];
	vulnerabilityCvssVectors?: string[];
	fixedVersion?: string;
	fixedVersions?: string[];
	supplyChainDependency?: {
		name: string; version: string; ecosystem: string; manifestPath: string;
		directness: 'direct' | 'transitive' | 'unknown'; dependencyPath?: string[]; scope?: string;
	};
	analysisMode?: 'pattern' | 'taint';
	dataflowTraceStatus?: 'available' | 'not-emitted';
	sourceType?: string;
	sinkType?: string;
	dataflow?: SemgrepDataflowTrace;
}

interface SemgrepJsonResult {
	check_id?: unknown;
	extra?: { message?: unknown; severity?: unknown; metadata?: { cwe?: unknown; category?: unknown; confidence?: unknown; analysisMode?: unknown; sourceType?: unknown; sinkType?: unknown }; dataflow_trace?: unknown };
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
	dataflowTraces?: boolean;
	signal?: AbortSignal;
}

export type SemgrepExecFile = (file: string, args: string[], options: { timeout: number; maxBuffer: number; windowsHide: boolean; signal?: AbortSignal }) => Promise<{ stdout: string; stderr: string }>;

export class SemgrepScannerError extends Error {
	constructor(message: string, public readonly kind: 'notFound' | 'timeout' | 'invalidJson' | 'execution' | 'cancelled') {
		super(message);
		this.name = 'SemgrepScannerError';
	}
}

export const TESTED_SEMGREP_BASELINE = '1.187.0';

export function parseSemgrepVersion(output: string): string | undefined {
	const match = /\b(\d+\.\d+\.\d+)(?:[-+][0-9A-Za-z.-]+)?\b/.exec(output);
	return match?.[1];
}

export function isSemgrepVersionAtLeast(version: string, minimum = TESTED_SEMGREP_BASELINE): boolean {
	const installed = parseSemgrepVersion(version)?.split('.').map(Number);
	const required = parseSemgrepVersion(minimum)?.split('.').map(Number);
	if (!installed || !required) { return false; }
	for (let index = 0; index < 3; index++) {
		if (installed[index] > required[index]) { return true; }
		if (installed[index] < required[index]) { return false; }
	}
	return true;
}

export async function getSemgrepVersion(
	executable: string,
	execute: SemgrepExecFile = execFile,
): Promise<string> {
	try {
		const { stdout, stderr } = await execute(executable, ['--version'], {
			timeout: 5_000,
			maxBuffer: 1024 * 1024,
			windowsHide: true,
		});
		const version = parseSemgrepVersion([stdout, stderr].filter(Boolean).join('\n'));
		if (!version) {
			throw new SemgrepScannerError('Semgrep did not return a recognizable semantic version.', 'invalidJson');
		}
		return version;
	} catch (error) {
		if (error instanceof SemgrepScannerError) { throw error; }
		const processError = error as NodeJS.ErrnoException & { killed?: boolean; signal?: string };
		if (processError.code === 'ENOENT') {
			throw new SemgrepScannerError('Could not find Semgrep executable "' + executable + '". Install Semgrep or set batats.semgrepPath to its executable path.', 'notFound');
		}
		if (processError.killed || processError.signal === 'SIGTERM') {
			throw new SemgrepScannerError('Semgrep version check timed out after 5 seconds.', 'timeout');
		}
		throw new SemgrepScannerError('Semgrep version check failed' + (processError.message ? ': ' + processError.message : '.'), 'execution');
	}
}

function asPositiveInteger(value: unknown, fallback: number): number {
	return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : fallback;
}

/** Resolves Semgrep's relative result paths against the workspace root that was scanned. */
export function resolveSemgrepFindingPath(workspaceRoot: string, findingPath: string): string {
	return path.isAbsolute(findingPath) ? path.resolve(findingPath) : path.resolve(workspaceRoot, findingPath);
}

/** Extracts only coordinates from Semgrep's tagged dataflow trace. Code snippets are deliberately discarded. */
function collectTraceLocations(value: unknown, output: SemgrepFlowLocation[] = [], seen = new Set<string>()): SemgrepFlowLocation[] {
	if (Array.isArray(value)) {
		for (const item of value) { collectTraceLocations(item, output, seen); }
		return output;
	}
	if (!value || typeof value !== 'object') { return output; }
	const record = value as Record<string, unknown>;
	const start = record.start;
	if (start && typeof start === 'object') {
		const position = start as Record<string, unknown>;
		const line = position.line;
		const column = position.col ?? position.column;
		if (typeof line === 'number' && Number.isFinite(line) && typeof column === 'number' && Number.isFinite(column)) {
			const location = { line: asPositiveInteger(line, 1), column: asPositiveInteger(column, 1) };
			const key = location.line + ':' + location.column;
			if (!seen.has(key)) { seen.add(key); output.push(location); }
		}
	}
	for (const child of Object.values(record)) { collectTraceLocations(child, output, seen); }
	return output;
}

function parseDataflowTrace(value: unknown): SemgrepDataflowTrace | undefined {
	if (!value || typeof value !== 'object') { return undefined; }
	const record = value as Record<string, unknown>;
	const source = collectTraceLocations(record.taint_source)[0];
	const sink = collectTraceLocations(record.taint_sink)[0];
	const excluded = new Set([source, sink].filter((item): item is SemgrepFlowLocation => Boolean(item)).map((item) => item.line + ':' + item.column));
	const intermediate = collectTraceLocations(record.intermediate_vars)
		.filter((item) => !excluded.has(item.line + ':' + item.column))
		.slice(0, 12);
	if (!source && !sink && intermediate.length === 0) { return undefined; }
	return { ...(source ? { source } : {}), ...(sink ? { sink } : {}), intermediate };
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
		const dataflow = parseDataflowTrace(result.extra?.dataflow_trace);
		const analysisMode = dataflow || result.extra?.metadata?.analysisMode === 'taint' ? 'taint' : 'pattern';
		const dataflowTraceStatus = analysisMode === 'taint' ? (dataflow ? 'available' : 'not-emitted') : undefined;
		const sourceType = result.extra?.metadata?.sourceType;
		const sinkType = result.extra?.metadata?.sinkType;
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
			analysisMode,
			...(dataflowTraceStatus ? { dataflowTraceStatus } : {}),
			...(typeof sourceType === 'string' ? { sourceType } : {}),
			...(typeof sinkType === 'string' ? { sinkType } : {}),
			...(dataflow ? { dataflow } : {}),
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
		const args = ['--config', options.rulesPath, '--json', ...(options.dataflowTraces === false ? [] : ['--dataflow-traces']), '--no-git-ignore', ...((options.exclude ?? []).flatMap((pattern) => ['--exclude', pattern])), options.targetPath];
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
