import * as path from 'path';
import { SemgrepFinding } from '../scanner/semgrepScanner';

export type PackageEcosystem = 'PyPI' | 'npm' | 'Maven' | 'Go' | 'crates.io' | 'NuGet' | 'Packagist';

export interface DependencyRecord {
	name: string;
	version: string;
	ecosystem: PackageEcosystem;
	manifestPath: string;
	directness?: 'direct' | 'transitive' | 'unknown';
	dependencyPath?: string[];
	scope?: string;
}

interface OsvVulnerability {
	id?: unknown;
	aliases?: unknown;
	summary?: unknown;
	details?: unknown;
	database_specific?: { severity?: unknown; cwe_ids?: unknown };
	severity?: Array<{ type?: unknown; score?: unknown }>;
	affected?: Array<{
		package?: { name?: unknown; ecosystem?: unknown };
		ranges?: Array<{ events?: Array<{ fixed?: unknown }> }>;
	}>;
	references?: Array<{ url?: unknown }>;
}

interface OsvQueryResult {
	vulns?: Array<{ id?: string; modified?: string }>;
	next_page_token?: string;
}

interface OsvPackageQuery {
	package: { name: string; ecosystem: PackageEcosystem };
	version: string;
	page_token?: string;
}

interface OsvQueryResponse {
	results?: OsvQueryResult[];
}

const MAX_DEPENDENCIES = 5000;
const MAX_BATCH = 100;

function normalizePythonName(name: string): string {
	return name.toLowerCase().replace(/[-_.]+/g, '-');
}

function isExactVersion(version: string): boolean {
	return /^(?:v)?[0-9][A-Za-z0-9.+!_-]*$/.test(version) && !version.includes('*');
}

/** Parses only exact-pinned requirements; version ranges are deliberately not guessed. */
export function parseRequirementsTxt(content: string, manifestPath: string): DependencyRecord[] {
	const results: DependencyRecord[] = [];
	for (const rawLine of content.split(/\r?\n/)) {
		const line = rawLine.replace(/\s+#.*$/, '').trim();
		if (!line || line.startsWith('#') || line.startsWith('-')) { continue; }
		const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:===|==)\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)/.exec(line);
		if (!match || !isExactVersion(match[2])) { continue; }
		results.push({ name: normalizePythonName(match[1]), version: match[2], ecosystem: 'PyPI', manifestPath });
	}
	return deduplicate(results);
}

function packageNameFromLockPath(lockPath: string): string | undefined {
	const marker = '/node_modules/';
	const index = lockPath.lastIndexOf(marker);
	if (index < 0) { return undefined; }
	return lockPath.slice(index + marker.length);
}

function collectNpmPackagesFromLock(packages: Record<string, unknown>, manifestPath: string): DependencyRecord[] {
	const results: DependencyRecord[] = [];
	for (const [lockPath, raw] of Object.entries(packages)) {
		if (!lockPath || !raw || typeof raw !== 'object') { continue; }
		const item = raw as Record<string, unknown>;
		const name = typeof item.name === 'string' ? item.name : packageNameFromLockPath('/' + lockPath);
		const version = typeof item.version === 'string' ? item.version : undefined;
		if (!name || !version || !isExactVersion(version) || item.link === true) { continue; }
		results.push({ name, version, ecosystem: 'npm', manifestPath });
	}
	return results;
}

function collectNpmV1Dependencies(dependencies: unknown, manifestPath: string, results: DependencyRecord[]): void {
	if (!dependencies || typeof dependencies !== 'object' || Array.isArray(dependencies)) { return; }
	for (const [name, raw] of Object.entries(dependencies as Record<string, unknown>)) {
		if (!raw || typeof raw !== 'object') { continue; }
		const item = raw as Record<string, unknown>;
		if (typeof item.version === 'string' && isExactVersion(item.version) && item.link !== true) {
			results.push({ name, version: item.version, ecosystem: 'npm', manifestPath });
		}
		collectNpmV1Dependencies(item.dependencies, manifestPath, results);
	}
}

/** Supports npm lockfile versions 1, 2 and 3 (package-lock and npm-shrinkwrap). */
export function parsePackageLock(content: string, manifestPath: string): DependencyRecord[] {
	const parsed = JSON.parse(content) as Record<string, unknown>;
	const results: DependencyRecord[] = [];
	if (parsed.packages && typeof parsed.packages === 'object' && !Array.isArray(parsed.packages)) {
		results.push(...collectNpmPackagesFromLock(parsed.packages as Record<string, unknown>, manifestPath));
	} else {
		collectNpmV1Dependencies(parsed.dependencies, manifestPath, results);
	}
	return deduplicate(results);
}

export function parsePipfileLock(content: string, manifestPath: string): DependencyRecord[] {
	const parsed = JSON.parse(content) as Record<string, unknown>;
	const results: DependencyRecord[] = [];
	for (const section of ['default', 'develop']) {
		const entries = parsed[section];
		if (!entries || typeof entries !== 'object' || Array.isArray(entries)) { continue; }
		for (const [name, raw] of Object.entries(entries as Record<string, unknown>)) {
			if (!raw || typeof raw !== 'object') { continue; }
			const versionSpec = (raw as Record<string, unknown>).version;
			if (typeof versionSpec !== 'string') { continue; }
			const version = versionSpec.replace(/^==/, '');
			if (isExactVersion(version)) { results.push({ name: normalizePythonName(name), version, ecosystem: 'PyPI', manifestPath }); }
		}
	}
	return deduplicate(results);
}

/**
 * Poetry and uv lockfiles contain repeated [[package]] TOML blocks.
 * This narrow parser reads only the exact name/version fields and deliberately ignores
 * source, hashes, dependency constraints and other TOML values.
 */
export function parseTomlLock(content: string, manifestPath: string): DependencyRecord[] {
	const base = path.basename(manifestPath).toLowerCase();
	const ecosystem: PackageEcosystem = 'PyPI';
	const packageBlocks = content.split(/^\s*\[\[package\]\]\s*$/m).slice(1);
	const results: DependencyRecord[] = [];
	for (const block of packageBlocks) {
		const name = /^\s*name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
		const version = /^\s*version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
		const source = /^\s*source\s*=\s*\{([^}]+)\}/m.exec(block)?.[1] ?? '';
		const hasNonRegistrySource = /\b(?:git|url|directory|editable|file)\s*=/.test(source)
			|| /^\s*(?:url|git|path|directory)\s*=\s*["']/m.test(block);
		// Do not query OSV as PyPI for git, URL, editable or local directory dependencies.
		if (hasNonRegistrySource) { continue; }
		if (!name || !version || !isExactVersion(version)) { continue; }
		results.push({ name: normalizePythonName(name), version, ecosystem, manifestPath });
	}
	if (base !== 'poetry.lock' && base !== 'uv.lock') { return []; }
	return deduplicate(results);
}

function deduplicate(items: DependencyRecord[]): DependencyRecord[] {
	const seen = new Set<string>();
	return items.filter((item) => {
		const key = [item.manifestPath, item.ecosystem, item.name.toLowerCase(), item.version].join('|');
		if (seen.has(key)) { return false; }
		seen.add(key);
		return true;
	});
}

export function parseDependencyManifest(filePath: string, content: string): DependencyRecord[] {
	const base = path.basename(filePath).toLowerCase();
	if (base === 'requirements.txt' || base.endsWith('.requirements.txt')) { return parseRequirementsTxt(content, filePath); }
	if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') { return parsePackageLock(content, filePath); }
	if (base === 'pipfile.lock') { return parsePipfileLock(content, filePath); }
	if (base === 'poetry.lock' || base === 'uv.lock') { return parseTomlLock(content, filePath); }
	if (base === 'composer.lock' || base === 'packages.lock.json' || base === 'pnpm-lock.yaml' || base === 'yarn.lock') { return []; }
	return [];
}

function osvSeverity(vulnerability: OsvVulnerability): SemgrepFinding['severity'] {
	const severity = vulnerability.database_specific?.severity;
	if (typeof severity === 'string') {
		const value = severity.toUpperCase();
		if (value === 'CRITICAL' || value === 'HIGH') { return 'ERROR'; }
		if (value === 'LOW') { return 'INFO'; }
		if (value === 'MEDIUM' || value === 'MODERATE') { return 'WARNING'; }
	}
	// Do not invent a score where the database has not supplied a recognized severity.
	return 'WARNING';
}

function cweFor(vulnerability: OsvVulnerability): string | undefined {
	const values = vulnerability.database_specific?.cwe_ids;
	if (!Array.isArray(values)) { return undefined; }
	const first = values.find((value) => typeof value === 'string');
	return typeof first === 'string' ? first : undefined;
}

function fixedVersionsFor(dependency: DependencyRecord, vulnerability: OsvVulnerability): string[] {
	const expectedEcosystem = dependency.ecosystem === 'Packagist' ? 'Packagist' : dependency.ecosystem;
	const matching = (vulnerability.affected ?? []).filter((affected) =>
		affected.package?.name === dependency.name && affected.package?.ecosystem === expectedEcosystem);
	const versions = new Set<string>();
	for (const affected of matching) {
		for (const range of affected.ranges ?? []) {
			for (const event of range.events ?? []) {
				if (typeof event.fixed === 'string' && isExactVersion(event.fixed)) { versions.add(event.fixed); }
			}
		}
	}
	return [...versions].sort();
}

export function mapOsvVulnerability(dependency: DependencyRecord, vulnerability: OsvVulnerability): SemgrepFinding {
	const id = typeof vulnerability.id === 'string' ? vulnerability.id : 'unknown';
	const summary = typeof vulnerability.summary === 'string' && vulnerability.summary.trim()
		? vulnerability.summary.trim()
		: 'Known vulnerability reported by OSV.';
	const fixedVersions = fixedVersionsFor(dependency, vulnerability);
	const fixed = fixedVersions.length === 1 ? fixedVersions[0] : undefined;
	const aliases = Array.isArray(vulnerability.aliases) ? vulnerability.aliases.filter((value): value is string => typeof value === 'string').slice(0, 30) : [];
	const cvssVectors = (vulnerability.severity ?? [])
		.filter((entry) => typeof entry.type === 'string' && /^CVSS_/i.test(entry.type) && typeof entry.score === 'string' && /^CVSS:/i.test(entry.score))
		.map((entry) => entry.score as string).slice(0, 5);
	const references = (vulnerability.references ?? [])
		.map((item) => item.url)
		.filter((url): url is string => typeof url === 'string' && /^https?:\/\//i.test(url))
		.slice(0, 5);
	return {
		ruleId: 'batats.sca.osv',
		message: dependency.name + '@' + dependency.version + ' is affected by ' + id + ': ' + summary
			+ (fixed ? ' Fixed in ' + fixed + '.' : fixedVersions.length > 1 ? ' OSV supplied multiple fixed-version candidates: ' + fixedVersions.join(', ') + '.' : ' No package-matched fixed version was supplied by OSV.'),
		severity: osvSeverity(vulnerability),
		start: { line: 1, column: 1 },
		end: { line: 1, column: 2 },
		cwe: cweFor(vulnerability),
		category: 'sca',
		confidence: 'HIGH',
		filePath: dependency.manifestPath,
		packId: 'sca',
		technology: dependency.ecosystem,
		references,
		vulnerabilityId: id,
		...(cvssVectors.length ? { vulnerabilityCvssVectors: cvssVectors } : {}),
		...(aliases.length ? { vulnerabilityAliases: aliases } : {}),
		...(fixed ? { fixedVersion: fixed } : {}),
		...(fixedVersions.length ? { fixedVersions } : {}),
		supplyChainDependency: {
			name: dependency.name, version: dependency.version, ecosystem: dependency.ecosystem,
			manifestPath: dependency.manifestPath, directness: dependency.directness ?? 'unknown',
			...(dependency.dependencyPath ? { dependencyPath: dependency.dependencyPath } : {}),
			...(dependency.scope ? { scope: dependency.scope } : {}),
		},
	};
}

export interface OsvQueryOptions {
	fetcher?: typeof fetch;
	signal?: AbortSignal;
	endpoint?: string;
	chunkSize?: number;
	requestTimeoutMs?: number;
}

async function requestOsvJson(
	fetcher: typeof fetch,
	url: string,
	init: RequestInit,
	parentSignal: AbortSignal | undefined,
	timeoutMs: number,
): Promise<Record<string, unknown>> {
	const controller = new AbortController();
	let timedOut = false;
	const abortFromParent = () => controller.abort();
	if (parentSignal?.aborted) { controller.abort(); }
	else { parentSignal?.addEventListener('abort', abortFromParent, { once: true }); }
	const timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
	try {
		const response = await fetcher(url, { ...init, signal: controller.signal });
		if (!response.ok) { throw new Error('OSV request failed with HTTP ' + response.status + '.'); }
		const payload = await response.json();
		if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
			throw new Error('OSV returned an invalid JSON response.');
		}
		return payload as Record<string, unknown>;
	} catch (error) {
		if (timedOut) { throw new Error('OSV request timed out after ' + timeoutMs + ' ms.'); }
		if (parentSignal?.aborted) { throw new Error('OSV query was cancelled.'); }
		throw error;
	} finally {
		clearTimeout(timer);
		parentSignal?.removeEventListener('abort', abortFromParent);
	}
}

/**
 * Sends only package name, ecosystem and exact pinned version to OSV.
 * No source file or manifest content is transmitted.
 */
export async function queryOsv(dependencies: readonly DependencyRecord[], options: OsvQueryOptions = {}): Promise<SemgrepFinding[]> {
	if (dependencies.length === 0) { return []; }
	if (dependencies.length > MAX_DEPENDENCIES) {
		throw new Error('BATATS SCA supports up to ' + MAX_DEPENDENCIES + ' exact-pinned dependencies per run. Narrow the manifests and retry.');
	}
	const fetcher = options.fetcher ?? fetch;
	const endpoint = (options.endpoint ?? 'https://api.osv.dev/v1').replace(/\/+$/, '');
	const configuredTimeout = options.requestTimeoutMs ?? 15_000;
	const timeoutMs = Math.max(100, Math.min(60_000, Number.isFinite(configuredTimeout) ? Math.floor(configuredTimeout) : 15_000));
	const chunkSize = Math.max(1, Math.min(MAX_BATCH, Math.floor(options.chunkSize ?? MAX_BATCH)));
	const dependencyVulns = new Map<number, Set<string>>();
	const vulnDetails = new Map<string, OsvVulnerability>();

	for (let offset = 0; offset < dependencies.length; offset += chunkSize) {
		const chunk = dependencies.slice(offset, offset + chunkSize);
		let pending: Array<{ dependencyIndex: number; query: OsvPackageQuery }> = chunk.map((dependency, index) => ({
			dependencyIndex: offset + index,
			query: {
				package: { name: dependency.name, ecosystem: dependency.ecosystem },
				version: dependency.version,
			},
		}));

		for (let page = 0; pending.length > 0 && page < 10; page++) {
			const raw = await requestOsvJson(fetcher, endpoint + '/querybatch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
				body: JSON.stringify({ queries: pending.map((item) => item.query) }),
			}, options.signal, timeoutMs);
			const results = raw.results;
			if (!Array.isArray(results) || results.length !== pending.length) {
				throw new Error('OSV returned an unexpected querybatch response. No dependency findings were replaced.');
			}
			const next: typeof pending = [];
			for (let index = 0; index < results.length; index++) {
				const result = results[index] as OsvQueryResult;
				const item = pending[index];
				const ids = dependencyVulns.get(item.dependencyIndex) ?? new Set<string>();
				for (const vulnerability of result.vulns ?? []) {
					if (typeof vulnerability.id === 'string') { ids.add(vulnerability.id); }
				}
				dependencyVulns.set(item.dependencyIndex, ids);
				if (typeof result.next_page_token === 'string') {
					next.push({
						dependencyIndex: item.dependencyIndex,
						query: { ...item.query, page_token: result.next_page_token },
					});
				}
			}
			pending = next;
			if (page === 9 && pending.length > 0) {
				throw new Error('OSV returned more than 10 pages for one dependency query. Narrow the scan and retry.');
			}
		}
	}

	const vulnIds = [...new Set([...dependencyVulns.values()].flatMap((ids) => [...ids]))];
	for (let offset = 0; offset < vulnIds.length; offset += 10) {
		const chunk = vulnIds.slice(offset, offset + 10);
		await Promise.all(chunk.map(async (id) => {
			const vulnerability = await requestOsvJson(fetcher, endpoint + '/vulns/' + encodeURIComponent(id), {
				headers: { Accept: 'application/json' },
			}, options.signal, timeoutMs) as unknown as OsvVulnerability;
			if (typeof vulnerability.id === 'string') { vulnDetails.set(vulnerability.id, vulnerability); }
		}));
	}

	const findings: SemgrepFinding[] = [];
	for (const [dependencyIndex, ids] of dependencyVulns) {
		const dependency = dependencies[dependencyIndex];
		for (const id of ids) {
			const vulnerability = vulnDetails.get(id);
			if (vulnerability) { findings.push(mapOsvVulnerability(dependency, vulnerability)); }
		}
	}
	return findings;
}
