import { randomUUID } from 'crypto';
import * as path from 'path';
import { DependencyRecord, PackageEcosystem, parseDependencyManifest } from './scaScanner';

export type DependencyDirectness = 'direct' | 'transitive' | 'unknown';
export interface SupplyChainComponent extends DependencyRecord {
	bomRef: string; purl: string; directness: DependencyDirectness; source: string; scope?: string; license?: string;
}
export interface SupplyChainEdge { from: string; to: string; }
export interface SupplyChainGraph { manifestPath: string; rootRef: string; components: SupplyChainComponent[]; edges: SupplyChainEdge[]; }
export interface LicenseAuditItem {
	purl: string; name: string; version: string; license: string | null;
	status: 'identified' | 'review' | 'unknown'; manifest: string; reason: string;
}
export interface CycloneDxComponent {
	type: 'library'; 'bom-ref': string; name: string; version: string; purl: string;
	licenses?: Array<{ license: { name: string } }>;
	properties: Array<{ name: string; value: string }>;
}
export interface CycloneDxSbom {
	bomFormat: 'CycloneDX'; specVersion: '1.5'; serialNumber: string; version: number;
	metadata: { timestamp: string; component: { type: 'application'; name: string; 'bom-ref': string } };
	components: CycloneDxComponent[]; dependencies: Array<{ ref: string; dependsOn: string[] }>;
}
const REGISTRY_SOURCE = /^(?:registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index|registry\+https:\/\/index\.crates\.io)/i;
const DEFAULT_REVIEW_LICENSES = ['GPL-3.0-only', 'GPL-3.0-or-later', 'AGPL-3.0-only', 'AGPL-3.0-or-later', 'SSPL-1.0'];

function exactVersion(value: string): boolean {
	return /^(?:v)?[0-9][A-Za-z0-9.+!_-]*$/.test(value) && !/[<>=*{},\s]/.test(value);
}
function encodeSegment(value: string): string { return encodeURIComponent(value).replace(/%2F/gi, '/'); }
export function packageUrl(ecosystem: PackageEcosystem, name: string, version: string): string {
	if (!exactVersion(version)) { throw new Error('Cannot create a package URL for a non-exact version.'); }
	switch (ecosystem) {
		case 'npm': return 'pkg:npm/' + (name.startsWith('@') ? '%40' + encodeSegment(name.slice(1)) : encodeSegment(name)) + '@' + encodeSegment(version);
		case 'PyPI': return 'pkg:pypi/' + encodeSegment(name.toLowerCase().replace(/[-_.]+/g, '-')) + '@' + encodeSegment(version);
		case 'Maven': {
			const split = name.split(':');
			if (split.length !== 2 || !split[0] || !split[1]) { throw new Error('Maven coordinates must use group:artifact notation.'); }
			return 'pkg:maven/' + encodeSegment(split[0]) + '/' + encodeSegment(split[1]) + '@' + encodeSegment(version);
		}
		case 'Go': return 'pkg:golang/' + encodeSegment(name) + '@' + encodeSegment(version);
		case 'crates.io': return 'pkg:cargo/' + encodeSegment(name) + '@' + encodeSegment(version);
	}
}
function rootReference(manifestPath: string): string {
	return 'urn:batats:manifest:' + encodeURIComponent(path.basename(manifestPath)) + ':' + encodeURIComponent(manifestPath.split(path.sep).join('/'));
}
function component(dependency: DependencyRecord, directness: DependencyDirectness, source: string, extras: { scope?: string; license?: string } = {}): SupplyChainComponent {
	const purl = packageUrl(dependency.ecosystem, dependency.name, dependency.version);
	return { ...dependency, bomRef: purl, purl, directness, source, ...(extras.scope ? { scope: extras.scope } : {}), ...(extras.license ? { license: extras.license } : {}) };
}
function dedupeComponents(items: SupplyChainComponent[]): SupplyChainComponent[] {
	const byPurl = new Map<string, SupplyChainComponent>();
	const rank: Record<DependencyDirectness, number> = { direct: 3, transitive: 2, unknown: 1 };
	for (const item of items) {
		const existing = byPurl.get(item.purl);
		if (!existing) { byPurl.set(item.purl, item); continue; }
		if (rank[item.directness] > rank[existing.directness]) { existing.directness = item.directness; }
		if (!existing.license && item.license) { existing.license = item.license; }
	}
	return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}
function tagContent(source: string, tag: string): string | undefined {
	return new RegExp('<' + tag + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + tag + '>', 'i').exec(source)?.[1];
}
function simpleTag(source: string, tag: string): string | undefined {
	return tagContent(source, tag)?.replace(/<[^>]+>/g, '').trim()
		.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
		.replace(/&quot;/g, '"').replace(/&apos;/g, "'");
}
function isInsideTagAt(source: string, position: number, tag: string): boolean {
	return source.lastIndexOf('<' + tag, position) > source.lastIndexOf('</' + tag + '>', position);
}
function parseMavenPom(content: string, manifestPath: string): SupplyChainGraph {
	if (/<!DOCTYPE|<!ENTITY/i.test(content)) { throw new Error('BATATS refused a Maven POM containing a DOCTYPE or entity declaration.'); }
	const source = content.replace(/<!--[\s\S]*?-->/g, '');
	const propertiesText = tagContent(source, 'properties') ?? '';
	const properties: Record<string, string> = {};
	for (const match of propertiesText.matchAll(/<([A-Za-z0-9_.-]+)>([^<]*)<\/\1>/g)) { properties[match[1]] = match[2].trim(); }
	const resolve = (value: string): string | undefined => {
		let current = value.trim();
		for (let index = 0; index < 8; index++) {
			const match = /^\$\{([^}]+)\}$/.exec(current);
			if (!match) { return current || undefined; }
			const resolved = properties[match[1]];
			if (!resolved || resolved === current) { return undefined; }
			current = resolved.trim();
		}
		return /^\$\{/.test(current) ? undefined : current;
	};
	const rootRef = rootReference(manifestPath);
	const components: SupplyChainComponent[] = [];
	const edges: SupplyChainEdge[] = [];
	for (const section of source.matchAll(/<dependencies(?:\s[^>]*)?>([\s\S]*?)<\/dependencies>/gi)) {
		const offset = section.index ?? 0;
		if (isInsideTagAt(source, offset, 'dependencyManagement') || isInsideTagAt(source, offset, 'build')
			|| isInsideTagAt(source, offset, 'plugin') || isInsideTagAt(source, offset, 'plugins')) { continue; }
		for (const entry of section[1].matchAll(/<dependency(?:\s[^>]*)?>([\s\S]*?)<\/dependency>/gi)) {
			const block = entry[1];
			const group = simpleTag(block, 'groupId');
			const artifact = simpleTag(block, 'artifactId');
			const rawVersion = simpleTag(block, 'version');
			const version = rawVersion ? resolve(rawVersion) : undefined;
			if (!group || !artifact || !version || !exactVersion(version)) { continue; }
			const dep: DependencyRecord = { name: group + ':' + artifact, version, ecosystem: 'Maven', manifestPath };
			const scope = simpleTag(block, 'scope') ?? 'compile';
			const licenseName = simpleTag(tagContent(block, 'licenses') ?? '', 'name');
			const license = licenseName && /^[A-Za-z0-9.+()-]+$/.test(licenseName) ? licenseName : undefined;
			const item = component(dep, 'direct', 'pom.xml', { scope, ...(license ? { license } : {}) });
			components.push(item); edges.push({ from: rootRef, to: item.bomRef });
		}
	}
	return { manifestPath, rootRef, components: dedupeComponents(components), edges: edges.filter((edge, index) => edges.findIndex((item) => item.from === edge.from && item.to === edge.to) === index) };
}
function parseGradleScript(content: string, manifestPath: string): SupplyChainGraph {
	const source = content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
	const rootRef = rootReference(manifestPath);
	const components: SupplyChainComponent[] = [];
	for (const match of source.matchAll(/\b(implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|classpath|kapt|compile|runtime)\s*(?:\(\s*)?['"]([^:'"]+):([^:'"]+):([^:'"]+)['"]\s*\)?/g)) {
		const [, configuration, group, artifact, version] = match;
		if (!exactVersion(version)) { continue; }
		const dep: DependencyRecord = { name: group + ':' + artifact, version, ecosystem: 'Maven', manifestPath };
		components.push(component(dep, 'direct', path.basename(manifestPath), { scope: configuration }));
	}
	const unique = dedupeComponents(components);
	return { manifestPath, rootRef, components: unique, edges: unique.map((item) => ({ from: rootRef, to: item.bomRef })) };
}
function parseGradleLock(content: string, manifestPath: string): SupplyChainGraph {
	const rootRef = rootReference(manifestPath);
	const components: SupplyChainComponent[] = [];
	for (const raw of content.split(/\r?\n/)) {
		const line = raw.trim();
		if (!line || line.startsWith('#') || line.startsWith('empty=')) { continue; }
		const match = /^([^:]+):([^:]+):([^=,\s]+)=([^\s]*)$/.exec(line);
		if (!match || !exactVersion(match[3])) { continue; }
		const dep: DependencyRecord = { name: match[1] + ':' + match[2], version: match[3], ecosystem: 'Maven', manifestPath };
		components.push(component(dep, 'unknown', 'gradle.lockfile', { scope: match[4].split(',').filter(Boolean).join(',') || 'unknown' }));
	}
	return { manifestPath, rootRef, components: dedupeComponents(components), edges: [] };
}
function parseGradleVersionCatalog(content: string, manifestPath: string): SupplyChainGraph {
	const readSection = (name: string): string => {
		const lines = content.split(/\r?\n/);
		const values: string[] = [];
		let active = false;
		for (const line of lines) {
			const heading = /^\s*\[([^\]]+)\]\s*$/.exec(line);
			if (heading) {
				if (active) { break; }
				active = heading[1] === name;
				continue;
			}
			if (active) { values.push(line); }
		}
		return values.join('\n');
	};
	const versionsText = readSection('versions');
	const librariesText = readSection('libraries');
	const versions = new Map<string, string>();
	for (const line of versionsText.split(/\r?\n/)) {
		const match = /^\s*([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/.exec(line);
		if (match && exactVersion(match[2])) { versions.set(match[1], match[2]); }
	}
	const rootRef = rootReference(manifestPath);
	const components: SupplyChainComponent[] = [];
	for (const line of librariesText.split(/\r?\n/)) {
		const raw = /^\s*[A-Za-z0-9_.-]+\s*=\s*(.+?)\s*(?:#.*)?$/.exec(line)?.[1];
		if (!raw) { continue; }
		const stringNotation = /^["']([^:"']+):([^:"']+):([^"']+)["']$/.exec(raw);
		let group: string | undefined; let artifact: string | undefined; let version: string | undefined;
		if (stringNotation) { [, group, artifact, version] = stringNotation; }
		else {
			const module = /module\s*=\s*["']([^:"']+):([^"']+)["']/.exec(raw);
			const literalVersion = /version\s*=\s*["']([^"']+)["']/.exec(raw);
			const versionRef = /version\.ref\s*=\s*["']([^"']+)["']/.exec(raw);
			if (module) { group = module[1]; artifact = module[2]; }
			version = literalVersion?.[1] ?? (versionRef ? versions.get(versionRef[1]) : undefined);
		}
		if (!group || !artifact || !version || !exactVersion(version)) { continue; }
		const dep: DependencyRecord = { name: group + ':' + artifact, version, ecosystem: 'Maven', manifestPath };
		components.push(component(dep, 'unknown', 'libs.versions.toml'));
	}
	const unique = dedupeComponents(components);
	return { manifestPath, rootRef, components: unique, edges: [] };
}
function parseGoMod(content: string, manifestPath: string): SupplyChainGraph {
	const rootRef = rootReference(manifestPath);
	const components: SupplyChainComponent[] = [];
	const source = content.replace(/^\s*\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
	const lines = source.split(/\r?\n/);
	let inRequire = false;
	for (const raw of lines) {
		const line = raw.trim();
		if (!line) { continue; }
		if (/^require\s*\($/.test(line)) { inRequire = true; continue; }
		if (inRequire && line === ')') { inRequire = false; continue; }
		const entry = inRequire ? line : (/^require\s+/.test(line) ? line.replace(/^require\s+/, '') : '');
		if (!entry) { continue; }
		const match = /^([^\s]+)\s+(v[0-9][A-Za-z0-9.+-]*)(?:\s+\/\/\s*(indirect))?$/.exec(entry);
		if (!match || !exactVersion(match[2])) { continue; }
		const dep: DependencyRecord = { name: match[1], version: match[2], ecosystem: 'Go', manifestPath };
		components.push(component(dep, match[3] ? 'transitive' : 'direct', 'go.mod'));
	}
	const unique = dedupeComponents(components);
	return { manifestPath, rootRef, components: unique, edges: unique.filter((item) => item.directness === 'direct').map((item) => ({ from: rootRef, to: item.bomRef })) };
}
function parseCargoLock(content: string, manifestPath: string): SupplyChainGraph {
	const rootRef = rootReference(manifestPath);
	const blocks = content.split(/^\s*\[\[package\]\]\s*$/m).slice(1);
	const packages = new Map<string, SupplyChainComponent>();
	const pending: Array<{ owner: string; raw: string }> = [];
	const roots: string[] = [];
	for (const block of blocks) {
		const name = /^\s*name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
		const version = /^\s*version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
		const src = /^\s*source\s*=\s*"([^"]+)"/m.exec(block)?.[1];
		if (!name || !version || !exactVersion(version)) { continue; }
		const dependencyLines = /dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(block)?.[1] ?? '';
		const refs = [...dependencyLines.matchAll(/"([^"]+)"/g)].map((match) => match[1]);
		if (!src) { roots.push(...refs); continue; }
		if (!REGISTRY_SOURCE.test(src)) { continue; }
		const dep: DependencyRecord = { name, version, ecosystem: 'crates.io', manifestPath };
		const item = component(dep, 'unknown', 'Cargo.lock');
		packages.set(name + '@' + version, item);
		for (const raw of refs) { pending.push({ owner: item.bomRef, raw }); }
	}
	const rootEdges: SupplyChainEdge[] = []; const innerEdges: SupplyChainEdge[] = []; const directRefs = new Set<string>();
	const parseRef = (raw: string): string | undefined => {
		const match = /^([^\s]+)\s+([^\s(]+)(?:\s+\([^)]*\))?$/.exec(raw);
		return match ? match[1] + '@' + match[2] : undefined;
	};
	for (const raw of roots) {
		const item = packages.get(parseRef(raw) ?? '');
		if (item) { directRefs.add(item.bomRef); rootEdges.push({ from: rootRef, to: item.bomRef }); }
	}
	for (const entry of pending) {
		const item = packages.get(parseRef(entry.raw) ?? '');
		if (item) { innerEdges.push({ from: entry.owner, to: item.bomRef }); }
	}
	const components = dedupeComponents([...packages.values()].map((item) => ({
		...item,
		directness: directRefs.has(item.bomRef) ? 'direct' as const
			: (pending.some((entry) => entry.raw.includes(item.name + ' ' + item.version)) ? 'transitive' as const : 'unknown' as const),
	})));
	const allEdges = [...rootEdges, ...innerEdges];
	return { manifestPath, rootRef, components, edges: allEdges.filter((edge, index) => allEdges.findIndex((item) => item.from === edge.from && item.to === edge.to) === index) };
}
function packageNameFromPath(lockPath: string): string {
	const prefix = 'node_modules/'; const marker = '/node_modules/';
	const index = lockPath.lastIndexOf(marker);
	return lockPath.startsWith(prefix) ? lockPath.slice(prefix.length) : (index >= 0 ? lockPath.slice(index + marker.length) : '');
}
function parseNpmLock(content: string, manifestPath: string): SupplyChainGraph {
	const parsed = JSON.parse(content) as Record<string, unknown>;
	const rootRef = rootReference(manifestPath);
	const packageMap = parsed.packages && typeof parsed.packages === 'object' && !Array.isArray(parsed.packages)
		? parsed.packages as Record<string, unknown> : undefined;
	if (!packageMap) {
		const components: SupplyChainComponent[] = []; const edges: SupplyChainEdge[] = [];
		const visit = (items: unknown, parentRef: string, directness: DependencyDirectness): void => {
			if (!items || typeof items !== 'object' || Array.isArray(items)) { return; }
			for (const [name, raw] of Object.entries(items as Record<string, unknown>)) {
				if (!raw || typeof raw !== 'object') { continue; }
				const item = raw as Record<string, unknown>; const version = typeof item.version === 'string' ? item.version : '';
				if (!version || !exactVersion(version) || item.link === true) { continue; }
				const dep: DependencyRecord = { name, version, ecosystem: 'npm', manifestPath };
				const value = component(dep, directness, 'package-lock.json', typeof item.license === 'string' ? { license: item.license } : {});
				components.push(value); edges.push({ from: parentRef, to: value.bomRef });
				visit(item.dependencies, value.bomRef, 'transitive');
			}
		};
		visit(parsed.dependencies, rootRef, 'direct');
		return { manifestPath, rootRef, components: dedupeComponents(components), edges: edges.filter((edge, index) => edges.findIndex((item) => item.from === edge.from && item.to === edge.to) === index) };
	}
	const entries = Object.entries(packageMap).filter(([key, raw]) => key && raw && typeof raw === 'object');
	const byPath = new Map<string, SupplyChainComponent>();
	const components: SupplyChainComponent[] = [];
	for (const [key, rawValue] of entries) {
		const raw = rawValue as Record<string, unknown>;
		if (raw.link === true) { continue; }
		const name = typeof raw.name === 'string' ? raw.name : packageNameFromPath(key);
		const version = typeof raw.version === 'string' ? raw.version : '';
		if (!name || !key.includes('node_modules/') || !version || !exactVersion(version)) { continue; }
		const license = typeof raw.license === 'string' ? raw.license
			: (raw.license && typeof raw.license === 'object' && typeof (raw.license as Record<string, unknown>).type === 'string'
				? String((raw.license as Record<string, unknown>).type) : undefined);
		const dep: DependencyRecord = { name, version, ecosystem: 'npm', manifestPath };
		const item = component(dep, 'unknown', 'package-lock.json', license ? { license } : {});
		byPath.set(key, item); components.push(item);
	}
	const resolvePackage = (ownerPath: string, dependencyName: string): SupplyChainComponent | undefined => {
		let prefix = ownerPath;
		while (prefix) {
			const found = byPath.get(prefix + '/node_modules/' + dependencyName);
			if (found) { return found; }
			const marker = '/node_modules/'; const last = prefix.lastIndexOf(marker);
			if (last < 0) { break; }
			prefix = prefix.slice(0, last);
		}
		return byPath.get('node_modules/' + dependencyName);
	};
	const edges: SupplyChainEdge[] = []; const direct = new Set<string>();
	const root = packageMap[''] && typeof packageMap[''] === 'object' ? packageMap[''] as Record<string, unknown> : {};
	for (const section of [root.dependencies, root.devDependencies, root.optionalDependencies, root.peerDependencies]) {
		if (!section || typeof section !== 'object' || Array.isArray(section)) { continue; }
		for (const name of Object.keys(section as Record<string, unknown>)) {
			const target = resolvePackage('', name);
			if (target) { direct.add(target.bomRef); edges.push({ from: rootRef, to: target.bomRef }); }
		}
	}
	for (const [key, rawValue] of entries) {
		const owner = byPath.get(key); const raw = rawValue as Record<string, unknown>;
		if (!owner) { continue; }
		for (const section of [raw.dependencies, raw.optionalDependencies, raw.peerDependencies]) {
			if (!section || typeof section !== 'object' || Array.isArray(section)) { continue; }
			for (const name of Object.keys(section as Record<string, unknown>)) {
				const target = resolvePackage(key, name);
				if (target) { edges.push({ from: owner.bomRef, to: target.bomRef }); }
			}
		}
	}
	for (const item of components) { item.directness = direct.has(item.bomRef) ? 'direct' : 'transitive'; }
	return { manifestPath, rootRef, components: dedupeComponents(components), edges: edges.filter((edge, index) => edges.findIndex((other) => other.from === edge.from && other.to === edge.to) === index) };
}
function graphFromFlatDependencies(dependencies: DependencyRecord[], manifestPath: string, directness: DependencyDirectness): SupplyChainGraph {
	const rootRef = rootReference(manifestPath);
	const components = dedupeComponents(dependencies.map((item) => component(item, directness, path.basename(manifestPath))));
	return { manifestPath, rootRef, components, edges: directness === 'direct' ? components.map((item) => ({ from: rootRef, to: item.bomRef })) : [] };
}

/** Parses exact versions locally. No package manager, build script or source code is executed. */
export function parseSupplyChainManifest(filePath: string, content: string): SupplyChainGraph {
	const base = path.basename(filePath).toLowerCase();
	if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') { return parseNpmLock(content, filePath); }
	if (base === 'pom.xml') { return parseMavenPom(content, filePath); }
	if (base === 'build.gradle' || base === 'build.gradle.kts' || base.endsWith('.gradle')) { return parseGradleScript(content, filePath); }
	if (base === 'gradle.lockfile') { return parseGradleLock(content, filePath); }
	if (base === 'libs.versions.toml') { return parseGradleVersionCatalog(content, filePath); }
	if (base === 'go.mod') { return parseGoMod(content, filePath); }
	if (base === 'cargo.lock') { return parseCargoLock(content, filePath); }
	const dependencies = parseDependencyManifest(filePath, content);
	const directness: DependencyDirectness = base === 'requirements.txt' || base.endsWith('.requirements.txt') ? 'direct' : 'unknown';
	return graphFromFlatDependencies(dependencies, filePath, directness);
}

export function buildCycloneDxSbom(graphs: readonly SupplyChainGraph[], projectName: string): CycloneDxSbom {
	const componentsByRef = new Map<string, CycloneDxComponent>();
	const dependencyMap = new Map<string, Set<string>>();
	const rootRef = 'urn:batats:workspace:' + encodeURIComponent(projectName || 'workspace');
	const addEdge = (from: string, to: string): void => { const values = dependencyMap.get(from) ?? new Set<string>(); values.add(to); dependencyMap.set(from, values); };
	for (const graph of graphs) {
		for (const item of graph.components) {
			const existing = componentsByRef.get(item.bomRef);
			const properties = [
				{ name: 'batats:ecosystem', value: item.ecosystem },
				{ name: 'batats:directness', value: item.directness },
				{ name: 'batats:source-manifest', value: path.basename(graph.manifestPath) },
			];
			const licenses = item.license ? [{ license: { name: item.license } }] : undefined;
			componentsByRef.set(item.bomRef, {
				type: 'library', 'bom-ref': item.bomRef, name: item.name, version: item.version, purl: item.purl,
				...(licenses ? { licenses } : {}),
				properties: existing ? [...existing.properties, ...properties] : properties,
			});
			dependencyMap.set(item.bomRef, dependencyMap.get(item.bomRef) ?? new Set<string>());
		}
		for (const edge of graph.edges) { addEdge(edge.from === graph.rootRef ? rootRef : edge.from, edge.to); }
	}
	const components = [...componentsByRef.values()].sort((a, b) => a.purl.localeCompare(b.purl));
	const refs = new Set(components.map((item) => item['bom-ref']));
	const dependencies = [
		{ ref: rootRef, dependsOn: [...(dependencyMap.get(rootRef) ?? [])].filter((ref) => refs.has(ref)).sort() },
		...components.map((item) => ({ ref: item['bom-ref'], dependsOn: [...(dependencyMap.get(item['bom-ref']) ?? [])].filter((ref) => refs.has(ref)).sort() })),
	];
	return {
		bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
		metadata: { timestamp: new Date().toISOString(), component: { type: 'application', name: projectName || 'workspace', 'bom-ref': rootRef } },
		components, dependencies,
	};
}

export function auditLicenses(graphs: readonly SupplyChainGraph[], reviewLicenses: readonly string[] = DEFAULT_REVIEW_LICENSES): LicenseAuditItem[] {
	const review = new Set(reviewLicenses.map((value) => value.trim().toUpperCase()));
	const byPurl = new Map<string, LicenseAuditItem>();
	for (const graph of graphs) {
		for (const item of graph.components) {
			const license = item.license?.trim() || null;
			const normalized = license?.toUpperCase();
			const status: LicenseAuditItem['status'] = !license ? 'unknown'
				: ([...review].some((id) => normalized === id || normalized?.includes(id)) ? 'review' : 'identified');
			const reason = !license
				? 'No license expression was present in the inspected local manifest or lockfile; verify upstream metadata.'
				: status === 'review'
					? 'Matches a configured review signal. This is not a legal conclusion or compatibility decision.'
					: 'License metadata was present locally; verify it against the package publisher and project policy.';
			if (!byPurl.has(item.purl) || (byPurl.get(item.purl)?.status === 'unknown' && status !== 'unknown')) {
				byPurl.set(item.purl, { purl: item.purl, name: item.name, version: item.version, license, status, manifest: path.basename(graph.manifestPath), reason });
			}
		}
	}
	return [...byPurl.values()].sort((a, b) => a.status.localeCompare(b.status) || a.name.localeCompare(b.name));
}
export function createLicenseReport(items: readonly LicenseAuditItem[], projectName: string): string {
	const counts = { identified: 0, review: 0, unknown: 0 };
	for (const item of items) { counts[item.status]++; }
	return [
		'# BATATS License & Supply-Chain Review', '',
		'Project: ' + (projectName || 'workspace'), 'Generated: ' + new Date().toISOString(), '',
		'- Dependencies: ' + items.length, '- Identified license metadata: ' + counts.identified,
		'- Review-policy matches: ' + counts.review, '- Unknown / unreported: ' + counts.unknown, '',
		'This is a metadata review aid, not legal advice or a license-compliance certification. Unknown means the inspected local manifest did not contain license metadata; it does not mean the package has no license.', '',
		'| Dependency | Version | License metadata | Status | Manifest |',
		'|---|---|---|---|---|',
		...items.map((item) => '| ' + item.name.replace(/\|/g, '\\|') + ' | ' + item.version + ' | ' + (item.license ?? 'Unknown') + ' | ' + item.status + ' | ' + item.manifest + ' |'),
		'', '## Review policy', '',
		'GPL-3.0-only, GPL-3.0-or-later, AGPL-3.0-only, AGPL-3.0-or-later and SSPL-1.0 are default review signals. BATATS does not decide license compatibility, and locally recorded identifiers are not independently verified against upstream registries.',
	].join('\n');
}
export function validateCycloneDxSbom(value: unknown): value is CycloneDxSbom {
	if (!value || typeof value !== 'object' || Array.isArray(value)) { return false; }
	const item = value as Record<string, unknown>;
	if (item.bomFormat !== 'CycloneDX' || item.specVersion !== '1.5' || item.version !== 1) { return false; }
	if (typeof item.serialNumber !== 'string' || !item.serialNumber.startsWith('urn:uuid:')) { return false; }
	if (!item.metadata || typeof item.metadata !== 'object' || !Array.isArray(item.components) || !Array.isArray(item.dependencies)) { return false; }
	const refs = new Set<string>();
	for (const entry of item.components as Array<Record<string, unknown>>) {
		if (!entry || entry.type !== 'library' || typeof entry.name !== 'string' || typeof entry.version !== 'string'
			|| typeof entry.purl !== 'string' || typeof entry['bom-ref'] !== 'string' || refs.has(entry['bom-ref'] as string)) { return false; }
		refs.add(entry['bom-ref'] as string);
	}
	for (const entry of item.dependencies as Array<Record<string, unknown>>) {
		if (!entry || typeof entry.ref !== 'string' || !Array.isArray(entry.dependsOn) || entry.dependsOn.some((ref) => typeof ref !== 'string')) { return false; }
	}
	return true;
}