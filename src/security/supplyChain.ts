import { randomUUID } from 'crypto';
import * as path from 'path';
import { DependencyRecord, PackageEcosystem, parseDependencyManifest } from './scaScanner';

export type DependencyDirectness = 'direct' | 'transitive' | 'unknown';
export interface SupplyChainComponent extends DependencyRecord {
	bomRef: string; purl: string; directness: DependencyDirectness; source: string; scope?: string; license?: string; dependencyPath?: string[];
}
export interface SupplyChainEdge { from: string; to: string; }
export interface SupplyChainGraph { manifestPath: string; rootRef: string; components: SupplyChainComponent[]; edges: SupplyChainEdge[]; completeness?: 'complete' | 'partial'; limitations?: string[]; }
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
	bomFormat: 'CycloneDX'; specVersion: '1.7'; serialNumber: string; version: number;
	metadata: { timestamp: string; component: { type: 'application'; name: string; 'bom-ref': string }; lifecycles: Array<{ phase: 'pre-build' }>; properties: Array<{ name: string; value: string }> };
	components: CycloneDxComponent[]; dependencies: Array<{ ref: string; dependsOn: string[] }>;
	compositions: Array<{ aggregate: 'complete' | 'incomplete' | 'unknown'; assemblies: string[] }>;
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
		case 'NuGet': return 'pkg:nuget/' + encodeSegment(name) + '@' + encodeSegment(version);
		case 'Packagist': return 'pkg:composer/' + encodeSegment(name) + '@' + encodeSegment(version);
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

function packageKeyParts(value: string): { name: string; version?: string } {
	const key = value.trim().replace(/^['"]|['"]$/g, '').replace(/^\//, '').replace(/\([^)]*\)$/, '');
	const separator = key.lastIndexOf('@');
	if (separator > 0) { return { name: key.slice(0, separator), version: key.slice(separator + 1) }; }
	return { name: key };
}

function resolvePackageEdges(
	rootRef: string,
	components: SupplyChainComponent[],
	pending: Array<{ owner?: string; name: string; version?: string }>,
	directNames: Set<string> = new Set(),
): SupplyChainGraph {
	const byName = new Map<string, SupplyChainComponent[]>();
	for (const item of components) {
		const values = byName.get(item.name) ?? [];
		values.push(item);
		byName.set(item.name, values);
	}
	const edges: SupplyChainEdge[] = [];
	for (const item of components) {
		if (directNames.has(item.name)) { item.directness = 'direct'; edges.push({ from: rootRef, to: item.bomRef }); }
	}
	for (const entry of pending) {
		const choices = byName.get(entry.name) ?? [];
		const matched = entry.version ? choices.filter((item) => item.version === entry.version) : choices;
		if (matched.length === 1 && entry.owner && matched[0].bomRef !== entry.owner) {
			edges.push({ from: entry.owner, to: matched[0].bomRef });
		}
	}
	return {
		manifestPath: components[0]?.manifestPath ?? '',
		rootRef,
		components: dedupeComponents(components),
		edges: edges.filter((edge, index) => edges.findIndex((item) => item.from === edge.from && item.to === edge.to) === index),
	};
}

/** Parses common pnpm lockfile layouts without executing pnpm or evaluating YAML. */
function parsePnpmLock(content: string, manifestPath: string): SupplyChainGraph {
	const rootRef = rootReference(manifestPath);
	type PackageBlock = { key: string; version?: string; dependencies: Array<{ name: string; version?: string }> };
	const packages: PackageBlock[] = [];
	const snapshots: PackageBlock[] = [];
	const rootDependencies: Array<{ name: string; version?: string; scope: string }> = [];
	let topSection: 'none' | 'importers' | 'packages' | 'snapshots' = 'none';
	let importerSection: 'none' | 'dependencies' | 'devDependencies' | 'optionalDependencies' = 'none';
	let packageSection: 'none' | 'dependencies' | 'optionalDependencies' = 'none';
	let currentImporterPackage: { name: string; scope: string; version?: string } | undefined;
	let currentPackage: PackageBlock | undefined;
	let sectionIndent = -1;

	const packageHeader = (value: string): string | undefined => {
		const match = /^(['"]?)(\/?@?[^:\s][^:]*@[^:]+)\1:$/.exec(value.trim());
		return match?.[2];
	};
	const exactResolved = (value: string): string | undefined => {
		const normalized = packageKeyParts(value).version ?? value.replace(/^[^0-9]*/, '');
		return exactVersion(normalized) ? normalized : undefined;
	};

	for (const raw of content.split(/\r?\n/)) {
		const indent = raw.length - raw.trimStart().length;
		const line = raw.trim();
		if (!line || line.startsWith('#')) { continue; }

		if (indent === 0 && /^(importers|packages|snapshots):\s*$/.test(line)) {
			topSection = line.slice(0, line.indexOf(':')) as typeof topSection;
			importerSection = 'none'; packageSection = 'none'; sectionIndent = -1;
			currentImporterPackage = undefined; currentPackage = undefined;
			continue;
		}

		if ((topSection as string) === 'importers') {
			if (indent === 2 && line.endsWith(':')) {
				currentImporterPackage = undefined;
				importerSection = 'none';
				continue;
			}
			if (indent === 4 && /^(dependencies|devDependencies|optionalDependencies):\s*$/.test(line)) {
				importerSection = line.slice(0, line.indexOf(':')) as typeof importerSection;
				currentImporterPackage = undefined;
				continue;
			}
			if (importerSection !== 'none' && indent === 6 && line.endsWith(':')) {
				const name = line.slice(0, -1).replace(/^['"]|['"]$/g, '');
				const scope = importerSection === 'devDependencies' ? 'development' : importerSection === 'optionalDependencies' ? 'optional' : 'production';
				currentImporterPackage = { name, scope };
				continue;
			}
			if (currentImporterPackage && indent >= 8) {
				const version = /^version:\s*['"]?([^'"\s,}]+)['"]?\s*$/.exec(line);
				if (version) {
					const resolved = exactResolved(version[1]);
					currentImporterPackage.version = resolved;
					if (resolved) { rootDependencies.push({ ...currentImporterPackage, version: resolved }); }
				}
			}
			continue;
		}

		if ((topSection as string) === 'packages' || (topSection as string) === 'snapshots') {
			const header = indent === 2 ? packageHeader(line) : undefined;
			if (header) {
				currentPackage = { key: header, version: packageKeyParts(header).version, dependencies: [] };
				((topSection as string) === 'packages' ? packages : snapshots).push(currentPackage);
				packageSection = 'none'; sectionIndent = -1;
				continue;
			}
			if (!currentPackage) { continue; }
			const versionMatch = /^version:\s*['"]?([^'"\s,}]+)['"]?\s*$/.exec(line);
			if (versionMatch && !currentPackage.version) { currentPackage.version = versionMatch[1]; }
			if (/^(dependencies|optionalDependencies):\s*$/.test(line)) {
				packageSection = line.startsWith('optional') ? 'optionalDependencies' : 'dependencies';
				sectionIndent = indent;
				continue;
			}
			if (packageSection !== 'none' && indent <= sectionIndent) {
				packageSection = 'none'; sectionIndent = -1;
			}
			if (packageSection !== 'none') {
				const dependency = /^['"]?([^:'"]+)['"]?:\s*['"]?([^'"\s,}]+)['"]?\s*$/.exec(line);
				if (dependency) {
					currentPackage.dependencies.push({ name: dependency[1], version: exactResolved(dependency[2]) });
				}
			}
		}
	}

	const byIdentity = new Map<string, SupplyChainComponent>();
	for (const item of packages) {
		const parts = packageKeyParts(item.key);
		const version = item.version ?? parts.version;
		if (!parts.name || !version || !exactVersion(version)) { continue; }
		const value = component({ name: parts.name, version, ecosystem: 'npm', manifestPath }, 'unknown', 'pnpm-lock.yaml');
		byIdentity.set(value.bomRef, value);
	}
	const components = [...byIdentity.values()];
	const directRefs = new Set<string>();
	const edges: SupplyChainEdge[] = [];
	for (const root of rootDependencies) {
		const matches = components.filter((item) => item.name === root.name && item.version === root.version);
		if (matches.length === 1) {
			matches[0].directness = 'direct';
			matches[0].scope = root.scope;
			directRefs.add(matches[0].bomRef);
			edges.push({ from: rootRef, to: matches[0].bomRef });
		}
	}
	const snapshotByNameVersion = new Map<string, SupplyChainComponent>();
	for (const item of components) { snapshotByNameVersion.set(item.name + '@' + item.version, item); }
	for (const snapshot of snapshots) {
		const parts = packageKeyParts(snapshot.key);
		const version = snapshot.version ?? parts.version;
		if (!parts.name || !version) { continue; }
		const owner = snapshotByNameVersion.get(parts.name + '@' + version);
		if (!owner) { continue; }
		for (const dependency of snapshot.dependencies) {
			if (!dependency.version) { continue; }
			const target = snapshotByNameVersion.get(dependency.name + '@' + dependency.version);
			if (target && target.bomRef !== owner.bomRef) { edges.push({ from: owner.bomRef, to: target.bomRef }); }
		}
	}
	const uniqueEdges = edges.filter((edge, index) =>
		edges.findIndex((candidate) => candidate.from === edge.from && candidate.to === edge.to) === index);
	return {
		manifestPath, rootRef, components,
		edges: uniqueEdges,
		limitations: [
			'pnpm importers with non-exact, link, workspace or unresolved selectors remain outside the registry SBOM.',
			'Dependency edges are emitted only when snapshot package names and exact versions resolve to one installed component.',
		],
	};
}

/** Parses Yarn classic/Berry lock records; unresolved selectors stay unlinked and unranked. */
function parseYarnLock(content: string, manifestPath: string): SupplyChainGraph {
	const rootRef = rootReference(manifestPath);
	const blocks: Array<{ selectors: string[]; version?: string; dependencies: Array<{ name: string; version?: string }> }> = [];
	const pending: Array<{ owner?: string; name: string; version?: string }> = [];
	let current: typeof blocks[number] | undefined;
	let section: 'none' | 'dependencies' | 'optionalDependencies' = 'none';
	let sectionIndent = -1;
	for (const line of content.split(/\r?\n/)) {
		const indent = line.length - line.trimStart().length;
		const trimmed = line.trim();
		if (!trimmed || trimmed.startsWith('#')) { continue; }
		if (indent === 0 && trimmed.endsWith(':') && !/^__metadata:/.test(trimmed)) {
			const header = trimmed.slice(0, -1);
			current = { selectors: header.split(/,\s*(?=(?:"|')?@?[^,]+@)/).map((item) => item.trim().replace(/^['"]|['"]$/g, '')), dependencies: [] };
			blocks.push(current);
			section = 'none'; sectionIndent = -1;
			continue;
		}
		if (!current) { continue; }
		const version = /^(?:version\s+|version:\s*)['"]?([^'"\s]+)['"]?$/.exec(trimmed);
		if (version) { current.version = version[1].replace(/^npm:/, ''); continue; }
		if (/^(?:dependencies|optionalDependencies):\s*$/.test(trimmed)) {
			section = trimmed.startsWith('optional') ? 'optionalDependencies' : 'dependencies';
			sectionIndent = indent;
			continue;
		}
		if (section !== 'none' && indent <= sectionIndent) { section = 'none'; sectionIndent = -1; }
		if (section !== 'none') {
			const dependency = /^['"]?([^:'"]+)['"]?:\s*['"]?([^'"\s]+)['"]?$/.exec(trimmed);
			if (dependency) {
				const exact = exactVersion(dependency[2]) ? dependency[2] : undefined;
				current.dependencies.push({ name: dependency[1], version: exact });
			}
		}
	}
	const components: SupplyChainComponent[] = [];
	for (const block of blocks) {
		if (!block.version || !exactVersion(block.version)) { continue; }
		const name = block.selectors.map((selector) => packageKeyParts(selector)).find((item) => item.name)?.name;
		if (!name) { continue; }
		const value = component({ name, version: block.version, ecosystem: 'npm', manifestPath }, 'unknown', 'yarn.lock');
		components.push(value);
	}
	// Resolve package-to-package edges only when one installed version is unambiguous.
	for (const block of blocks) {
		if (!block.version || !exactVersion(block.version)) { continue; }
		const name = block.selectors.map((selector) => packageKeyParts(selector)).find((item) => item.name)?.name;
		const owner = components.find((item) => item.name === name && item.version === block.version)?.bomRef;
		for (const dependency of block.dependencies) {
			pending.push({ owner, name: dependency.name, version: dependency.version });
		}
	}
	const graph = resolvePackageEdges(rootRef, components, pending);
	graph.manifestPath = manifestPath;
	graph.limitations = ['Yarn selectors, peer contexts and root declarations require package.json resolution; directness and dependency edges are conservative and may remain unknown.'];
	return graph;
}

function parseNugetLock(content: string, manifestPath: string): SupplyChainGraph {
	const parsed = JSON.parse(content) as Record<string, unknown>;
	const rootRef = rootReference(manifestPath);
	const byIdentity = new Map<string, SupplyChainComponent>();
	const direct = new Set<string>();
	const pending: Array<{ owner?: string; name: string; version?: string }> = [];
	const rawTargets = parsed.dependencies;
	if (!rawTargets || typeof rawTargets !== 'object' || Array.isArray(rawTargets)) {
		return { manifestPath, rootRef, components: [], edges: [], limitations: ['NuGet lockfile has no dependencies object.'] };
	}
	for (const [framework, rawPackages] of Object.entries(rawTargets as Record<string, unknown>)) {
		if (!rawPackages || typeof rawPackages !== 'object' || Array.isArray(rawPackages)) { continue; }
		for (const [name, rawValue] of Object.entries(rawPackages as Record<string, unknown>)) {
			if (!rawValue || typeof rawValue !== 'object' || Array.isArray(rawValue)) { continue; }
			const item = rawValue as Record<string, unknown>;
			const version = typeof item.resolved === 'string' ? item.resolved : '';
			if (!version || !exactVersion(version)) { continue; }
			const type = typeof item.type === 'string' ? item.type.toLowerCase() : 'unknown';
			const directness: DependencyDirectness = type === 'direct' ? 'direct' : type === 'transitive' ? 'transitive' : 'unknown';
			const dep: DependencyRecord = { name, version, ecosystem: 'NuGet', manifestPath, directness, scope: framework };
			const value = component(dep, directness, 'packages.lock.json', { scope: framework });
			const existing = byIdentity.get(value.bomRef);
			if (existing) {
				const scopes = new Set((existing.scope ?? '').split(';').filter(Boolean));
				scopes.add(framework);
				existing.scope = [...scopes].sort().join(';');
				if (directness === 'direct') { existing.directness = 'direct'; }
			} else {
				byIdentity.set(value.bomRef, value);
			}
			if (type === 'direct') { direct.add(value.bomRef); }
			const dependencies = item.dependencies;
			if (dependencies && typeof dependencies === 'object' && !Array.isArray(dependencies)) {
				for (const [dependencyName, dependencyVersion] of Object.entries(dependencies as Record<string, unknown>)) {
					const resolved = typeof dependencyVersion === 'string' ? dependencyVersion.replace(/^[[(\s]+/, '').split(/[,\])\s]/)[0] : undefined;
					pending.push({ owner: value.bomRef, name: dependencyName, ...(resolved ? { version: resolved } : {}) });
				}
			}
		}
	}
	const components = [...byIdentity.values()];
	const edges: SupplyChainEdge[] = [];
	for (const item of components) { if (direct.has(item.bomRef)) { edges.push({ from: rootRef, to: item.bomRef }); } }
	for (const entry of pending) {
		const targets = components.filter((item) => item.name === entry.name && (!entry.version || item.version === entry.version));
		if (targets.length === 1 && entry.owner) { edges.push({ from: entry.owner, to: targets[0].bomRef }); }
	}
	return { manifestPath, rootRef, components, edges, limitations: ['NuGet relationships are linked only when a target name/version identifies one component across inspected target frameworks.'] };
}

function parseComposerLock(content: string, manifestPath: string): SupplyChainGraph {
	const parsed = JSON.parse(content) as Record<string, unknown>;
	const rootRef = rootReference(manifestPath);
	const components: SupplyChainComponent[] = [];
	const byName = new Map<string, SupplyChainComponent[]>();
	const pending: Array<{ owner?: string; name: string; version?: string }> = [];
	for (const [section, scope] of [['packages', 'production'], ['packages-dev', 'development']] as const) {
		const rawPackages = parsed[section];
		if (!Array.isArray(rawPackages)) { continue; }
		for (const rawValue of rawPackages) {
			if (!rawValue || typeof rawValue !== 'object' || Array.isArray(rawValue)) { continue; }
			const item = rawValue as Record<string, unknown>;
			const name = typeof item.name === 'string' ? item.name : '';
			const version = typeof item.version === 'string' ? item.version.replace(/^v/, '') : '';
			if (!name || !version || !exactVersion(version)) { continue; }
			const source = item.source && typeof item.source === 'object' && !Array.isArray(item.source)
				? item.source as Record<string, unknown> : {};
			const dist = item.dist && typeof item.dist === 'object' && !Array.isArray(item.dist)
				? item.dist as Record<string, unknown> : {};
			// Local path repositories are not public Packagist artifacts and must not be sent to OSV as such.
			if (source.type === 'path' || dist.type === 'path') { continue; }
			const dep: DependencyRecord = { name, version, ecosystem: 'Packagist', manifestPath, scope };
			const value = component(dep, 'unknown', 'composer.lock', { scope });
			components.push(value);
			const values = byName.get(name) ?? [];
			values.push(value);
			byName.set(name, values);
			const requires = item.require;
			if (requires && typeof requires === 'object' && !Array.isArray(requires)) {
				for (const dependencyName of Object.keys(requires as Record<string, unknown>)) { pending.push({ owner: value.bomRef, name: dependencyName }); }
			}
		}
	}
	const edges: SupplyChainEdge[] = [];
	for (const entry of pending) {
		const targets = byName.get(entry.name) ?? [];
		if (targets.length === 1 && entry.owner) { edges.push({ from: entry.owner, to: targets[0].bomRef }); }
	}
	return { manifestPath, rootRef, components: dedupeComponents(components), edges, limitations: ['Composer lockfiles do not identify root directness; package edges are retained only when the target is unambiguous.'] };
}

function finalizeGraph(graph: SupplyChainGraph): SupplyChainGraph {
	const names = new Map(graph.components.map((item) => [item.bomRef, item.name]));
	const paths = new Map<string, string[]>();
	const queue: Array<{ ref: string; path: string[] }> = [{ ref: graph.rootRef, path: [] }];
	const visited = new Set<string>([graph.rootRef]);
	const adjacency = new Map<string, string[]>();
	for (const edge of graph.edges) {
		const children = adjacency.get(edge.from) ?? [];
		children.push(edge.to);
		adjacency.set(edge.from, children);
	}
	while (queue.length) {
		const current = queue.shift()!;
		for (const child of adjacency.get(current.ref) ?? []) {
			if (visited.has(child) || !names.has(child)) { continue; }
			visited.add(child);
			const childPath = [...current.path, names.get(child)!];
			paths.set(child, childPath);
			queue.push({ ref: child, path: childPath });
		}
	}
	const directRefs = new Set(graph.edges.filter((edge) => edge.from === graph.rootRef).map((edge) => edge.to));
	const components = graph.components.map((item) => ({
		...item,
		directness: directRefs.has(item.bomRef) ? 'direct' as const
			: paths.has(item.bomRef) && item.directness === 'unknown' ? 'transitive' as const : item.directness,
		...(paths.has(item.bomRef) ? { dependencyPath: paths.get(item.bomRef) } : {}),
	}));
	const unknown = components.some((item) => item.directness === 'unknown') || components.some((item) => !paths.has(item.bomRef));
	const limitations = [...new Set(graph.limitations ?? [])];
	if (components.some((item) => item.directness === 'unknown') && !limitations.some((item) => item.includes('directness'))) {
		limitations.push('Some package sources do not expose root directness; those components remain unknown.');
	}
	if (components.some((item) => !paths.has(item.bomRef)) && !limitations.some((item) => item.includes('relationship') || item.includes('edge') || item.includes('graph'))) {
		limitations.push('One or more components could not be connected to the manifest root using observed dependency edges.');
	}
	return { ...graph, components, completeness: unknown || limitations.length > 0 ? 'partial' : 'complete', limitations };
}


export function parseSupplyChainManifest(filePath: string, content: string): SupplyChainGraph {
	const base = path.basename(filePath).toLowerCase();
	if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') { return finalizeGraph(parseNpmLock(content, filePath)); }
	if (base === 'pnpm-lock.yaml') { return finalizeGraph(parsePnpmLock(content, filePath)); }
	if (base === 'yarn.lock') { return finalizeGraph(parseYarnLock(content, filePath)); }
	if (base === 'packages.lock.json') { return finalizeGraph(parseNugetLock(content, filePath)); }
	if (base === 'composer.lock') { return finalizeGraph(parseComposerLock(content, filePath)); }
	if (base === 'pom.xml') { return finalizeGraph(parseMavenPom(content, filePath)); }
	if (base === 'build.gradle' || base === 'build.gradle.kts' || base.endsWith('.gradle')) { return finalizeGraph(parseGradleScript(content, filePath)); }
	if (base === 'gradle.lockfile') { return finalizeGraph(parseGradleLock(content, filePath)); }
	if (base === 'libs.versions.toml') { return finalizeGraph(parseGradleVersionCatalog(content, filePath)); }
	if (base === 'go.mod') { return finalizeGraph(parseGoMod(content, filePath)); }
	if (base === 'cargo.lock') { return finalizeGraph(parseCargoLock(content, filePath)); }
	const dependencies = parseDependencyManifest(filePath, content);
	const directness: DependencyDirectness = base === 'requirements.txt' || base.endsWith('.requirements.txt') ? 'direct' : 'unknown';
	return finalizeGraph(graphFromFlatDependencies(dependencies, filePath, directness));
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
				...(item.dependencyPath ? [{ name: 'batats:dependency-path', value: item.dependencyPath.join(' -> ') }] : []),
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
		bomFormat: 'CycloneDX', specVersion: '1.7', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
		metadata: { timestamp: new Date().toISOString(), component: { type: 'application', name: projectName || 'workspace', 'bom-ref': rootRef }, lifecycles: [{ phase: 'pre-build' }], properties: [
			{ name: 'batats:inventory-completeness', value: graphs.length === 0 ? 'unknown' : graphs.some((graph) => graph.completeness !== 'complete') ? 'partial' : 'complete' },
			{ name: 'batats:source-manifests', value: String(graphs.length) },
			{ name: 'batats:unresolved-limitations', value: String(graphs.reduce((sum, graph) => sum + (graph.limitations?.length ?? 0), 0)) },
		] },
		components, dependencies,
		compositions: [{
			aggregate: graphs.length === 0 ? 'unknown'
				: graphs.every((graph) => graph.completeness === 'complete') ? 'complete' : 'incomplete',
			assemblies: [rootRef],
		}],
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
	if (item.bomFormat !== 'CycloneDX' || item.specVersion !== '1.7' || item.version !== 1) { return false; }
	if (typeof item.serialNumber !== 'string' || !item.serialNumber.startsWith('urn:uuid:')) { return false; }
	if (!item.metadata || typeof item.metadata !== 'object' || !Array.isArray(item.components)
		|| !Array.isArray(item.dependencies) || !Array.isArray(item.compositions)) { return false; }
	const metadata = item.metadata as Record<string, unknown>;
	if (typeof metadata.timestamp !== 'string' || !metadata.component || typeof metadata.component !== 'object' || !Array.isArray(metadata.lifecycles)) { return false; }
	const root = metadata.component as Record<string, unknown>;
	if (typeof root['bom-ref'] !== 'string' || root.type !== 'application' || typeof root.name !== 'string') { return false; }
	const refs = new Set<string>();
	for (const entry of item.components as Array<Record<string, unknown>>) {
		if (!entry || entry.type !== 'library' || typeof entry.name !== 'string' || typeof entry.version !== 'string'
			|| typeof entry.purl !== 'string' || typeof entry['bom-ref'] !== 'string' || refs.has(entry['bom-ref'] as string)) { return false; }
		if (!String(entry.purl).startsWith('pkg:') || !Array.isArray(entry.properties)) { return false; }
		refs.add(entry['bom-ref'] as string);
	}
	const allRefs = new Set([root['bom-ref'] as string, ...refs]);
	const dependencyRefs = new Set<string>();
	for (const entry of item.dependencies as Array<Record<string, unknown>>) {
		if (!entry || typeof entry.ref !== 'string' || !Array.isArray(entry.dependsOn) || entry.dependsOn.some((ref) => typeof ref !== 'string')) { return false; }
		if (!allRefs.has(entry.ref) || dependencyRefs.has(entry.ref) || entry.dependsOn.some((ref) => !allRefs.has(ref))) { return false; }
		dependencyRefs.add(entry.ref);
	}
	const compositions = item.compositions as Array<Record<string, unknown>>;
	if (compositions.length === 0 || compositions.some((composition) =>
		!composition || !['complete', 'incomplete', 'unknown'].includes(String(composition.aggregate))
		|| !Array.isArray(composition.assemblies)
		|| composition.assemblies.some((ref) => typeof ref !== 'string' || !allRefs.has(ref)))) { return false; }
	return dependencyRefs.has(root['bom-ref'] as string)
		&& dependencyRefs.size === allRefs.size
		&& refs.size === (item.components as unknown[]).length
		&& compositions.some((composition) => (composition.assemblies as string[]).includes(root['bom-ref'] as string));
}