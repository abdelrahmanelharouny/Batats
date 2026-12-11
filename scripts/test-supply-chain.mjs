import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { auditLicenses, buildCycloneDxSbom, packageUrl, parseSupplyChainManifest, validateCycloneDxSbom } = require('../out/security/supplyChain.js');
const { queryOsv } = require('../out/security/scaScanner.js');

const npm = parseSupplyChainManifest('/repo/package-lock.json', JSON.stringify({
	lockfileVersion: 3,
	packages: {
		'': { name: 'demo-app', dependencies: { express: '^4.18.2' } },
		'node_modules/express': { version: '4.18.2', license: 'MIT', dependencies: { 'body-parser': '1.20.2' } },
		'node_modules/body-parser': { version: '1.20.2', license: 'MIT' },
	},
}));
assert.equal(npm.components.length, 2);
assert.equal(npm.components.find((item) => item.name === 'express')?.directness, 'direct');
assert.equal(npm.components.find((item) => item.name === 'body-parser')?.directness, 'transitive');
assert.ok(npm.edges.some((edge) => edge.from === npm.rootRef && edge.to.includes('/express@4.18.2')));
assert.ok(npm.edges.some((edge) => edge.from.includes('/express@4.18.2') && edge.to.includes('/body-parser@1.20.2')));

const pom = parseSupplyChainManifest('/repo/pom.xml', [
	'<project>',
	'  <properties><slf4j.version>2.0.9</slf4j.version></properties>',
	'  <dependencyManagement><dependencies><dependency><groupId>ignored</groupId><artifactId>managed</artifactId><version>1.0.0</version></dependency></dependencies></dependencyManagement>',
	'  <dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>' + '$' + '{slf4j.version}</version><scope>compile</scope></dependency></dependencies>',
	'</project>',
].join('\n'));
assert.equal(pom.components.length, 1);
assert.equal(pom.components[0].ecosystem, 'Maven');
assert.equal(pom.components[0].version, '2.0.9');
assert.equal(pom.components[0].name, 'org.slf4j:slf4j-api');
const unresolvedPom = parseSupplyChainManifest('/repo/unresolved-pom.xml',
	'<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>' + '$' + '{missing.version}</version></dependency></dependencies></project>');
assert.equal(unresolvedPom.components.length, 0, 'Unresolved Maven properties must not be guessed.');

const go = parseSupplyChainManifest('/repo/go.mod', [
	'module example.com/app',
	'require github.com/gin-gonic/gin v1.9.1',
	'require (',
	'  golang.org/x/text v0.14.0 // indirect',
	'  github.com/stretchr/testify v1.8.4',
	')',
].join('\n'));
assert.equal(go.components.length, 3);
assert.equal(go.components.find((item) => item.name === 'golang.org/x/text')?.directness, 'transitive');
assert.equal(go.components.find((item) => item.name === 'github.com/gin-gonic/gin')?.directness, 'direct');
assert.equal(go.edges.length, 2, 'Only dependencies marked direct should be linked from the Go module root.');
assert.ok(go.edges.every((edge) => go.components.find((item) => item.bomRef === edge.to)?.directness === 'direct'));

const cargo = parseSupplyChainManifest('/repo/Cargo.lock', [
	'[[package]]', 'name = "demo"', 'version = "0.1.0"', 'dependencies = ["serde 1.0.193", "local-lib 0.2.0"]', '',
	'[[package]]', 'name = "serde"', 'version = "1.0.193"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
	'[[package]]', 'name = "local-lib"', 'version = "0.2.0"', 'source = "git+https://example.invalid/local-lib"',
].join('\n'));
assert.equal(cargo.components.length, 1);
assert.equal(cargo.components[0].name, 'serde');
assert.equal(cargo.components[0].directness, 'direct');
assert.ok(cargo.edges.some((edge) => edge.from === cargo.rootRef && edge.to === cargo.components[0].bomRef));

const gradle = parseSupplyChainManifest('/repo/build.gradle.kts', [
	'dependencies {',
	'  implementation("org.apache.commons:commons-text:1.10.0")',
	'  testImplementation("junit:junit:4.13.2")',
	'  implementation("org.demo:dynamic:' + '$' + '{version}")',
	'}',
].join('\n'));
assert.equal(gradle.components.length, 2);
assert.ok(gradle.components.some((item) => item.name === 'org.apache.commons:commons-text'));
const gradleLock = parseSupplyChainManifest('/repo/gradle.lockfile', 'org.apache.commons:commons-text:1.10.0=runtimeClasspath\n');
assert.equal(gradleLock.components[0].directness, 'unknown');
const catalog = parseSupplyChainManifest('/repo/gradle/libs.versions.toml', [
	'[versions]', 'commons = "1.10.0"', '[libraries]',
	'commons-text = { module = "org.apache.commons:commons-text", version.ref = "commons" }',
].join('\n'));
assert.equal(catalog.components.length, 1);
assert.equal(catalog.components[0].version, '1.10.0');
assert.equal(catalog.components[0].directness, 'unknown', 'Catalog aliases are not proof that a dependency is used.');
assert.equal(catalog.edges.length, 0);

const requirements = parseSupplyChainManifest('/repo/requirements.txt', 'requests==2.31.0\nflask>=2.0\n');
assert.equal(requirements.components.length, 1);
assert.equal(requirements.components[0].ecosystem, 'PyPI');
assert.equal(packageUrl('Maven', 'org.example:demo', '1.2.3'), 'pkg:maven/org.example/demo@1.2.3');
assert.equal(packageUrl('crates.io', 'serde', '1.0.193'), 'pkg:cargo/serde@1.0.193');

const sbom = buildCycloneDxSbom([npm, pom, go, cargo, gradle], 'demo-workspace');
assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.specVersion, '1.7');
assert.equal(validateCycloneDxSbom(sbom), true);
assert.equal(new Set(sbom.components.map((item) => item['bom-ref'])).size, sbom.components.length);
assert.ok(sbom.dependencies.some((item) => item.ref === sbom.metadata.component['bom-ref'] && item.dependsOn.length > 0));

const licenseItems = auditLicenses([npm, pom]);
assert.equal(licenseItems.find((item) => item.name === 'express')?.status, 'identified');
assert.equal(licenseItems.find((item) => item.name === 'body-parser')?.status, 'identified');
assert.equal(licenseItems.find((item) => item.name === 'org.slf4j:slf4j-api')?.status, 'unknown');
const reviewed = parseSupplyChainManifest('/repo/package-lock.json', JSON.stringify({
	packages: { '': {}, 'node_modules/risky': { version: '1.0.0', license: 'AGPL-3.0-only' } },
}));
assert.equal(auditLicenses([reviewed])[0].status, 'review');
assert.equal(validateCycloneDxSbom({ ...sbom, specVersion: '9.9' }), false);
const danglingSbom = structuredClone(sbom);
danglingSbom.dependencies[0].dependsOn.push('pkg:npm/missing@1.0.0');
assert.equal(validateCycloneDxSbom(danglingSbom), false, 'CycloneDX validation must reject unknown dependency references.');
console.log('BATATS Phase 15 supply-chain checks passed.');

const osvBodies = [];
const fakeOsvFetch = async (_url, init) => {
	const body = JSON.parse(init.body);
	osvBodies.push(body);
	return new Response(JSON.stringify({ results: body.queries.map(() => ({})) }), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
};
await queryOsv([
	{ name: 'org.example:demo', version: '1.2.3', ecosystem: 'Maven', manifestPath: '/repo/pom.xml' },
	{ name: 'github.com/example/mod', version: 'v1.2.3', ecosystem: 'Go', manifestPath: '/repo/go.mod' },
	{ name: 'serde', version: '1.0.193', ecosystem: 'crates.io', manifestPath: '/repo/Cargo.lock' },
], { fetcher: fakeOsvFetch, endpoint: 'https://osv.example/v1' });
const transmitted = osvBodies.flatMap((body) => body.queries);
assert.deepEqual(transmitted.map((item) => item.package.ecosystem), ['Maven', 'Go', 'crates.io']);
assert.deepEqual(transmitted.map((item) => item.package.name), ['org.example:demo', 'github.com/example/mod', 'serde']);
assert.ok(transmitted.every((item) => Object.keys(item).sort().join(',') === 'package,version'));
assert.ok(transmitted.every((item) => Object.keys(item.package).sort().join(',') === 'ecosystem,name'));
