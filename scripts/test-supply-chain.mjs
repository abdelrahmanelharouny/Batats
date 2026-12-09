import assert from 'node:assert/strict';
import { auditLicenses, buildCycloneDxSbom, packageUrl, parseSupplyChainManifest, validateCycloneDxSbom } from '../out/security/supplyChain.js';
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
	'  <dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>' + '
	'</project>',
].join('\n'));
assert.equal(pom.components.length, 1);
assert.equal(pom.components[0].ecosystem, 'Maven');
assert.equal(pom.components[0].version, '2.0.9');
assert.equal(pom.components[0].name, 'org.slf4j:slf4j-api');
const unresolvedPom = parseSupplyChainManifest('/repo/unresolved-pom.xml', '<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>' + '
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
const requirements = parseSupplyChainManifest('/repo/requirements.txt', 'requests==2.31.0\nflask>=2.0\n');
assert.equal(requirements.components.length, 1);
assert.equal(requirements.components[0].ecosystem, 'PyPI');
assert.equal(packageUrl('Maven', 'org.example:demo', '1.2.3'), 'pkg:maven/org.example/demo@1.2.3');
const sbom = buildCycloneDxSbom([npm, pom, go, cargo, gradle], 'demo-workspace');
assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.specVersion, '1.5');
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
console.log('BATATS Phase 15 supply-chain checks passed.');
 + '{slf4j.version}</version><scope>compile</scope></dependency></dependencies>',
	'</project>',
].join('\n'));
assert.equal(pom.components.length, 1);
assert.equal(pom.components[0].ecosystem, 'Maven');
assert.equal(pom.components[0].version, '2.0.9');
assert.equal(pom.components[0].name, 'org.slf4j:slf4j-api');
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
const requirements = parseSupplyChainManifest('/repo/requirements.txt', 'requests==2.31.0\nflask>=2.0\n');
assert.equal(requirements.components.length, 1);
assert.equal(requirements.components[0].ecosystem, 'PyPI');
assert.equal(packageUrl('Maven', 'org.example:demo', '1.2.3'), 'pkg:maven/org.example/demo@1.2.3');
const sbom = buildCycloneDxSbom([npm, pom, go, cargo, gradle], 'demo-workspace');
assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.specVersion, '1.5');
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
console.log('BATATS Phase 15 supply-chain checks passed.');
 + '{missing.version}</version></dependency></dependencies></project>');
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
const requirements = parseSupplyChainManifest('/repo/requirements.txt', 'requests==2.31.0\nflask>=2.0\n');
assert.equal(requirements.components.length, 1);
assert.equal(requirements.components[0].ecosystem, 'PyPI');
assert.equal(packageUrl('Maven', 'org.example:demo', '1.2.3'), 'pkg:maven/org.example/demo@1.2.3');
const sbom = buildCycloneDxSbom([npm, pom, go, cargo, gradle], 'demo-workspace');
assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.specVersion, '1.5');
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
console.log('BATATS Phase 15 supply-chain checks passed.');
 + '{slf4j.version}</version><scope>compile</scope></dependency></dependencies>',
	'</project>',
].join('\n'));
assert.equal(pom.components.length, 1);
assert.equal(pom.components[0].ecosystem, 'Maven');
assert.equal(pom.components[0].version, '2.0.9');
assert.equal(pom.components[0].name, 'org.slf4j:slf4j-api');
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
const requirements = parseSupplyChainManifest('/repo/requirements.txt', 'requests==2.31.0\nflask>=2.0\n');
assert.equal(requirements.components.length, 1);
assert.equal(requirements.components[0].ecosystem, 'PyPI');
assert.equal(packageUrl('Maven', 'org.example:demo', '1.2.3'), 'pkg:maven/org.example/demo@1.2.3');
const sbom = buildCycloneDxSbom([npm, pom, go, cargo, gradle], 'demo-workspace');
assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.specVersion, '1.5');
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
console.log('BATATS Phase 15 supply-chain checks passed.');
