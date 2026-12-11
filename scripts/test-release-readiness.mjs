import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (relativePath) => readFile(path.join(root, relativePath), 'utf8');
const manifest = JSON.parse(await read('package.json'));
assert.equal(manifest.repository?.url, 'https://github.com/abdelrahmanelharouny/Batats.git', 'VSCE needs the canonical repository URL to resolve README documentation links.');

assert.equal(manifest.name, 'batats', 'Unexpected extension package name.');
assert.equal(manifest.displayName, 'BATATS', 'Unexpected extension display name.');
assert.ok(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(manifest.version), 'package.json must contain valid SemVer.');
assert.ok(manifest.publisher, 'VS Code publisher is required.');
assert.ok(manifest.engines?.vscode, 'Minimum supported VS Code engine is required.');
assert.equal(manifest.main, './out/extension.js', 'VSIX entrypoint must point to compiled output.');
const versionSource = await read('src/version.ts');
const sourceVersion = /BATATS_VERSION\s*=\s*['"]([^'"]+)['"]/.exec(versionSource)?.[1];
assert.equal(sourceVersion, manifest.version, 'JSON/SARIF report version must match package.json.');
assert.ok(manifest.icon && await read(manifest.icon), 'Marketplace icon must exist.');
assert.equal(manifest.scripts?.['vscode:prepublish'], 'npm run compile');
assert.equal(manifest.contributes.configuration.properties['batats.fixValidationTimeoutMs']?.default, 20000, 'Language-specific syntax validation must allow the tested 20-second default process budget.');
assert.ok(!('batats.aiBaseUrl' in manifest.contributes.configuration.properties), 'Obsolete AI base URL setting must not be exposed.');
assert.ok(!('batats.aiModel' in manifest.contributes.configuration.properties), 'Obsolete AI model setting must not be exposed.');
const releaseRef = process.env.GITHUB_REF_NAME ?? process.env.GITHUB_REF?.split('/').pop();
if (releaseRef && /^v\d+\.\d+\.\d+/.test(releaseRef)) {
  assert.equal(releaseRef.slice(1), manifest.version, 'Release tag must match package.json version exactly.');
}

const commands = manifest.contributes?.commands ?? [];
const commandIds = commands.map((command) => command.command);
assert.equal(new Set(commandIds).size, commandIds.length, 'VS Code command IDs must be unique.');
assert.ok(!commandIds.includes('batats.helloWorld'), 'Default scaffold command must not ship.');
assert.ok(commandIds.includes('batats.checkSemgrepEnvironment'), 'Semgrep installation/version preflight command must ship.');
assert.ok((manifest.contributes?.languageModelTools ?? []).length >= 5, 'Native Copilot Agent tools are expected.');
assert.equal(manifest.contributes.configuration.properties['batats.securityPacks.python.enabled']?.default, true, 'Python SAST must have an explicit enable setting.');
assert.equal(manifest.contributes.configuration.properties['batats.securityPacks.sca.requestTimeoutMs']?.default, 15000, 'OSV must have a bounded request timeout setting.');
const modelTools = manifest.contributes?.languageModelTools ?? [];
const supportedLanguages = /Python.*JavaScript\/TypeScript.*Java.*Go/;
assert.match(modelTools.find((tool) => tool.name === 'batats_scan_current_file')?.modelDescription ?? '', supportedLanguages, 'Copilot active-file tool must describe every shipped SAST language.');
assert.match(modelTools.find((tool) => tool.name === 'batats_scan_workspace')?.modelDescription ?? '', supportedLanguages, 'Copilot workspace tool must describe every shipped SAST language.');
assert.match(modelTools.find((tool) => tool.name === 'batats_get_security_coverage')?.modelDescription ?? '', supportedLanguages, 'Copilot coverage tool must describe every shipped SAST language.');
assert.doesNotMatch(modelTools.find((tool) => tool.name === 'batats_scan_current_file')?.modelDescription ?? '', /Python file only/i);
assert.doesNotMatch(modelTools.find((tool) => tool.name === 'batats_scan_workspace')?.modelDescription ?? '', /Python files only/i);


for (const [rulePath, expectedCount] of [
  ['rules/python-security.yml', 20],
  ['rules/javascript-security.yml', 6],
  ['rules/java-security.yml', 7],
  ['rules/go-security.yml', 7],
]) {
  const blocks = (await read(rulePath)).split(/^  - id: /m).slice(1);
  assert.equal(blocks.length, expectedCount, rulePath + ' rule count changed; update acceptance criteria intentionally.');
  const ruleIds = blocks.map((block) => block.split(/\r?\n/, 1)[0].trim());
  assert.equal(new Set(ruleIds).size, ruleIds.length, rulePath + ' has duplicate rule IDs.');
  for (const block of blocks) {
    const lines = block.split(/\r?\n/);
    const id = lines[0].trim();
    const metadataIndex = lines.findIndex((line) => line.trim() === 'metadata:');
    const metadataLines = metadataIndex < 0 ? [] : lines.slice(metadataIndex + 1).filter((line) => line.startsWith('      '));
    const field = (name) => {
      const item = metadataLines.find((line) => line.trimStart().startsWith(name + ':'));
      return item?.trim().slice(name.length + 1).trim().replace(/^["']|["']$/g, '');
    };
    const severity = lines.find((line) => line.startsWith('    severity:'))?.trim().slice('severity:'.length).trim();
    assert.ok(['ERROR', 'WARNING', 'INFO'].includes(severity), id + ' must define severity.');
    assert.match(field('cwe') ?? '', /^CWE-\d+$/, id + ' must define a CWE.');
    assert.ok(field('category'), id + ' must define category.');
    assert.match(field('confidence') ?? '', /^(HIGH|MEDIUM|LOW)$/, id + ' must define confidence.');
    assert.ok(field('remediation'), id + ' must define remediation.');
    if (lines.some((line) => line.trim() === 'mode: taint')) {
      assert.equal(field('analysisMode'), 'taint', id + ' must identify taint mode.');
      assert.ok(field('sourceType') && field('sinkType'), id + ' must declare modeled source and sink.');
    }
  }
}
for (const required of [
  'README.md','CHANGELOG.md','docs/USER_GUIDE.md','docs/PHASE_15_1_ACCEPTANCE.md','docs/AI_COPILOT.md','docs/AI_SECURITY_COPILOT_V2.md',
  'docs/ADVANCED_SECURITY_INTELLIGENCE.md','docs/SECURITY_PACKS.md','docs/REPORTING_AND_CI.md',
  'docs/V2_ACCEPTANCE.md','docs/RELEASE_V2.0.0.md','docs/RELEASE_V2.1.0.md','website/index.html','website/styles.css',
  'website/script.js','website/site-config.js','scripts/test-website.mjs','scripts/test-vsix-install.mjs',
  '.github/workflows/ci.yml','.github/workflows/batats-security.yml','.github/workflows/publish-version.yml',
  '.github/workflows/release.yml','scripts/test-rules.mjs','scripts/test-javascript-rules.mjs',
  'scripts/test-java-go-rules.mjs','scripts/test-sarif-policy.mjs',
  'src/scanner/fileEnumeration.ts','src/version.ts','docs/PHASE_13_ACCEPTANCE.md','SECURITY.md','.github/dependabot.yml',
  'benchmarks/manifest.json','scripts/benchmark-security-packs.mjs','docs/PHASE_14_ACCEPTANCE.md',
  'src/security/supplyChain.ts','scripts/test-supply-chain.mjs','docs/PHASE_15_ACCEPTANCE.md',
  'examples/security-benchmarks/secrets/vulnerable.env','examples/security-benchmarks/secrets/secure.env',
  'examples/security-benchmarks/infrastructure/vulnerable/Dockerfile',
  'examples/security-benchmarks/infrastructure/vulnerable/no-user/Dockerfile',
  'examples/security-benchmarks/infrastructure/vulnerable/network.tf',
  'examples/security-benchmarks/infrastructure/vulnerable/workload.yaml',
  'examples/security-benchmarks/infrastructure/vulnerable/.github/workflows/unsafe.yml',
  'examples/security-benchmarks/infrastructure/secure/Dockerfile',
  'examples/security-benchmarks/infrastructure/secure/network.tf',
  'examples/security-benchmarks/infrastructure/secure/workload.yaml',
  'examples/security-benchmarks/infrastructure/secure/.github/workflows/pinned.yml',
  'schemas/cyclonedx/bom-1.7.schema.json','scripts/test-cyclonedx-schema.py','docs/PHASE_16_6_ACCEPTANCE.md',
]) { await read(required); }
assert.ok((await read('CHANGELOG.md')).includes('## [Unreleased]'));
const readme = await read('README.md');
assert.ok(readme.includes('[Read the complete BATATS User Guide](docs/USER_GUIDE.md)'), 'README must link the full user guide.');
assert.ok(readme.includes('CycloneDX 1.7'), 'README must describe the currently exported CycloneDX version.');
assert.doesNotMatch(readme, /CycloneDX 1\\.5/, 'README must not describe the current SBOM as CycloneDX 1.5.');

const dependencyLock = JSON.parse(await read('package-lock.json'));
assert.equal(dependencyLock.packages[''].version, manifest.version, 'package.json and package-lock root versions must match.');
assert.equal(dependencyLock.packages['node_modules/cross-spawn']?.version, '7.1.2', 'Cross-spawn must remain on the patched 7.1.2 release.');
assert.equal(dependencyLock.packages['node_modules/mocha']?.version, '12.0.3', 'The VS Code test runner must remain on the patched Mocha 12 line.');
assert.equal(dependencyLock.packages['node_modules/glob']?.version, '14.0.9', 'The glob toolchain must remain on the patched 14.0.9 release.');
assert.equal(dependencyLock.packages['node_modules/minimatch']?.version, '11.0.12', 'The minimatch toolchain must remain on the patched 11.0.12 release.');
assert.match(manifest.devDependencies['@types/node'] ?? '', /^26\./, 'Node type definitions must stay on the tested 26.x line.');
const benchmarkManifest = JSON.parse(await read('benchmarks/manifest.json'));
assert.equal(benchmarkManifest.schemaVersion, 1, 'Unsupported benchmark manifest schema.');
assert.equal(benchmarkManifest.packs.length, 6, 'Benchmark must cover all six shipped local detection packs.');
assert.equal(benchmarkManifest.packs.filter(pack => pack.engine === 'semgrep').reduce((sum, pack) => sum + pack.expectedRuleCount, 0), 40, 'Benchmark must cover all 40 Semgrep rules.');
assert.equal(benchmarkManifest.packs.find(pack => pack.id === 'secrets')?.ruleInventory.length, 18, 'Benchmark must exercise all 18 secret detector identifiers.');
assert.equal(benchmarkManifest.packs.find(pack => pack.id === 'infrastructure')?.ruleInventory.length, 19, 'Benchmark must exercise all 19 infrastructure checks.');
assert.equal(manifest.scripts?.['test:benchmark'], 'node ./scripts/benchmark-security-packs.mjs');
assert.equal(manifest.scripts?.['test:supply-chain'], 'node ./scripts/test-supply-chain.mjs && node ./scripts/test-phase16.mjs');
assert.ok(await read('scripts/test-phase16.mjs'), 'Phase 16 risk-intelligence and remediation acceptance suite must ship.');
assert.ok(await read('scripts/test-cyclonedx-schema.py'), 'Official CycloneDX 1.7 JSON Schema test runner must ship.');
const cyclonedxSchema = JSON.parse(await read('schemas/cyclonedx/bom-1.7.schema.json'));
assert.equal(cyclonedxSchema['$schema'], 'http://json-schema.org/draft-07/schema#');
assert.equal(cyclonedxSchema['$id'], 'http://cyclonedx.org/schema/bom-1.7.schema.json');
assert.ok(cyclonedxSchema.definitions?.compositions, 'Vendored schema must include CycloneDX composition definitions.');
assert.ok(commandIds.includes('batats.exportSbom'), 'CycloneDX export command must ship.');
assert.ok(commandIds.includes('batats.auditLicenses'), 'Dependency license review command must ship.');
assert.ok(commandIds.includes('batats.reviewSupplyChainRisks'), 'Risk-based supply-chain intelligence command must ship.');
assert.ok(commandIds.includes('batats.planDependencyRemediation'), 'Safe dependency remediation planning command must ship.');
assert.equal(manifest.contributes.configuration.properties['batats.securityPacks.sca.maxDependencies']?.default, 5000, 'SCA must use a bounded 5,000-dependency default limit.');
assert.equal(manifest.contributes.configuration.properties['batats.securityPacks.sca.intelligenceMaxCves']?.default, 500, 'CVE enrichment must use a bounded default limit.');
assert.ok(modelTools.length >= 5, 'Copilot security tools must remain present after Phase 16.');
for (const pack of benchmarkManifest.packs) {
  assert.ok(pack.fixtures.some(fixture => fixture.label === 'positive'), pack.id + ' needs positive fixtures.');
  assert.ok(pack.fixtures.some(fixture => fixture.label === 'negative'), pack.id + ' needs negative fixtures.');
  for (const expected of pack.expectedFindings) {
    assert.ok(pack.fixtures.some(fixture => fixture.path === expected.path && fixture.label === 'positive'), 'Expected finding has no positive fixture: ' + expected.path);
  }
  for (const fixture of pack.fixtures) await read(fixture.path);
}
const ciWorkflow = await read('.github/workflows/ci.yml');
const releaseWorkflow = await read('.github/workflows/release.yml');
const versionWorkflow = await read('.github/workflows/publish-version.yml');
const securityGateWorkflow = await read('.github/workflows/batats-security.yml');
for (const command of ['npm run compile','npm run lint','npm run audit:dependencies','npm test','npm run test:rules','npm run test:security-packs','npm run test:benchmark','npm run test:supply-chain','npm run test:policy','npm run test:release','npm run test:website']) {
  assert.ok(ciWorkflow.includes(command), 'CI workflow missing ' + command + '.');
  assert.ok(releaseWorkflow.includes(command), 'VSIX release workflow missing ' + command + '.');
  assert.ok(versionWorkflow.includes(command), 'Version-triggered publication workflow missing ' + command + '.');
}
assert.ok(ciWorkflow.includes('npm run audit:dependencies'), 'CI must audit direct and transitive dependencies.');
assert.ok(ciWorkflow.includes('node scripts/test-vsix-install.mjs'), 'CI must install the packaged VSIX into a clean profile before merge.');
assert.ok(ciWorkflow.includes('@vscode/vsce@3 package --out BATATS.vsix'), 'CI must package the VSIX before the clean-profile install test.');
assert.ok(releaseWorkflow.includes('node scripts/test-vsix-install.mjs'), 'Tag release must install the packaged VSIX into a clean profile.');
for (const [name, workflow] of [['tag release', releaseWorkflow], ['version-triggered release', versionWorkflow]]) {
  assert.ok(workflow.includes('actions/setup-java@v6'), name + ' must provision the JDK required by Java syntax validation.');
  assert.ok(workflow.includes('actions/setup-go@v7'), name + ' must provision Go/gofmt required by Go syntax validation.');
}
assert.ok(versionWorkflow.includes('node scripts/test-vsix-install.mjs'), 'Version-triggered release must install the packaged VSIX into a clean profile.');
assert.ok(securityGateWorkflow.includes('npm run audit:dependencies'), 'Security Gate must block high and critical dependency advisories.');
assert.ok(securityGateWorkflow.includes('npm run test:benchmark'), 'Security Gate must run the detection benchmark.');
assert.ok(securityGateWorkflow.includes('npm run test:supply-chain'), 'Security Gate must run supply-chain tests.');
for (const [name, workflow] of [['CI', ciWorkflow], ['Security Gate', securityGateWorkflow], ['tag release', releaseWorkflow], ['version-triggered release', versionWorkflow]]) {
  assert.ok(workflow.includes('jsonschema[format]==4.26.0'), name + ' must validate CycloneDX output against the official 1.7 schema.');
}
assert.ok(securityGateWorkflow.includes('artifacts/security-benchmark/'), 'Security Gate must archive benchmark reports.');
assert.ok(versionWorkflow.includes('cmp --silent tagged.vsix latest.vsix'), 'Public tag and latest-release VSIX assets must be byte-identical.');
assert.ok(versionWorkflow.includes('https://batats-site.vercel.app'), 'Production website must be checked after publication.');
for (const [name, workflow] of [['tag release', releaseWorkflow], ['version-triggered release', versionWorkflow]]) {
  assert.ok(workflow.includes('VERSION_NUMBER="${VERSION#v}"'), name + ' must derive the website version from the release tag.');
  assert.ok(workflow.includes('version: \\"${VERSION_NUMBER}\\"'), name + ' must verify website version dynamically.');
  assert.doesNotMatch(workflow, /V2\\.0\\.0|version: \\"2\\.0\\.0\\"|tag: \\"v2\\.0\\.0\\"/, name + ' must not pin website verification to V2.0.0.');
}
assert.ok(releaseWorkflow.includes('tag: \\"${VERSION}\\"'), 'Tag release must verify the exact tag.');
assert.ok(versionWorkflow.includes('tag: \\"v${VERSION_NUMBER}\\"'), 'Version-triggered release must verify the generated v-prefixed tag.');
const ignore = await read('.vscodeignore');
for (const pattern of ['src/**','scripts/**','examples/**','schemas/**','*.vsix']) {
  assert.ok(ignore.includes(pattern), '.vscodeignore must exclude ' + pattern + '.');
}
console.log('BATATS release readiness passed: package metadata, 40 Semgrep rules, six labelled detection packs, documentation and CI gates are aligned.');
