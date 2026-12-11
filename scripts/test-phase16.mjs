import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const supplyChain = require('../out/security/supplyChain.js');
const sca = require('../out/security/scaScanner.js');
const intelligenceModule = require('../out/security/supplyChainIntelligence.js');
const risk = require('../out/security/riskEngine.js');
const remediation = require('../out/security/remediationPlanner.js');

const {
  auditLicenses, buildCycloneDxSbom, packageUrl, parseSupplyChainManifest, validateCycloneDxSbom,
} = supplyChain;
const { mapOsvVulnerability, queryOsv } = sca;
const {
  enrichSupplyChainIntelligence, extractCveIds, parseEpssResponse, parseKevCatalog,
} = intelligenceModule;
const { assessDependencyRisk, buildSupplyChainRiskReport } = risk;
const { buildSafeRemediationPlan, createRemediationPlanReport } = remediation;

const cveA = 'CVE-2025-12345';
const cveB = 'CVE-2024-23456';

assert.deepEqual(
  extractCveIds(['osv: ' + cveB, 'aliases ' + cveA + ', ' + cveB, 'not-a-cve']),
  [cveB, cveA],
  'CVE extraction must normalize, deduplicate and sort identifiers.',
);

const catalog = parseKevCatalog({
  catalogVersion: '2026.12',
  dateReleased: '2026-12-10',
  vulnerabilities: [
    { cveID: cveA, vendorProject: 'Example Vendor', product: 'Example Product', dateAdded: '2026-01-01', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'bad-id', product: 'Ignored' },
  ],
});
assert.equal(catalog.vulnerabilities.length, 1);
assert.equal(catalog.vulnerabilities[0].cveID, cveA);
assert.throws(() => parseKevCatalog({ vulnerabilities: 'not-an-array' }));

const scores = parseEpssResponse({
  status: 'OK',
  data: [
    { cve: cveA, epss: '0.91', percentile: '0.99', date: '2026-12-10' },
    { cve: cveB, epss: '1.2', percentile: '0.5', date: '2026-12-10' },
    { cve: 'bad-id', epss: '0.1', percentile: '0.2', date: '2026-12-10' },
  ],
});
assert.equal(scores.length, 1, 'Invalid EPSS values and identifiers must be discarded.');
assert.equal(scores[0].epss, 0.91);

class MemoryCache {
  values = new Map();
  async get(key) { return this.values.get(key); }
  async set(key, value) { this.values.set(key, value); }
}
const cache = new MemoryCache();
const requests = [];
const fakeIntelligenceFetch = async (url, init = {}) => {
  requests.push({ url: String(url), method: init.method ?? 'GET' });
  assert.equal(init.method ?? 'GET', 'GET', 'KEV/EPSS enrichment is read-only.');
  assert.ok(!String(url).includes('workspace') && !String(url).includes('package-lock'), 'No workspace identifiers or manifest names may be sent.');
  if (String(url).includes('known_exploited_vulnerabilities.json')) {
    return new Response(JSON.stringify({
      catalogVersion: '2026.12',
      dateReleased: '2026-12-10',
      vulnerabilities: [{ cveID: cveA, vendorProject: 'Example Vendor', product: 'Example Product', dateAdded: '2026-01-01' }],
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }
  const requested = new URL(String(url)).searchParams.get('cve')?.split(',') ?? [];
  assert.ok(requested.length > 0);
  assert.ok(requested.every((item) => /^CVE-\d{4}-\d{4,}$/.test(item)));
  return new Response(JSON.stringify({
    status: 'OK',
    data: requested.map((cve) => ({ cve, epss: cve === cveA ? '0.91' : '0.21', percentile: cve === cveA ? '0.99' : '0.71', date: '2026-12-10' })),
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
};

const enriched = await enrichSupplyChainIntelligence(
  ['OSV-1 aliases ' + cveA + ' ' + cveB, 'https://example.invalid/package.json'],
  { fetcher: fakeIntelligenceFetch, cache, now: () => Date.parse('2026-12-11T00:00:00Z'), maxCves: 10 },
);
assert.equal(enriched.kevStatus, 'available');
assert.equal(enriched.epssStatus, 'available');
assert.equal(enriched.kev[cveA]?.product, 'Example Product');
assert.equal(enriched.kev[cveB], undefined);
assert.equal(enriched.epss[cveA]?.epss, 0.91);
assert.equal(enriched.epss[cveB]?.epss, 0.21);
assert.equal(enriched.requestedCves, 2);
assert.equal(enriched.truncatedCves, 0);
assert.ok(requests.length >= 2);
assert.ok(requests.every((request) => !request.url.includes('package.json') && !request.url.includes('node_modules')));

const cachedRequestCount = requests.length;
const fromCache = await enrichSupplyChainIntelligence(
  [cveA, cveB],
  { fetcher: async () => { throw new Error('A valid cache entry should avoid a network call.'); }, cache, now: () => Date.parse('2026-12-11T00:00:01Z') },
);
assert.equal(fromCache.kevStatus, 'available');
assert.equal(fromCache.epssStatus, 'available');
assert.equal(requests.length, cachedRequestCount, 'Fresh KEV and EPSS cache entries should be reused.');

const capped = await enrichSupplyChainIntelligence(
  [cveA, cveB],
  { fetcher: fakeIntelligenceFetch, maxCves: 1, now: () => Date.parse('2026-12-11T00:00:00Z') },
);
assert.equal(capped.truncatedCves, 1);
assert.equal(capped.kevStatus, 'partial');
assert.equal(capped.epssStatus, 'partial');
assert.ok(capped.errors.some((item) => item.includes('configured CVE limit')));

const dependency = {
  name: 'demo-package',
  version: '1.0.0',
  ecosystem: 'npm',
  manifestPath: '/repo/package-lock.json',
  directness: 'transitive',
  dependencyPath: ['application', 'parent-package', 'demo-package'],
  scope: 'production',
};
const mapped = mapOsvVulnerability(dependency, {
  id: 'GHSA-demo',
  aliases: [cveA],
  summary: 'A test vulnerability.',
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-79'] },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [
    { package: { name: 'unrelated-package', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '99.0.0' }] }] },
    { package: { name: 'demo-package', ecosystem: 'npm' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '2.4.0' }] }] },
  ],
  references: [{ url: 'https://example.invalid/advisory' }, { url: 'javascript:alert(1)' }],
});
assert.equal(mapped.fixedVersion, '2.4.0', 'Fixed version must match the affected package identity.');
assert.deepEqual(mapped.fixedVersions, ['2.4.0']);
assert.equal(mapped.vulnerabilityId, 'GHSA-demo');
assert.deepEqual(mapped.vulnerabilityAliases, [cveA]);
assert.equal(mapped.vulnerabilityCvssVectors.length, 1);
assert.equal(mapped.supplyChainDependency.directness, 'transitive');
assert.deepEqual(mapped.supplyChainDependency.dependencyPath, dependency.dependencyPath);
assert.deepEqual(mapped.references, ['https://example.invalid/advisory']);
const mismatchedFix = mapOsvVulnerability(dependency, {
  id: 'GHSA-mismatch',
  affected: [{ package: { name: 'another-package', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '5.0.0' }] }] }],
});
assert.equal(mismatchedFix.fixedVersion, undefined, 'A fixed version for another package must never be suggested.');

const osvRequests = [];
const fakeOsvFetch = async (url, init = {}) => {
  const body = init.body ? JSON.parse(init.body) : undefined;
  osvRequests.push({ url: String(url), body });
  if (String(url).endsWith('/querybatch')) {
    return new Response(JSON.stringify({ results: body.queries.map(() => ({})) }), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  }
  throw new Error('Unexpected OSV request.');
};
const manyDependencies = Array.from({ length: 102 }, (_, index) => ({
  name: 'package-' + index,
  version: '1.0.0',
  ecosystem: 'npm',
  manifestPath: '/private/workspace/package-lock.json',
}));
await queryOsv(manyDependencies, { fetcher: fakeOsvFetch, endpoint: 'https://osv.example/v1', chunkSize: 100 });
assert.equal(osvRequests.length, 2, 'OSV batches must scale past one 100-package batch.');
assert.deepEqual(osvRequests.map((item) => item.body.queries.length), [100, 2]);
assert.ok(osvRequests.every((request) => request.body.queries.every((query) =>
  Object.keys(query).sort().join(',') === 'package,version'
  && Object.keys(query.package).sort().join(',') === 'ecosystem,name')),
'OSV requests must contain only ecosystem, package name and exact version.');
await assert.rejects(
  () => queryOsv(Array.from({ length: 5001 }, (_, index) => ({ name: 'pkg-' + index, version: '1.0.0', ecosystem: 'npm', manifestPath: '/repo/package-lock.json' })), { fetcher: fakeOsvFetch }),
  /up to 5000/,
);

const pnpm = parseSupplyChainManifest('/repo/pnpm-lock.yaml', [
  "lockfileVersion: '9.0'",
  'importers:',
  '  .:',
  '    dependencies:',
  '      express:',
  '        specifier: ^4.18.2',
  '        version: 4.18.2',
  '    devDependencies:',
  '      typescript:',
  '        specifier: ^5.4.0',
  '        version: 5.4.0',
  'packages:',
  '  express@4.18.2:',
  '    resolution: {integrity: sha512-demo}',
  '  body-parser@1.20.2:',
  '    resolution: {integrity: sha512-demo}',
  '  typescript@5.4.0:',
  '    resolution: {integrity: sha512-demo}',
  'snapshots:',
  '  express@4.18.2:',
  '    dependencies:',
  '      body-parser: 1.20.2',
  '  body-parser@1.20.2: {}',
  '  typescript@5.4.0: {}',
].join('\n'));
assert.equal(pnpm.components.length, 3);
assert.equal(pnpm.components.find((item) => item.name === 'express')?.directness, 'direct');
assert.equal(pnpm.components.find((item) => item.name === 'typescript')?.scope, 'development');
assert.equal(pnpm.components.find((item) => item.name === 'body-parser')?.directness, 'transitive');
assert.ok(pnpm.edges.some((edge) => edge.from.includes('express@4.18.2') && edge.to.includes('body-parser@1.20.2')));

const yarn = parseSupplyChainManifest('/repo/yarn.lock', [
  '# yarn lockfile v1',
  '"@scope/a@^1.0.0":',
  '  version "1.2.0"',
  '  dependencies:',
  '    b "^2.0.0"',
  'b@^2.0.0:',
  '  version "2.1.0"',
].join('\n'));
assert.equal(yarn.components.length, 2);
assert.ok(yarn.components.some((item) => item.name === '@scope/a'));
assert.equal(yarn.completeness, 'partial', 'Yarn lock-only root directness must remain explicitly partial.');

const nuget = parseSupplyChainManifest('/repo/packages.lock.json', JSON.stringify({
  version: 1,
  dependencies: {
    'net8.0': {
      'Direct.Library': { type: 'Direct', resolved: '1.2.3', dependencies: { 'Transit.Library': '2.0.0' } },
      'Transit.Library': { type: 'Transitive', resolved: '2.0.0', dependencies: {} },
    },
  },
}));
assert.equal(nuget.components.length, 2);
assert.equal(nuget.components.find((item) => item.name === 'Direct.Library')?.directness, 'direct');
assert.equal(nuget.components.find((item) => item.name === 'Transit.Library')?.directness, 'transitive');
assert.equal(nuget.components.find((item) => item.name === 'Direct.Library')?.scope, 'net8.0');
assert.ok(nuget.edges.some((edge) => edge.from.includes('Direct.Library@1.2.3') && edge.to.includes('Transit.Library@2.0.0')));

const composer = parseSupplyChainManifest('/repo/composer.lock', JSON.stringify({
  packages: [
    { name: 'vendor/library-a', version: '1.0.0', dist: { type: 'zip' }, require: { 'vendor/library-b': '^2.0' } },
    { name: 'vendor/library-b', version: '2.1.0', dist: { type: 'zip' } },
  ],
  'packages-dev': [{ name: 'vendor/dev-tool', version: '0.4.0', dist: { type: 'zip' } }],
}));
assert.equal(composer.components.length, 3);
assert.equal(composer.components.find((item) => item.name === 'vendor/dev-tool')?.scope, 'development');
assert.ok(composer.edges.some((edge) => edge.from.includes('vendor/library-a@1.0.0') && edge.to.includes('vendor/library-b@2.1.0')));
assert.equal(composer.completeness, 'partial', 'Composer lock does not prove root directness.');

const graph = parseSupplyChainManifest('/repo/package-lock.json', JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'demo-app', dependencies: { express: '^4.18.2' } },
    'node_modules/express': { version: '4.18.2', license: 'MIT', dependencies: { 'body-parser': '1.20.2' } },
    'node_modules/body-parser': { version: '1.20.2', license: 'MIT' },
  },
}));
assert.equal(graph.components.find((item) => item.name === 'body-parser')?.directness, 'transitive');
assert.deepEqual(graph.components.find((item) => item.name === 'body-parser')?.dependencyPath, ['express', 'body-parser']);
const sbom = buildCycloneDxSbom([graph, pnpm, yarn, nuget, composer], 'phase16-workspace');
assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.specVersion, '1.7');
assert.equal(validateCycloneDxSbom(sbom), true);
assert.equal(new Set(sbom.components.map((item) => item['bom-ref'])).size, sbom.components.length);
assert.ok(sbom.metadata.properties.some((item) => item.name === 'batats:inventory-completeness' && item.value === 'partial'));
const dangling = structuredClone(sbom);
dangling.dependencies[0].dependsOn.push('pkg:npm/not-present@1.0.0');
assert.equal(validateCycloneDxSbom(dangling), false, 'SBOM validator must reject dangling dependency references.');
assert.equal(packageUrl('NuGet', 'Example.Package', '1.2.3'), 'pkg:nuget/Example.Package@1.2.3');
assert.equal(packageUrl('Packagist', 'vendor/package', '2.3.4'), 'pkg:composer/vendor/package@2.3.4');

const priority = assessDependencyRisk({
  severity: 'ERROR', cveIds: [cveA, cveB], kev: 'yes', epss: 0.91, epssDate: '2026-12-10',
  directness: 'direct', scope: 'production', fixedVersion: '2.4.0',
});
assert.equal(priority.priority, 'P0', 'KEV membership must trigger the highest triage priority.');
assert.equal(priority.score, 100);
assert.ok(priority.reasons.some((item) => item.includes(cveA) && item.includes(cveB)));
const unknownSource = assessDependencyRisk({ severity: 'WARNING', kev: 'unknown', directness: 'unknown' });
assert.ok(unknownSource.reasons.some((item) => item.includes('unknown')));
assert.ok(unknownSource.reasons.some((item) => item.includes('probability was inferred')));

const report = buildSupplyChainRiskReport([{
  name: 'demo-package', version: '1.0.0', ecosystem: 'npm', vulnerabilityId: 'GHSA-demo',
  severity: 'ERROR', file: 'package-lock.json', assessment: priority, cveIds: [cveA],
  dependencyPath: ['application', 'parent-package', 'demo-package'],
}], enriched, 'phase16-workspace', [graph]);
assert.match(report, /CISA KEV/);
assert.match(report, /FIRST EPSS/);
assert.match(report, /Dependency inventory/);
assert.match(report, /P0/);
assert.match(report, /Observed dependency path/);
assert.match(report, /not a probability/i);

const remediationPlan = buildSafeRemediationPlan([
  { name: 'demo-package', version: '1.0.0', ecosystem: 'npm', vulnerabilityId: 'GHSA-demo', manifestPath: 'package-lock.json', fixedVersion: '2.4.0', directness: 'direct' },
  { name: 'no-fix-package', version: '1.0.0', ecosystem: 'npm', vulnerabilityId: 'GHSA-no-fix', manifestPath: 'package-lock.json' },
  { name: 'conflict-package', version: '1.0.0', ecosystem: 'npm', vulnerabilityId: 'GHSA-one', manifestPath: 'package-lock.json', fixedVersion: '2.0.0' },
  { name: 'conflict-package', version: '1.0.0', ecosystem: 'npm', vulnerabilityId: 'GHSA-two', manifestPath: 'package-lock.json', fixedVersion: '3.0.0' },
]);
assert.equal(remediationPlan.find((item) => item.name === 'demo-package')?.status, 'ready-for-review');
assert.equal(remediationPlan.find((item) => item.name === 'demo-package')?.targetVersion, '2.4.0');
assert.equal(remediationPlan.find((item) => item.name === 'no-fix-package')?.status, 'no-source-fix');
assert.equal(remediationPlan.find((item) => item.name === 'conflict-package')?.status, 'conflicting-source-fixes');
assert.equal(remediationPlan.find((item) => item.name === 'conflict-package')?.targetVersion, undefined);
const remediationReport = createRemediationPlanReport(remediationPlan, 'phase16-workspace');
assert.match(remediationReport, /Review plan only/);
assert.match(remediationReport, /does not edit dependency files, run package managers, execute project scripts or apply updates/i);
assert.match(remediationReport, /No single verified target version/);

const licenseItems = auditLicenses([graph]);
assert.equal(licenseItems.find((item) => item.name === 'express')?.status, 'identified');
assert.equal(licenseItems.find((item) => item.name === 'body-parser')?.status, 'unknown');

console.log('BATATS Phase 16 checks passed: lockfile coverage, dependency graph provenance, CVE intelligence, risk triage, OSV privacy, CycloneDX 1.7 and safe remediation.');
