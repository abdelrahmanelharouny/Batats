import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const manifestBytes = await readFile(path.join(root, 'benchmarks', 'manifest.json'));
const manifest = JSON.parse(manifestBytes.toString('utf8'));
assert.equal(manifest.schemaVersion, 1, 'Unsupported benchmark manifest schema.');
assert.ok(Array.isArray(manifest.packs) && manifest.packs.length >= 6,
  'Benchmark must cover all shipped local detection packs.');

function normalizePath(filePath) {
  const absolute = path.isAbsolute(filePath) ? path.resolve(filePath) : path.resolve(root, filePath);
  const relative = path.relative(root, absolute).split(path.sep).join('/');
  assert.ok(relative && !relative.startsWith('../'),
    'Fixture or finding escaped the repository root: ' + filePath);
  return relative;
}

function normalizeRuleId(value) {
  const id = String(value);
  return id.startsWith('rules.') ? id.slice(6) : id;
}

function compareVersions(left, right) {
  const a = left.split('.').map(Number), b = right.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((a[i] ?? 0) > (b[i] ?? 0)) return 1;
    if ((a[i] ?? 0) < (b[i] ?? 0)) return -1;
  }
  return 0;
}

function runProcess(executable, args, label, timeoutMs = 120000) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      cwd: root, windowsHide: true, timeout: timeoutMs,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', error => reject(new Error(label + ' could not start: ' + error.message)));
    child.on('close', code => {
      if (code !== 0) {
        reject(new Error(label + ' exited with code ' + code + ': ' + (stderr || stdout).slice(0, 5000)));
        return;
      }
      resolve({stdout,stderr});
    });
  });
}

async function readFixture(fixture) {
  const relativePath = normalizePath(fixture.path);
  const source = await readFile(path.join(root, relativePath), 'utf8');
  return {...fixture,path:relativePath,source};
}

function calculateMetrics(ruleIds, fixtures, expectedPairs, actualPairs) {
  const domainSize = ruleIds.length * fixtures.length;
  const truePositives = [...expectedPairs].filter(pair => actualPairs.has(pair)).length;
  const falseNegatives = expectedPairs.size - truePositives;
  const falsePositives = [...actualPairs].filter(pair => !expectedPairs.has(pair)).length;
  const trueNegatives = Math.max(0,domainSize-truePositives-falsePositives-falseNegatives);
  const ratio = (n,d) => d === 0 ? 1 : n/d;
  const precision = ratio(truePositives,truePositives+falsePositives);
  const recall = ratio(truePositives,truePositives+falseNegatives);
  const f1 = precision+recall === 0 ? 0 : 2*precision*recall/(precision+recall);
  return {
    samples:fixtures.length,ruleSamplePairs:domainSize,expectedFindings:expectedPairs.size,
    observedFindings:actualPairs.size,truePositives,falsePositives,falseNegatives,trueNegatives,
    precision,recall,f1,specificity:ratio(trueNegatives,trueNegatives+falsePositives),
    accuracy:ratio(truePositives+trueNegatives,domainSize)
  };
}

function metricForRule(ruleId, fixtureCount, expectedPairs, actualPairs) {
  const expected = new Set([...expectedPairs].filter(pair => pair.endsWith('::'+ruleId)));
  const actual = new Set([...actualPairs].filter(pair => pair.endsWith('::'+ruleId)));
  const samples = Array.from({length:fixtureCount},(_,i)=>({path:String(i)}));
  return calculateMetrics([ruleId],samples,expected,actual);
}

function gateFor(metrics, coverage, metadataMismatches, unexpectedRules, thresholds) {
  const failures = [];
  if (metrics.precision < thresholds.minPrecision) failures.push('precision below minimum');
  if (metrics.recall < thresholds.minRecall) failures.push('recall below minimum');
  if (metrics.f1 < thresholds.minF1) failures.push('F1 below minimum');
  if (coverage < thresholds.minRuleCoverage) failures.push('rule coverage below minimum');
  if (metrics.falsePositives > thresholds.maxFalsePositives) failures.push('false positives above maximum');
  if (metadataMismatches > thresholds.maxMetadataMismatches) failures.push('severity/CWE metadata mismatch');
  if (unexpectedRules.length) failures.push('unexpected detector identifiers');
  return {passed:failures.length===0,failures};
}

function rawValueForFinding(source, finding) {
  const lines = source.split(/\r?\n/);
  const startLine = Math.max(1,finding.start?.line ?? 1);
  const endLine = Math.max(startLine,finding.end?.line ?? startLine);
  const startOffset = lines.slice(0,startLine-1).reduce((sum,line)=>sum+line.length+1,0)
    + Math.max(0,(finding.start?.column ?? 1)-1);
  const endOffset = lines.slice(0,endLine-1).reduce((sum,line)=>sum+line.length+1,0)
    + Math.max(0,(finding.end?.column ?? 1)-1);
  return source.slice(startOffset,endOffset);
}

const semgrepPath = process.env.BATATS_SEMGREP_PATH || 'semgrep';
const versionResult = await runProcess(semgrepPath,['--version'],'Semgrep version check',10000);
const versionMatch = /(\d+\.\d+\.\d+)/.exec(versionResult.stdout+'\n'+versionResult.stderr);
assert.ok(versionMatch,'Semgrep did not return a semantic version.');
const semgrepVersion = versionMatch[1];
assert.ok(compareVersions(semgrepVersion,manifest.semgrepMinimumVersion)>=0,
  'Semgrep '+semgrepVersion+' is older than benchmark minimum '+manifest.semgrepMinimumVersion+'.');

const compiledSecrets = require(path.join(root,'out','security','secretsScanner.js'));
const compiledInfrastructure = require(path.join(root,'out','security','infrastructureScanner.js'));
assert.equal(typeof compiledSecrets.scanSecrets,'function','Compiled Secret Detection scanner is missing; run npm run compile.');
assert.equal(typeof compiledInfrastructure.scanInfrastructure,'function','Compiled Infrastructure scanner is missing; run npm run compile.');

const packResults = [], allFixtureContents = [];
for (const pack of manifest.packs) {
  const loadedFixtures = await Promise.all(pack.fixtures.map(readFixture));
  assert.ok(loadedFixtures.length>=2,pack.id+' must include positive and negative fixtures.');
  assert.ok(loadedFixtures.some(item=>item.label==='positive'),pack.id+' has no positive fixtures.');
  assert.ok(loadedFixtures.some(item=>item.label==='negative'),pack.id+' has no negative fixtures.');
  allFixtureContents.push(...loadedFixtures.map(item=>({path:item.path,source:item.source})));

  let ruleIds, rawFindings=[], taintFindings=0, taintTracesEmitted=0;
  if (pack.engine==='semgrep') {
    const ruleSource = await readFile(path.join(root,pack.ruleFile),'utf8');
    ruleIds = [...ruleSource.matchAll(/^\s*-\s+id:\s*([A-Za-z0-9_.-]+)/gm)].map(match=>match[1]);
    assert.equal(ruleIds.length,pack.expectedRuleCount,pack.id+' Semgrep rule count changed.');
    assert.equal(new Set(ruleIds).size,ruleIds.length,pack.id+' contains duplicate rule IDs.');
    const args = ['scan','--config',pack.ruleFile,'--json','--dataflow-traces',
      '--no-git-ignore','--quiet',...loadedFixtures.map(item=>item.path)];
    const scan = await runProcess(semgrepPath,args,'Semgrep '+pack.id+' benchmark');
    const payload = JSON.parse(scan.stdout);
    assert.ok(Array.isArray(payload.results),pack.id+' Semgrep JSON omitted results.');
    assert.equal(payload.errors?.length ?? 0,0,
      pack.id+' Semgrep returned scan errors: '+JSON.stringify(payload.errors ?? []));
    rawFindings = payload.results;
    taintFindings = rawFindings.filter(item=>item.extra?.metadata?.analysisMode==='taint').length;
    taintTracesEmitted = rawFindings.filter(item=>
      item.extra?.dataflow_trace?.taint_source && item.extra?.dataflow_trace?.taint_sink).length;
  } else if (pack.engine==='local-secrets' || pack.engine==='local-infrastructure') {
    ruleIds = pack.ruleInventory;
    assert.ok(Array.isArray(ruleIds)&&ruleIds.length>0,pack.id+' needs a detector inventory.');
    const scanner = pack.engine==='local-secrets'
      ? compiledSecrets.scanSecrets : compiledInfrastructure.scanInfrastructure;
    for (const fixture of loadedFixtures) {
      const findings = scanner(fixture.source,fixture.path);
      rawFindings.push(...findings.map(item=>({
        check_id:item.ruleId,path:fixture.path,
        extra:{severity:item.severity,metadata:{cwe:item.cwe}}
      })));
      if (pack.engine==='local-secrets') {
        for (const item of findings) {
          const rawValue = rawValueForFinding(fixture.source,item);
          assert.ok(!rawValue || !JSON.stringify(item).includes(rawValue),
            'Secret finding leaked its raw matched value in '+fixture.path+'.');
        }
      }
    }
    const scannerPath = pack.engine==='local-secrets'
      ? 'src/security/secretsScanner.ts' : 'src/security/infrastructureScanner.ts';
    const scannerSource = await readFile(path.join(root,scannerPath),'utf8');
    for (const id of ruleIds) {
      const localId = id.replace(/^batats\.(?:secrets|infra)\./,'');
      assert.ok(scannerSource.includes("'" + localId + "'"),
        pack.id+' inventory references missing detector '+id);
    }
  } else {
    throw new Error('Unsupported benchmark engine: '+pack.engine);
  }

  const knownRules = new Set(ruleIds), expectedPairs = new Set(), expectedMetadata = new Map();
  for (const item of pack.expectedFindings) {
    const fixturePath = normalizePath(item.path);
    assert.ok(loadedFixtures.some(f=>f.path===fixturePath&&f.label==='positive'),
      pack.id+' expected finding references missing/non-positive fixture '+fixturePath);
    assert.ok(knownRules.has(item.ruleId),pack.id+' expected finding references undeclared rule '+item.ruleId);
    const key = fixturePath+'::'+item.ruleId;
    assert.ok(!expectedPairs.has(key),pack.id+' contains duplicate expected finding '+key);
    expectedPairs.add(key);
    expectedMetadata.set(key,item);
  }

  const actualPairs = new Set(), actualDetails = new Map(), unexpectedRules = new Set();
  for (const item of rawFindings) {
    const fixturePath = normalizePath(item.path ?? '');
    const ruleId = normalizeRuleId(item.check_id ?? '');
    const key = fixturePath+'::'+ruleId;
    if (!knownRules.has(ruleId)) unexpectedRules.add(ruleId);
    actualPairs.add(key);
    if (!actualDetails.has(key)) actualDetails.set(key,[]);
    actualDetails.get(key).push(item);
  }

  let metadataMismatches = 0;
  for (const [key,expected] of expectedMetadata) {
    const matches = actualDetails.get(key) ?? [];
    if (matches.length && matches.some(item=>
      item.extra?.severity!==expected.severity ||
      normalizeRuleId(item.check_id)!==expected.ruleId ||
      item.extra?.metadata?.cwe!==expected.cwe)) metadataMismatches++;
  }

  const metrics = calculateMetrics(ruleIds,loadedFixtures,expectedPairs,actualPairs);
  const coveredRules = new Set(pack.expectedFindings.map(item=>item.ruleId));
  const ruleCoverage = coveredRules.size/ruleIds.length;
  const perRule = ruleIds.map(ruleId=>({
    ruleId,metrics:metricForRule(ruleId,loadedFixtures.length,expectedPairs,actualPairs)
  }));
  const gate = gateFor(metrics,ruleCoverage,metadataMismatches,[...unexpectedRules],manifest.thresholds);
  packResults.push({
    id:pack.id,label:pack.label,engine:pack.engine,fixtureCount:loadedFixtures.length,
    ruleCount:ruleIds.length,rulesCovered:coveredRules.size,ruleCoverage,
    metadataMismatches,unexpectedRuleIds:[...unexpectedRules].sort(),
    taintEvidence:pack.engine==='semgrep'?{
      taintFindings,findingsWithSourceAndSinkTrace:taintTracesEmitted,
      traceEmissionRate:taintFindings===0?null:taintTracesEmitted/taintFindings
    }:null,
    metrics,perRule,gate
  });
}

const total = packResults.reduce((sum,pack)=>{
  for (const key of ['samples','ruleSamplePairs','expectedFindings','observedFindings',
    'truePositives','falsePositives','falseNegatives','trueNegatives']) sum[key]+=pack.metrics[key];
  return sum;
},{samples:0,ruleSamplePairs:0,expectedFindings:0,observedFindings:0,
  truePositives:0,falsePositives:0,falseNegatives:0,trueNegatives:0});
const ratio = (n,d)=>d===0?1:n/d;
total.precision=ratio(total.truePositives,total.truePositives+total.falsePositives);
total.recall=ratio(total.truePositives,total.truePositives+total.falseNegatives);
total.f1=total.precision+total.recall===0?0:2*total.precision*total.recall/(total.precision+total.recall);
total.specificity=ratio(total.trueNegatives,total.trueNegatives+total.falsePositives);
total.accuracy=ratio(total.truePositives+total.trueNegatives,total.ruleSamplePairs);
const ruleCount=packResults.reduce((sum,item)=>sum+item.ruleCount,0);
const rulesCovered=packResults.reduce((sum,item)=>sum+item.rulesCovered,0);
const ruleCoverage=ruleCount===0?1:rulesCovered/ruleCount;
const metadataMismatches=packResults.reduce((sum,item)=>sum+item.metadataMismatches,0);
const passed=packResults.every(pack=>pack.gate.passed)
  && total.precision>=manifest.thresholds.minPrecision
  && total.recall>=manifest.thresholds.minRecall
  && total.f1>=manifest.thresholds.minF1
  && ruleCoverage>=manifest.thresholds.minRuleCoverage
  && total.falsePositives<=manifest.thresholds.maxFalsePositives
  && metadataMismatches<=manifest.thresholds.maxMetadataMismatches;

const corpusHash=createHash('sha256');
for (const item of allFixtureContents.sort((a,b)=>a.path<b.path?-1:(a.path>b.path?1:0))) {
  corpusHash.update(item.path+'\0'+item.source+'\0');
}
const report={
  schemaVersion:1,benchmarkVersion:manifest.benchmarkVersion,
  generatedAt:new Date().toISOString(),commit:process.env.GITHUB_SHA??null,
  semgrepVersion,semgrepMinimumVersion:manifest.semgrepMinimumVersion,
  manifestSha256:createHash('sha256').update(manifestBytes).digest('hex'),
  corpusSha256:corpusHash.digest('hex'),
  scope:'Curated, explicitly labelled local fixtures; not a real-world accuracy estimate.',
  thresholds:manifest.thresholds,
  overall:{...total,ruleCount,rulesCovered,ruleCoverage,metadataMismatches},
  packs:packResults,caveats:manifest.caveats,passed
};

const outputDirectory=process.env.BATATS_BENCHMARK_OUTPUT_DIR
  ? path.resolve(root,process.env.BATATS_BENCHMARK_OUTPUT_DIR)
  : path.join(root,'artifacts','security-benchmark');
await mkdir(outputDirectory,{recursive:true});
const jsonPath=path.join(outputDirectory,'benchmark.json');
const markdownPath=path.join(outputDirectory,'benchmark.md');
await writeFile(jsonPath,JSON.stringify(report,null,2)+'\n','utf8');

const percent=value=>(value*100).toFixed(2)+'%';
const lines=[
  '# BATATS Detection Benchmark','',
  '- Benchmark version: '+manifest.benchmarkVersion,
  '- Generated: '+report.generatedAt,
  '- Commit: '+(report.commit??'local run'),
  '- Semgrep: '+semgrepVersion+' (minimum '+manifest.semgrepMinimumVersion+')',
  '- Manifest SHA-256: '+report.manifestSha256,
  '- Corpus SHA-256: '+report.corpusSha256,
  '- Scope: curated labelled fixtures only; not a field-accuracy estimate.','',
  '| Pack | Fixtures | Rules covered | TP | FP | FN | TN | Precision | Recall | F1 | Gate |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|'
];
for (const pack of packResults) {
  lines.push('| '+pack.label+' | '+pack.fixtureCount+' | '+pack.rulesCovered+'/'+pack.ruleCount
    +' ('+percent(pack.ruleCoverage)+') | '+pack.metrics.truePositives+' | '+pack.metrics.falsePositives
    +' | '+pack.metrics.falseNegatives+' | '+pack.metrics.trueNegatives+' | '+percent(pack.metrics.precision)
    +' | '+percent(pack.metrics.recall)+' | '+percent(pack.metrics.f1)+' | '+(pack.gate.passed?'PASS':'FAIL')+' |');
}
lines.push('','## Overall','',
  '- Precision: '+percent(total.precision),
  '- Recall: '+percent(total.recall),
  '- F1: '+percent(total.f1),
  '- Specificity: '+percent(total.specificity),
  '- Fixture-level rule coverage: '+rulesCovered+'/'+ruleCount+' ('+percent(ruleCoverage)+')',
  '- False positives: '+total.falsePositives,
  '- False negatives: '+total.falseNegatives,
  '- Metadata mismatches: '+metadataMismatches,
  '- Result: '+(passed?'PASS':'FAIL'),'','## Per-rule results','');
for (const pack of packResults) {
  lines.push('### '+pack.label,'',
    '| Rule | TP | FP | FN | Precision | Recall | F1 |',
    '|---|---:|---:|---:|---:|---:|---:|');
  for (const rule of pack.perRule) {
    lines.push('| '+rule.ruleId+' | '+rule.metrics.truePositives+' | '+rule.metrics.falsePositives
      +' | '+rule.metrics.falseNegatives+' | '+percent(rule.metrics.precision)
      +' | '+percent(rule.metrics.recall)+' | '+percent(rule.metrics.f1)+' |');
  }
  if (pack.taintEvidence) lines.push('',
    'Taint evidence: '+pack.taintEvidence.findingsWithSourceAndSinkTrace+'/'+pack.taintEvidence.taintFindings
    +' findings carried source/sink trace coordinates. Trace emission is observational, not a gate.');
  if (pack.gate.failures.length) lines.push('','Gate failures: '+pack.gate.failures.join('; '));
  lines.push('');
}
lines.push('## Interpretation','',...manifest.caveats.map(item=>'- '+item),'');
await writeFile(markdownPath,lines.join('\n'),'utf8');

console.log('BATATS labelled detection benchmark '+(passed?'PASSED':'FAILED'));
console.log('Overall: precision '+percent(total.precision)+', recall '+percent(total.recall)
  +', F1 '+percent(total.f1)+', FP '+total.falsePositives+', FN '+total.falseNegatives
  +', rule coverage '+percent(ruleCoverage)+'.');
for (const pack of packResults) console.log(pack.id+': '+(pack.gate.passed?'PASS':'FAIL')
  +' — P '+percent(pack.metrics.precision)+', R '+percent(pack.metrics.recall)
  +', F1 '+percent(pack.metrics.f1)+', FP '+pack.metrics.falsePositives
  +', FN '+pack.metrics.falseNegatives+', coverage '+percent(pack.ruleCoverage));
console.log('JSON report: '+jsonPath);
console.log('Markdown report: '+markdownPath);
if (!passed) process.exitCode=1;
