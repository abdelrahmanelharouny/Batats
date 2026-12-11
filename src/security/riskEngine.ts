import { SupplyChainIntelligence } from './supplyChainIntelligence';
import { SupplyChainGraph } from './supplyChain';

export type RiskPriority = 'P0' | 'P1' | 'P2' | 'P3';
export type SignalState = 'yes' | 'no' | 'unknown';

export function resolveKevMatchState(
  cveIds: readonly string[],
  intelligence: Pick<SupplyChainIntelligence, 'kevStatus' | 'kev'>,
): SignalState {
  if (cveIds.length === 0) { return 'unknown'; }
  // A positive match is conclusive even when the overall CVE batch was truncated.
  if (cveIds.some((id) => Boolean(intelligence.kev[id]))) { return 'yes'; }
  return intelligence.kevStatus === 'available' ? 'no' : 'unknown';
}

export interface SupplyChainRiskDashboardFinding {
  name: string;
  version: string;
  ecosystem: string;
  vulnerabilityId: string;
  priority: RiskPriority;
  score: number;
  kev: SignalState;
  epss?: number;
  epssDate?: string;
  directness: 'direct' | 'transitive' | 'unknown';
  scope: string;
  fixedVersion?: string;
}

export interface SupplyChainRiskDashboardSummary {
  generatedAt: string;
  kevStatus: SupplyChainIntelligence['kevStatus'];
  epssStatus: SupplyChainIntelligence['epssStatus'];
  kevCatalogVersion?: string;
  kevDateReleased?: string;
  epssLatestDate?: string;
  requestedCves: number;
  enrichedCves: number;
  truncatedCves: number;
  priorityCounts: Record<RiskPriority, number>;
  findingCount: number;
  findings: SupplyChainRiskDashboardFinding[];
}

export function buildSupplyChainRiskDashboardSummary(
  items: readonly RiskReportItem[],
  intelligence: SupplyChainIntelligence,
  maxFindings = 10,
): SupplyChainRiskDashboardSummary {
  const priorityCounts: Record<RiskPriority, number> = { P0: 0, P1: 0, P2: 0, P3: 0 };
  for (const item of items) { priorityCounts[item.assessment.priority]++; }
  const order: Record<RiskPriority, number> = { P0: 0, P1: 1, P2: 2, P3: 3 };
  const epssLatestDate = Object.values(intelligence.epss).reduce<string | undefined>((latest, entry) =>
    !latest || entry.date > latest ? entry.date : latest, undefined);
  const findings = [...items]
    .sort((a, b) => order[a.assessment.priority] - order[b.assessment.priority]
      || b.assessment.score - a.assessment.score
      || a.name.localeCompare(b.name))
    .slice(0, Math.max(0, Math.min(25, Math.floor(maxFindings))))
    .map((item): SupplyChainRiskDashboardFinding => ({
      name: item.name,
      version: item.version,
      ecosystem: item.ecosystem,
      vulnerabilityId: item.vulnerabilityId,
      priority: item.assessment.priority,
      score: item.assessment.score,
      kev: item.assessment.kev,
      ...(item.assessment.epss !== undefined ? { epss: item.assessment.epss } : {}),
      ...(item.assessment.epssDate ? { epssDate: item.assessment.epssDate } : {}),
      directness: item.assessment.directness,
      scope: item.assessment.scope,
      ...(item.fixedVersion ? { fixedVersion: item.fixedVersion } : {}),
    }));
  return {
    generatedAt: intelligence.generatedAt,
    kevStatus: intelligence.kevStatus,
    epssStatus: intelligence.epssStatus,
    ...(intelligence.kevCatalogVersion ? { kevCatalogVersion: intelligence.kevCatalogVersion } : {}),
    ...(intelligence.kevDateReleased ? { kevDateReleased: intelligence.kevDateReleased } : {}),
    ...(epssLatestDate ? { epssLatestDate } : {}),
    requestedCves: intelligence.requestedCves,
    enrichedCves: intelligence.enrichedCves,
    truncatedCves: intelligence.truncatedCves,
    priorityCounts,
    findingCount: items.length,
    findings,
  };
}

export interface DependencyRiskInput {
  severity: 'ERROR' | 'WARNING' | 'INFO';
  cveIds?: readonly string[];
  kev: SignalState;
  epss?: number;
  epssDate?: string;
  directness?: 'direct' | 'transitive' | 'unknown';
  scope?: string;
  fixedVersion?: string;
}

export interface DependencyRiskAssessment {
  priority: RiskPriority;
  score: number;
  reasons: string[];
  kev: SignalState;
  epss?: number;
  epssDate?: string;
  directness: 'direct' | 'transitive' | 'unknown';
  scope: string;
  fixAvailable: boolean;
}

function bounded(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/** A deterministic triage score, not a probability, CVSS score or exploitability proof. */
export function assessDependencyRisk(input: DependencyRiskInput): DependencyRiskAssessment {
  let score = input.severity === 'ERROR' ? 25 : input.severity === 'WARNING' ? 14 : 5;
  const reasons = ['OSV severity signal: ' + input.severity + ' (+' + score + ')'];
	if (input.cveIds?.length) { reasons.push('CVE identifiers considered: ' + [...new Set(input.cveIds)].join(', ') + '.'); }
  if (input.kev === 'yes') {
    score += 45;
    reasons.push('Listed in CISA Known Exploited Vulnerabilities catalog (+45; priority override).');
  } else if (input.kev === 'unknown') {
    reasons.push('CISA KEV status is unknown because the source was unavailable or incomplete.');
  }
  if (typeof input.epss === 'number' && Number.isFinite(input.epss) && input.epss >= 0 && input.epss <= 1) {
    const points = input.epss >= 0.7 ? 30 : input.epss >= 0.3 ? 22 : input.epss >= 0.1 ? 14 : input.epss > 0 ? 7 : 0;
    score += points;
    reasons.push('FIRST EPSS is ' + input.epss.toFixed(4) + (input.epssDate ? ' (as of ' + input.epssDate + ')' : '') + ' (+' + points + ').');
  } else {
    reasons.push('EPSS score is unavailable; no probability was inferred.');
  }
  const scope = (input.scope ?? 'unknown').toLowerCase();
  if (['compile', 'runtime', 'implementation', 'api', 'production'].includes(scope)) {
    score += 10;
    reasons.push('Dependency is declared in a production/runtime scope (+10).');
  } else if (['test', 'testimplementation', 'testruntimeonly', 'dev', 'development'].includes(scope)) {
    reasons.push('Dependency is marked as a test/development dependency (no production-scope bonus).');
  } else {
    reasons.push('Dependency scope is unknown; production exposure was not assumed.');
  }
  const directness = input.directness ?? 'unknown';
  if (directness === 'direct') {
    score += 5;
    reasons.push('Dependency is a direct dependency (+5).');
  } else if (directness === 'transitive') {
    reasons.push('Dependency is transitive; review the parent dependency path.');
  } else {
    reasons.push('Dependency directness is unknown; no direct-dependency bonus was applied.');
  }
  const fixAvailable = typeof input.fixedVersion === 'string' && /^(?:v)?\d+[A-Za-z0-9.+_-]*$/.test(input.fixedVersion);
  if (fixAvailable) {
    score += 3;
    reasons.push('OSV reports a candidate fixed version ' + input.fixedVersion + ' (+3 remediation urgency).');
  } else {
    reasons.push('No single package-matched fixed version is available from the current OSV record.');
  }
  score = bounded(score, 0, 100);
  const priority: RiskPriority = input.kev === 'yes' || score >= 80 ? 'P0'
    : score >= 60 ? 'P1' : score >= 30 ? 'P2' : 'P3';
  return {
    priority, score, reasons, kev: input.kev,
    ...(typeof input.epss === 'number' ? { epss: input.epss } : {}),
    ...(input.epssDate ? { epssDate: input.epssDate } : {}),
    directness, scope: input.scope ?? 'unknown', fixAvailable,
  };
}

export interface RiskReportItem {
  name: string;
  version: string;
  ecosystem: string;
  vulnerabilityId: string;
  severity: 'ERROR' | 'WARNING' | 'INFO';
  file: string;
  assessment: DependencyRiskAssessment;
  fixedVersion?: string;
  dependencyPath?: string[];
  references?: string[];
  cveIds?: string[];
  cvssVectors?: string[];
  kevDateAdded?: string;
  kevVendorProject?: string;
  kevProduct?: string;
  knownRansomwareCampaignUse?: string;
}

export function buildSupplyChainRiskReport(
  items: readonly RiskReportItem[],
  intelligence: SupplyChainIntelligence,
  projectName: string,
  graphs: readonly SupplyChainGraph[] = [],
): string {
  const order: Record<RiskPriority, number> = { P0: 0, P1: 1, P2: 2, P3: 3 };
  const ordered = [...items].sort((a, b) => order[a.assessment.priority] - order[b.assessment.priority]
    || b.assessment.score - a.assessment.score || a.name.localeCompare(b.name));
  const counts = { P0: 0, P1: 0, P2: 0, P3: 0 };
  for (const item of ordered) { counts[item.assessment.priority]++; }
  const componentCount = graphs.reduce((total, graph) => total + graph.components.length, 0);
  const directCount = graphs.reduce((total, graph) => total + graph.components.filter((item) => item.directness === 'direct').length, 0);
  const transitiveCount = graphs.reduce((total, graph) => total + graph.components.filter((item) => item.directness === 'transitive').length, 0);
  const unknownCount = graphs.reduce((total, graph) => total + graph.components.filter((item) => item.directness === 'unknown').length, 0);
  const partialGraphs = graphs.filter((graph) => graph.completeness !== 'complete');
  const lines = [
    '# BATATS Supply-Chain Risk Intelligence', '',
    'Project: ' + projectName, 'Generated: ' + intelligence.generatedAt, '',
    '> The priority score is a deterministic triage aid, not a probability, CVSS score, proof of reachability or security certification.', '',
    '## Source coverage', '',
    '- CISA KEV: ' + intelligence.kevStatus + (intelligence.kevDateReleased ? ' (catalog released ' + intelligence.kevDateReleased + ')' : ''),
    '- FIRST EPSS: ' + intelligence.epssStatus + ' (' + Object.keys(intelligence.epss).length + ' CVE score(s) returned)',
    '- CVE identifiers requested: ' + intelligence.requestedCves,
    '- CVEs enriched: ' + intelligence.enrichedCves,
    '- CVEs not processed due to configured limit: ' + intelligence.truncatedCves, '',
    '## Dependency inventory', '',
    '- Manifests inspected: ' + graphs.length,
    '- Components inventoried: ' + componentCount,
    '- Direct components: ' + directCount,
    '- Transitive components: ' + transitiveCount,
    '- Components with unknown directness: ' + unknownCount,
    '- Manifests with partial/unknown graph coverage: ' + partialGraphs.length, '',
    '## Priorities', '',
    '- P0: ' + counts.P0, '- P1: ' + counts.P1, '- P2: ' + counts.P2, '- P3: ' + counts.P3, '',
    '## Findings', '',
  ];
  for (const item of ordered) {
    lines.push('### ' + item.assessment.priority + ' — ' + item.name + '@' + item.version + ' (' + item.ecosystem + ')', '');
    lines.push('- Vulnerability: ' + item.vulnerabilityId);
    if (item.cveIds?.length) { lines.push('- CVE aliases: ' + item.cveIds.join(', ')); }
    if (item.cvssVectors?.length) { lines.push('- Upstream CVSS vectors: ' + item.cvssVectors.join(' ; ')); }
    lines.push('- Triage score: ' + item.assessment.score + '/100');
    lines.push('- OSV severity: ' + item.severity);
    lines.push('- KEV: ' + item.assessment.kev);
    if (item.kevDateAdded) { lines.push('- KEV date added: ' + item.kevDateAdded); }
    if (item.kevVendorProject || item.kevProduct) { lines.push('- KEV catalog match: ' + [item.kevVendorProject, item.kevProduct].filter(Boolean).join(' / ')); }
    if (item.knownRansomwareCampaignUse) { lines.push('- Known ransomware campaign use: ' + item.knownRansomwareCampaignUse); }
    lines.push('- EPSS: ' + (item.assessment.epss === undefined ? 'unknown' : item.assessment.epss.toFixed(4)
      + (item.assessment.epssDate ? ' (as of ' + item.assessment.epssDate + ')' : '')));
    lines.push('- Directness: ' + item.assessment.directness);
    lines.push('- Scope: ' + item.assessment.scope);
    lines.push('- Manifest: ' + item.file);
    if (item.dependencyPath?.length) { lines.push('- Observed dependency path: ' + item.dependencyPath.join(' → ')); }
    if (item.fixedVersion) { lines.push('- OSV-reported fixed version: ' + item.fixedVersion); }
    lines.push('', '**Why this priority:**');
    for (const reason of item.assessment.reasons) { lines.push('- ' + reason); }
    if (item.references?.length) { lines.push('', 'References: ' + item.references.slice(0, 5).join(' | ')); }
    lines.push('');
  }
  if (partialGraphs.length) {
    lines.push('## Inventory limitations', '');
    for (const graph of partialGraphs) {
      lines.push('- ' + graph.manifestPath + ': ' + ((graph.limitations ?? []).join(' ') || 'Dependency relationships or directness are not fully known.'));
    }
    lines.push('');
  }
  if (intelligence.errors.length) { lines.push('## Source warnings', '', ...intelligence.errors.map((error) => '- ' + error), ''); }
  lines.push('## Interpretation limits', '');
  lines.push('- KEV membership is positive evidence of known exploitation; a missing KEV match is only a negative result when KEV status is available.');
  lines.push('- EPSS estimates exploitation likelihood for a CVE over the next 30 days; it does not establish exploitability in this application.');
  lines.push('- Dependency presence and graph paths do not prove that vulnerable code is reachable at runtime.');
  lines.push('- Unknown dependency scope/directness never reduces the priority score.');
  return lines.join('\n');
}
