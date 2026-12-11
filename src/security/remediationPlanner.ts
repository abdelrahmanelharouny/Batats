export interface RemediationCandidate {
  name: string;
  version: string;
  ecosystem: string;
  vulnerabilityId: string;
  manifestPath: string;
  fixedVersion?: string;
  directness?: 'direct' | 'transitive' | 'unknown';
  dependencyPath?: string[];
  references?: string[];
}

export interface RemediationPlanItem {
  name: string;
  currentVersion: string;
  ecosystem: string;
  targetVersion?: string;
  vulnerabilities: string[];
  manifestPaths: string[];
  directness: 'direct' | 'transitive' | 'unknown';
  dependencyPaths: string[][];
  status: 'ready-for-review' | 'no-source-fix' | 'conflicting-source-fixes';
  notes: string[];
  references: string[];
}

function isExactVersion(value: string): boolean {
  return /^(?:v)?\d+[A-Za-z0-9.+_-]*$/.test(value) && !/[<>=*^~\s]/.test(value);
}

/** Produces a source-backed review plan only; it never writes files or executes package tools. */
export function buildSafeRemediationPlan(candidates: readonly RemediationCandidate[]): RemediationPlanItem[] {
  const grouped = new Map<string, RemediationCandidate[]>();
  for (const item of candidates) {
    if (!item.name.trim() || !item.version.trim() || !item.ecosystem.trim() || !item.vulnerabilityId.trim()) { continue; }
    const key = [item.ecosystem.toLowerCase(), item.name.toLowerCase(), item.version].join('|');
    const values = grouped.get(key) ?? [];
    values.push(item);
    grouped.set(key, values);
  }
  const plans: RemediationPlanItem[] = [];
  for (const values of grouped.values()) {
    const first = values[0];
    const rawFixes = values.map((item) => item.fixedVersion).filter((value): value is string => Boolean(value));
    const fixedVersions = [...new Set(rawFixes.filter(isExactVersion))].sort();
    const invalidFixes = rawFixes.some((value) => !isExactVersion(value));
    const vulnerabilityIds = [...new Set(values.map((item) => item.vulnerabilityId))];
    const missingFixes = vulnerabilityIds.some((id) => values.filter((item) => item.vulnerabilityId === id).some((item) => !item.fixedVersion));
    const perVulnerabilityConflicts = vulnerabilityIds.some((id) => {
      const candidates = values.filter((item) => item.vulnerabilityId === id).map((item) => item.fixedVersion).filter((value): value is string => Boolean(value));
      return new Set(candidates.filter(isExactVersion)).size > 1 || candidates.some((value) => !isExactVersion(value));
    });
    // A package-level target is safe only when every current vulnerability has a verified,
    // package-matched fixed version and all vulnerabilities agree on the same exact target.
    const status: RemediationPlanItem['status'] = fixedVersions.length > 1 || invalidFixes || perVulnerabilityConflicts
      ? 'conflicting-source-fixes'
      : missingFixes || fixedVersions.length === 0 ? 'no-source-fix' : 'ready-for-review';
    const notes = [
      'Candidate is sourced from a package-matched OSV affected range; verify package-manager compatibility and upstream release notes.',
      'This is a review plan only. BATATS does not edit dependency files, run package managers, execute project scripts or apply updates.',
    ];
    if (status === 'conflicting-source-fixes') { notes.push('The source records do not agree on one exact target version. No target was selected.'); }
    if (status === 'no-source-fix') { notes.push('At least one OSV finding for this package has no exact package-matched fixed version. BATATS does not propose a package-wide target until every finding has source-backed coverage. Manual investigation is required.'); }
    plans.push({
      name: first.name, currentVersion: first.version, ecosystem: first.ecosystem,
      ...(status === 'ready-for-review' ? { targetVersion: fixedVersions[0] } : {}),
      vulnerabilities: [...new Set(values.map((item) => item.vulnerabilityId))].sort(),
      manifestPaths: [...new Set(values.map((item) => item.manifestPath))].sort(),
      directness: values.some((item) => item.directness === 'direct') ? 'direct'
        : values.some((item) => item.directness === 'transitive') ? 'transitive' : 'unknown',
      dependencyPaths: values.flatMap((item) => item.dependencyPath ? [item.dependencyPath] : []).slice(0, 10),
      status, notes,
      references: [...new Set(values.flatMap((item) => item.references ?? []))]
        .filter((url) => /^https?:\/\//i.test(url)).slice(0, 10),
    });
  }
  return plans.sort((a, b) => a.status.localeCompare(b.status)
    || a.ecosystem.localeCompare(b.ecosystem) || a.name.localeCompare(b.name));
}

export function createRemediationPlanReport(items: readonly RemediationPlanItem[], projectName: string): string {
  const lines = [
    '# BATATS Safe Dependency Remediation Plan', '',
    'Project: ' + projectName, 'Generated: ' + new Date().toISOString(), '',
    '> Review plan only: no dependency file is changed and no package manager or project script is executed.', '',
    '## Proposed actions', '',
  ];
  if (items.length === 0) { lines.push('No OSV-backed dependency remediation candidates are currently available.'); }
  for (const item of items) {
    lines.push('### ' + item.name + ' — ' + item.currentVersion + ' (' + item.ecosystem + ')', '');
    lines.push('- Status: ' + item.status);
    lines.push('- Target: ' + (item.targetVersion ?? 'No single verified target version'));
    lines.push('- Vulnerabilities: ' + item.vulnerabilities.join(', '));
    lines.push('- Manifests: ' + item.manifestPaths.join(', '));
    lines.push('- Directness: ' + item.directness);
    if (item.dependencyPaths.length) { lines.push('- Observed dependency paths: ' + item.dependencyPaths.map((value) => value.join(' → ')).join(' ; ')); }
    for (const note of item.notes) { lines.push('- ' + note); }
    if (item.references.length) { lines.push('- References: ' + item.references.join(' | ')); }
    lines.push('');
  }
  lines.push('## Required human validation', '');
  lines.push('- Inspect upstream release notes and breaking changes.');
  lines.push('- Update the authoritative manifest/lockfile using the project owner’s approved package-manager workflow.');
  lines.push('- Run project tests, type checks, build and BATATS SAST/SCA scans.');
  lines.push('- Review lockfile diffs and the resulting dependency graph before accepting changes.');
  return lines.join('\n');
}
