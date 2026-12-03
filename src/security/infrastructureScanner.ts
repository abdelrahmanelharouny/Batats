import * as path from 'path';
import { SemgrepFinding } from '../scanner/semgrepScanner';

interface InfrastructureRule {
	id: string;
	title: string;
	technology: string;
	cwe: string;
	severity: SemgrepFinding['severity'];
	confidence: 'HIGH' | 'MEDIUM';
	file: RegExp;
	line: RegExp;
	remediation: string;
}

const RULES: readonly InfrastructureRule[] = [
	{ id: 'docker-root-user', title: 'Docker image runs as root', technology: 'Docker', cwe: 'CWE-250', severity: 'WARNING', confidence: 'HIGH', file: /(?:^|\/)Dockerfile(?:\.[^/]*)?$/i, line: /^\s*USER\s+root(?:\s|$)/i, remediation: 'Create and select a non-root user for the application process.' },
	{ id: 'docker-latest-tag', title: 'Docker image uses a mutable latest tag', technology: 'Docker', cwe: 'CWE-829', severity: 'WARNING', confidence: 'MEDIUM', file: /(?:^|\/)Dockerfile(?:\.[^/]*)?$/i, line: /^\s*FROM\s+\S+:latest(?:\s|$)/i, remediation: 'Pin base images to an explicit version or digest and update them through review.' },
	{ id: 'docker-pipe-shell', title: 'Docker build pipes a download into a shell', technology: 'Docker', cwe: 'CWE-494', severity: 'ERROR', confidence: 'HIGH', file: /(?:^|\/)Dockerfile(?:\.[^/]*)?$/i, line: /^\s*RUN\b.*(?:curl|wget)\b.*\|\s*(?:sh|bash)\b/i, remediation: 'Verify downloaded artifacts and checksums before executing them.' },
	{ id: 'terraform-open-ingress', title: 'Terraform exposes ingress to the entire IPv4 internet', technology: 'Terraform', cwe: 'CWE-668', severity: 'ERROR', confidence: 'HIGH', file: /\.(?:tf|tfvars)$/i, line: /^\s*cidr_blocks\s*=\s*\[[^\]]*["']0\.0\.0\.0\/0["']/i, remediation: 'Restrict ingress CIDRs to trusted networks and required ports.' },
	{ id: 'terraform-public-resource', title: 'Terraform enables a public resource setting', technology: 'Terraform', cwe: 'CWE-732', severity: 'WARNING', confidence: 'MEDIUM', file: /\.(?:tf|tfvars)$/i, line: /^\s*(?:publicly_accessible|public_access)\s*=\s*true\b/i, remediation: 'Keep data stores private unless public access is a documented requirement.' },
	{ id: 'terraform-unencrypted', title: 'Terraform explicitly disables encryption', technology: 'Terraform', cwe: 'CWE-311', severity: 'WARNING', confidence: 'HIGH', file: /\.(?:tf|tfvars)$/i, line: /^\s*(?:encrypted|storage_encrypted)\s*=\s*false\b/i, remediation: 'Enable encryption at rest and manage keys through the cloud provider KMS.' },
	{ id: 'terraform-wildcard-iam', title: 'Terraform IAM policy includes wildcard actions', technology: 'Terraform', cwe: 'CWE-269', severity: 'WARNING', confidence: 'MEDIUM', file: /\.(?:tf|tfvars)$/i, line: /^\s*actions\s*=\s*\[[^\]]*["']\*["']/i, remediation: 'Scope IAM actions and resources to the minimum permissions required.' },
	{ id: 'kubernetes-privileged', title: 'Kubernetes container is configured as privileged', technology: 'Kubernetes', cwe: 'CWE-250', severity: 'ERROR', confidence: 'HIGH', file: /\.(?:ya?ml)$/i, line: /^\s*privileged\s*:\s*true\s*(?:#.*)?$/i, remediation: 'Remove privileged mode and grant only required Linux capabilities.' },
	{ id: 'kubernetes-allow-privilege-escalation', title: 'Kubernetes allows privilege escalation', technology: 'Kubernetes', cwe: 'CWE-250', severity: 'WARNING', confidence: 'HIGH', file: /\.(?:ya?ml)$/i, line: /^\s*allowPrivilegeEscalation\s*:\s*true\s*(?:#.*)?$/i, remediation: 'Set allowPrivilegeEscalation to false unless a reviewed workload requires it.' },
	{ id: 'kubernetes-host-network', title: 'Kubernetes pod shares the host network', technology: 'Kubernetes', cwe: 'CWE-668', severity: 'WARNING', confidence: 'HIGH', file: /\.(?:ya?ml)$/i, line: /^\s*hostNetwork\s*:\s*true\s*(?:#.*)?$/i, remediation: 'Keep pod networking isolated unless host networking is essential.' },
	{ id: 'kubernetes-host-path', title: 'Kubernetes manifest mounts a hostPath volume', technology: 'Kubernetes', cwe: 'CWE-668', severity: 'WARNING', confidence: 'MEDIUM', file: /\.(?:ya?ml)$/i, line: /^\s*hostPath\s*:/i, remediation: 'Prefer managed persistent volumes and tightly restrict any required host path.' },
	{ id: 'github-actions-write-all', title: 'GitHub Actions workflow grants write-all permissions', technology: 'GitHub Actions', cwe: 'CWE-250', severity: 'WARNING', confidence: 'HIGH', file: /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i, line: /^\s*permissions\s*:\s*write-all\s*$/i, remediation: 'Grant only the workflow permissions needed by individual jobs.' },
	{ id: 'github-actions-pull-request-target', title: 'GitHub Actions workflow uses pull_request_target', technology: 'GitHub Actions', cwe: 'CWE-829', severity: 'WARNING', confidence: 'MEDIUM', file: /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i, line: /^\s*pull_request_target\s*:/i, remediation: 'Review privileged workflow steps and never execute untrusted pull-request code with write permissions.' },
	{ id: 'github-actions-persist-credentials', title: 'GitHub Actions checkout persists credentials', technology: 'GitHub Actions', cwe: 'CWE-522', severity: 'INFO', confidence: 'MEDIUM', file: /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i, line: /^\s*persist-credentials\s*:\s*true\s*$/i, remediation: 'Set persist-credentials to false when later steps do not need authenticated Git operations.' },
];

function lineCoordinates(lineIndex: number, column: number, length: number) {
	return {
		start: { line: lineIndex + 1, column: column + 1 },
		end: { line: lineIndex + 1, column: column + length + 1 },
	};
}

function matchesFile(rule: InfrastructureRule, filePath: string): boolean {
	return rule.file.test(filePath.replace(/\\/g, '/'));
}

export function scanInfrastructure(source: string, filePath: string): SemgrepFinding[] {
	const lines = source.split(/\r?\n/);
	const findings: SemgrepFinding[] = [];
	for (const rule of RULES) {
		if (!matchesFile(rule, filePath)) { continue; }
		for (let index = 0; index < lines.length; index++) {
			const match = rule.line.exec(lines[index]);
			if (!match) { continue; }
			const location = lineCoordinates(index, match.index ?? 0, Math.max(1, match[0].length));
			findings.push({
				ruleId: 'batats.infra.' + rule.id,
				message: rule.title + '. ' + rule.remediation,
				severity: rule.severity,
				start: location.start,
				end: location.end,
				cwe: rule.cwe,
				category: 'infrastructure',
				confidence: rule.confidence,
				filePath,
				packId: 'infrastructure',
				technology: rule.technology,
			});
		}
	}
	return findings;
}

export function isInfrastructureFile(filePath: string): boolean {
	const normalized = filePath.replace(/\\/g, '/');
	return RULES.some((rule) => rule.file.test(normalized)) || path.basename(normalized).toLowerCase() === 'dockerfile';
}
