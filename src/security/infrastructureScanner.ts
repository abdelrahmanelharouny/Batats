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

	const normalizedPath = filePath.split(String.fromCharCode(92)).join('/');
	const addStructuralFinding = (id: string, title: string, technology: string, cwe: string, severity: SemgrepFinding['severity'], lineIndex: number, remediation: string): void => {
		const location = lineCoordinates(lineIndex, 0, 1);
		findings.push({
			ruleId: 'batats.infra.' + id,
			message: title + '. ' + remediation,
			severity,
			start: location.start,
			end: location.end,
			cwe,
			category: 'infrastructure',
			confidence: 'MEDIUM',
			filePath,
			packId: 'infrastructure',
			technology,
		});
	};

	// Resolve the effective USER directive in the final Docker build stage.
	if (/(?:^|\/)Dockerfile(?:\.[^/]*)?$/i.test(normalizedPath)) {
		const lines = source.split(/\r?\n/);
		const stageStarts = lines.flatMap((line, index) => /^\s*FROM\s+/i.test(line) ? [index] : []);
		if (stageStarts.length > 0) {
			const finalStageStart = stageStarts[stageStarts.length - 1];
			const finalStageUserLines = lines.flatMap((line, index) =>
				index >= finalStageStart && /^\s*USER\s+\S+/i.test(line) ? [index] : [],
			);
			const effectiveUserLine = finalStageUserLines.length
				? finalStageUserLines[finalStageUserLines.length - 1]
				: undefined;
			const effectiveUser = effectiveUserLine === undefined
				? undefined
				: /^\s*USER\s+(\S+)/i.exec(lines[effectiveUserLine])?.[1];
			const userName = effectiveUser?.split(':', 1)[0]?.toLowerCase();
			const runsAsRoot = userName === 'root' || userName === '0';
			const selectsNonRoot = Boolean(effectiveUser) && !runsAsRoot;
			if (runsAsRoot && effectiveUserLine !== undefined) {
				addStructuralFinding('docker-root-user', 'Final Docker build stage explicitly runs as root', 'Docker', 'CWE-250', 'WARNING', effectiveUserLine, 'Select a dedicated non-root USER in the final stage. UID 0 and root remain privileged regardless of the group ID.');
			}
			if (!selectsNonRoot) {
				addStructuralFinding('docker-final-stage-no-nonroot-user', 'Final Docker build stage does not select a non-root user', 'Docker', 'CWE-250', 'WARNING', finalStageStart, 'Set a dedicated non-root USER in the final stage after creating the application user.');
			}
		}
	}

	// Terraform ingress blocks are inspected as balanced blocks so multi-line CIDR lists are not missed.
	if (/\.(?:tf|tfvars)$/i.test(normalizedPath)) {
		const lines = source.split(/\r?\n/);
		for (let index = 0; index < lines.length; index++) {
			if (!/^\s*ingress\s*\{/i.test(lines[index])) { continue; }
			let depth = 0;
			let body = '';
			let endLine = index;
			for (let cursor = index; cursor < lines.length; cursor++) {
				body += lines[cursor] + '\n';
				for (const character of lines[cursor]) {
					if (character === '{') { depth++; }
					if (character === '}') { depth--; }
				}
				endLine = cursor;
				if (depth <= 0) { break; }
			}
			if (/(?:0\.0\.0\.0\/0|::\/0)/.test(body)) {
				addStructuralFinding('terraform-ingress-world-open-block', 'Terraform ingress block allows traffic from the entire internet', 'Terraform', 'CWE-668', 'ERROR', index, 'Restrict ingress CIDRs and expose only explicitly required ports to trusted networks.');
			}
			index = Math.max(index, endLine);
		}
	}

	// Preserve original line offsets across Kubernetes YAML multi-document streams.
	if (/\.(?:ya?ml)$/i.test(normalizedPath) && !/(?:^|\/)\.github\/workflows\//i.test(normalizedPath)) {
		const allLines = source.split(/\r?\n/);
		let documentStart = 0;
		for (let index = 0; index <= allLines.length; index++) {
			const isBoundary = index === allLines.length || /^---\s*$/.test(allLines[index] ?? '');
			if (!isBoundary) { continue; }
			const lines = allLines.slice(documentStart, index);
			const document = lines.join('\n');
			const isWorkload = /^\s*kind:\s*(?:Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob)\s*$/m.test(document);
			if (isWorkload && /^\s*containers:\s*$/m.test(document) && !/^\s*runAsNonRoot:\s*true\s*$/m.test(document)) {
				const localLine = lines.findIndex((line) => /^\s*containers:\s*$/.test(line));
				addStructuralFinding('kubernetes-missing-run-as-non-root', 'Kubernetes workload does not declare runAsNonRoot: true', 'Kubernetes', 'CWE-250', 'WARNING', documentStart + Math.max(0, localLine), 'Set runAsNonRoot: true in pod or container securityContext and verify the image supports a non-root UID.');
			}
			if (isWorkload && /^\s*containers:\s*$/m.test(document) && !/^\s*readOnlyRootFilesystem:\s*true\s*$/m.test(document)) {
				const localLine = lines.findIndex((line) => /^\s*containers:\s*$/.test(line));
				addStructuralFinding('kubernetes-missing-readonly-rootfs', 'Kubernetes workload does not enable a read-only root filesystem', 'Kubernetes', 'CWE-732', 'INFO', documentStart + Math.max(0, localLine), 'Enable readOnlyRootFilesystem where the workload can operate with writable data mounted explicitly.');
			}
			documentStart = index + 1;
		}
	}

	// Third-party GitHub Actions are safer when referenced by an immutable full commit SHA.
	if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(normalizedPath)) {
		const lines = source.split(/\r?\n/);
		for (let index = 0; index < lines.length; index++) {
			const match = lines[index].match(/^\s*(?:-\s*)?uses:\s*([^\s#]+)\s*$/i);
			if (!match || match[1].startsWith('./') || match[1].startsWith('docker://')) { continue; }
			const reference = match[1].split('@').pop() ?? '';
			if (!/^[a-f0-9]{40}$/i.test(reference)) {
				addStructuralFinding('github-actions-unpinned-action', 'GitHub Actions dependency is not pinned to a full commit SHA', 'GitHub Actions', 'CWE-829', 'WARNING', index, 'Pin third-party actions to a verified full commit SHA and use Dependabot or reviewed updates to maintain them.');
			}
		}
	}

	return findings;
}

export function isInfrastructureFile(filePath: string): boolean {
	const normalized = filePath.replace(/\\/g, '/');
	return RULES.some((rule) => rule.file.test(normalized)) || path.basename(normalized).toLowerCase() === 'dockerfile';
}
