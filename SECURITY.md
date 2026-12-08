# Security Policy

## Supported versions

Security fixes are prioritized for the latest published BATATS release. Upgrade to the latest release before reporting an issue.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in a public issue.

Use GitHub's private vulnerability reporting feature for this repository when it is enabled. Include:
- A concise impact summary and affected BATATS version.
- Reproduction steps or a minimal proof of concept.
- The affected component or repository path.
- Any suggested mitigation.

Do not include real credentials, customer data or secrets in a report. Use synthetic values.

## Response and disclosure

The maintainers will acknowledge and triage reports as promptly as practical, then coordinate remediation and disclosure with the reporter. No fixed response-time or remediation-time guarantee is implied.

## Product boundary

BATATS is a bounded defensive coding assistant. A clean scan is not proof that code, dependencies, infrastructure or secrets are secure. Please report vulnerabilities in BATATS itself separately from findings that BATATS produces while scanning another project.
