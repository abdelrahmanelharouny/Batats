export type SecurityPackId = 'secrets' | 'sca' | 'infrastructure' | 'javascript' | 'java' | 'go';

export interface SecurityPackDefinition {
	id: SecurityPackId;
	name: string;
	version: string;
	description: string;
	kind: 'local-patterns' | 'dependency-intelligence' | 'semgrep';
	technologies: readonly string[];
	enabledSetting: string;
	requiresNetwork: boolean;
	rulesPath?: string;
}

export const SECURITY_PACKS: readonly SecurityPackDefinition[] = [
	{
		id: 'secrets', name: 'Secret Detection', version: '1.0.0',
		description: 'Detects common API keys, tokens, credentials and private-key blocks locally with value masking.',
		kind: 'local-patterns', technologies: ['Python', 'JavaScript', 'TypeScript', 'JSON', 'YAML', 'TOML', 'Environment', 'Configuration'],
		enabledSetting: 'secrets', requiresNetwork: false,
	},
	{
		id: 'sca', name: 'Software Composition Analysis', version: '1.0.0',
		description: 'Checks exact dependency versions across Python, npm, Maven/Gradle, Go and Cargo manifests; local SBOM and license review are offline.',
		kind: 'dependency-intelligence', technologies: ['PyPI', 'npm', 'Maven', 'Go', 'crates.io'], enabledSetting: 'sca', requiresNetwork: true,
	},
	{
		id: 'infrastructure', name: 'Infrastructure Security', version: '1.0.0',
		description: 'Checks Dockerfiles, Terraform, Kubernetes manifests and GitHub Actions workflows for risky configuration patterns.',
		kind: 'local-patterns', technologies: ['Docker', 'Terraform', 'Kubernetes', 'GitHub Actions'],
		enabledSetting: 'infrastructure', requiresNetwork: false,
	},
	{
		id: 'javascript', name: 'JavaScript / TypeScript Security', version: '1.0.0',
		description: 'Runs a separate Semgrep rule pack for common JavaScript and TypeScript security mistakes.',
		kind: 'semgrep', technologies: ['JavaScript', 'TypeScript'], enabledSetting: 'javascript',
		requiresNetwork: false, rulesPath: 'rules/javascript-security.yml',
	},
	{
		id: 'java', name: 'Java Security', version: '1.0.0',
		description: 'Runs dedicated Semgrep rules for common Java application security weaknesses.',
		kind: 'semgrep', technologies: ['Java'], enabledSetting: 'java',
		requiresNetwork: false, rulesPath: 'rules/java-security.yml',
	},
	{
		id: 'go', name: 'Go Security', version: '1.0.0',
		description: 'Runs dedicated Semgrep rules for common Go application security weaknesses.',
		kind: 'semgrep', technologies: ['Go'], enabledSetting: 'go',
		requiresNetwork: false, rulesPath: 'rules/go-security.yml',
	},
] as const;

export const PLANNED_LANGUAGE_PACKS = [] as const;

export function isSecurityPackEnabled(
	pack: SecurityPackDefinition,
	getBoolean: (key: string, defaultValue: boolean) => boolean,
): boolean {
	return getBoolean('batats.securityPacks.' + pack.enabledSetting + '.enabled', true);
}

export function getSecurityPack(id: SecurityPackId): SecurityPackDefinition {
	const pack = SECURITY_PACKS.find((item) => item.id === id);
	if (!pack) { throw new Error('Unknown BATATS security pack: ' + id); }
	return pack;
}
