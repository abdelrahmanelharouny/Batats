import { createHash } from 'crypto';

export interface DependencyManifestContent {
	path: string;
	content: Uint8Array;
}

/** Creates a deterministic, local-only fingerprint of the exact manifest set used for an OSV review. */
export function fingerprintDependencyManifestSnapshot(
	manifests: readonly DependencyManifestContent[],
): string {
	const hash = createHash('sha256');
	hash.update('batats-dependency-manifest-snapshot-v1\0', 'utf8');
	const ordered = [...manifests].sort((left, right) => left.path.localeCompare(right.path));
	for (const manifest of ordered) {
		hash.update(manifest.path.replace(/\\/g, '/'), 'utf8');
		hash.update('\0', 'utf8');
		hash.update(manifest.content);
		hash.update('\0', 'utf8');
	}
	return hash.digest('hex');
}

/** A missing baseline is never considered current, including an empty-manifest workspace. */
export function isDependencyManifestSnapshotCurrent(expected: string | undefined, actual: string): boolean {
	return typeof expected === 'string' && /^[a-f0-9]{64}$/.test(expected) && expected === actual;
}
