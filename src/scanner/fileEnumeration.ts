/** Bounded VS Code workspace enumeration helpers. A sentinel makes truncation observable. */
export function searchLimitWithSentinel(maxFiles: number): number {
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles >= Number.MAX_SAFE_INTEGER) {
    throw new Error('BATATS file limit must be a positive safe integer.');
  }
  return maxFiles + 1;
}

export function assertCompleteFileEnumeration<T>(files: T[], maxFiles: number, scope: string): T[] {
  if (files.length > maxFiles) {
    throw new Error(
      'BATATS could not complete the ' + scope + ' scan: at least ' + files.length
      + ' files were found, exceeding the configured limit of ' + maxFiles
      + '. Narrow the workspace or raise batats.securityPacks.maxFiles. No partial results were committed.',
    );
  }
  return files;
}
