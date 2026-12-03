/**
 * Best-effort redaction for common secrets before source context leaves the workspace.
 * This is not a complete secret scanner; BATATS still requires per-request consent.
 */
export function redactSourceSecrets(source: string): string {
  const keyValuePattern = /((?:api[_-]?key|client[_-]?secret|password|passwd|secret|secret[_-]?key|private[_-]?key|access[_-]?(?:token|key)|refresh[_-]?token|auth[_-]?token|jwt)\s*[:=]\s*)(['"])[^'"\r\n]{4,}\2/gi;
  const jsonPattern = /(["'](?:api[_-]?key|client[_-]?secret|password|passwd|secret|secret[_-]?key|private[_-]?key|access[_-]?(?:token|key)|refresh[_-]?token|auth[_-]?token|jwt)["']\s*:\s*)(['"])[^'"\r\n]{4,}\2/gi;
  let result = source.replace(keyValuePattern, '$1$2[REDACTED]$2');
  result = result.replace(jsonPattern, '$1$2[REDACTED]$2');
  result = result.replace(/\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*/gi, 'Bearer [REDACTED]');
  result = result.replace(/\b(?:gsk_[A-Za-z0-9._-]{8,}|sk-or-v1-[A-Za-z0-9._-]{8,}|gh[pousr]_[A-Za-z0-9]{20,})\b/g, '[REDACTED]');
  result = result.replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED]');
  result = result.replace(/\bAIza[0-9A-Za-z_-]{30,}\b/g, '[REDACTED]');
  result = result.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED]');
  result = result.replace(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g, '[REDACTED]');
  result = result.replace(/(https?:\/\/)[^\s/@:]+:[^\s/@]+@/gi, '$1[REDACTED]@');
  return result;
}

export function containsLikelySecret(source: string): boolean {
  return redactSourceSecrets(source) !== source;
}
