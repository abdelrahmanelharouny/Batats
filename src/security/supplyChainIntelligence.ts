export interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
  requiredAction?: string;
  notes?: string;
  cwes?: string[];
}

export interface KevCatalog {
  catalogVersion?: string;
  dateReleased?: string;
  vulnerabilities: KevEntry[];
}

export interface EpssScore {
  cve: string;
  epss: number;
  percentile: number;
  date: string;
}

export type IntelligenceSourceStatus = 'available' | 'partial' | 'unavailable';

export interface SupplyChainIntelligence {
  generatedAt: string;
  kevStatus: IntelligenceSourceStatus;
  epssStatus: IntelligenceSourceStatus;
  kevCatalogVersion?: string;
  kevDateReleased?: string;
  kev: Record<string, KevEntry>;
  epss: Record<string, EpssScore>;
  errors: string[];
  requestedCves: number;
  enrichedCves: number;
  truncatedCves: number;
}

export interface IntelligenceCache {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
}

export interface IntelligenceOptions {
  fetcher?: typeof fetch;
  signal?: AbortSignal;
  kevUrl?: string;
  epssUrl?: string;
  requestTimeoutMs?: number;
  maxCves?: number;
  cache?: IntelligenceCache;
  cacheTtlMs?: number;
  now?: () => number;
}

interface EpssPayload {
  status?: unknown;
  data?: unknown;
}

interface CacheEnvelope<T> {
  cachedAt: number;
  value: T;
}

const DEFAULT_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const DEFAULT_EPSS_URL = 'https://api.first.org/data/v1/epss';
const MAX_RESPONSE_BYTES = 12 * 1024 * 1024;
const MAX_EPSS_BATCH = 50;
const CVE_PATTERN = /\bCVE-\d{4}-\d{4,}\b/gi;
const KEV_CACHE_KEY = 'batats.sca.intelligence.kev.v1';

function normalizedCve(value: string): string | undefined {
  const candidate = value.trim().toUpperCase();
  return /^CVE-\d{4}-\d{4,}$/.test(candidate) ? candidate : undefined;
}

export function extractCveIds(values: readonly string[]): string[] {
  const found = new Set<string>();
  for (const value of values) {
    for (const match of value.matchAll(CVE_PATTERN)) {
      const cve = normalizedCve(match[0]);
      if (cve) { found.add(cve); }
    }
  }
  return [...found].sort();
}

function isDate(value: unknown): value is string {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}$/.test(value)
    && !Number.isNaN(Date.parse(value + 'T00:00:00Z'));
}

export function parseKevCatalog(value: unknown): KevCatalog {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('CISA KEV response is not a JSON object.');
  }
  const raw = value as Record<string, unknown>;
  if (!Array.isArray(raw.vulnerabilities)) {
    throw new Error('CISA KEV response does not contain a vulnerabilities array.');
  }
  const vulnerabilities: KevEntry[] = [];
  for (const candidate of raw.vulnerabilities) {
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) { continue; }
    const item = candidate as Record<string, unknown>;
    const cveID = typeof item.cveID === 'string' ? normalizedCve(item.cveID) : undefined;
    if (!cveID) { continue; }
    const entry: KevEntry = { cveID };
    for (const key of ['vendorProject', 'product', 'vulnerabilityName', 'dateAdded', 'dueDate',
      'knownRansomwareCampaignUse', 'requiredAction', 'notes'] as const) {
      if (typeof item[key] === 'string') { entry[key] = item[key] as never; }
    }
    if (Array.isArray(item.cwes)) {
      entry.cwes = item.cwes.filter((part): part is string => typeof part === 'string').slice(0, 30);
    }
    vulnerabilities.push(entry);
  }
  return {
    ...(typeof raw.catalogVersion === 'string' ? { catalogVersion: raw.catalogVersion } : {}),
    ...(isDate(raw.dateReleased) ? { dateReleased: raw.dateReleased } : {}),
    vulnerabilities,
  };
}

function isValidEpssScore(value: unknown, expectedCve?: string): value is EpssScore {
  if (!value || typeof value !== 'object' || Array.isArray(value)) { return false; }
  const item = value as Record<string, unknown>;
  return typeof item.cve === 'string'
    && normalizedCve(item.cve) === item.cve
    && (!expectedCve || item.cve === expectedCve)
    && typeof item.epss === 'number' && Number.isFinite(item.epss) && item.epss >= 0 && item.epss <= 1
    && typeof item.percentile === 'number' && Number.isFinite(item.percentile) && item.percentile >= 0 && item.percentile <= 1
    && isDate(item.date);
}

export function parseEpssResponse(value: unknown): EpssScore[] {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('FIRST EPSS response is not a JSON object.');
  }
  const raw = value as EpssPayload;
  if (raw.status !== 'OK' || !Array.isArray(raw.data)) {
    throw new Error('FIRST EPSS response did not report a successful data result.');
  }
  const scores: EpssScore[] = [];
  for (const candidate of raw.data) {
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) { continue; }
    const item = candidate as Record<string, unknown>;
    const cve = typeof item.cve === 'string' ? normalizedCve(item.cve) : undefined;
    const epss = typeof item.epss === 'string' || typeof item.epss === 'number' ? Number(item.epss) : Number.NaN;
    const percentile = typeof item.percentile === 'string' || typeof item.percentile === 'number' ? Number(item.percentile) : Number.NaN;
    if (!cve || !Number.isFinite(epss) || epss < 0 || epss > 1
      || !Number.isFinite(percentile) || percentile < 0 || percentile > 1 || !isDate(item.date)) { continue; }
    scores.push({ cve, epss, percentile, date: item.date });
  }
  return scores;
}

async function fetchJson(
  fetcher: typeof fetch,
  url: string,
  parentSignal: AbortSignal | undefined,
  timeoutMs: number,
): Promise<unknown> {
  const controller = new AbortController();
  let timedOut = false;
  const abortFromParent = () => controller.abort();
  if (parentSignal?.aborted) { controller.abort(); }
  else { parentSignal?.addEventListener('abort', abortFromParent, { once: true }); }
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
  try {
    const response = await fetcher(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!response.ok) { throw new Error('HTTP ' + response.status); }
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_RESPONSE_BYTES) {
      throw new Error('Response exceeded the ' + MAX_RESPONSE_BYTES + ' byte safety limit.');
    }
    try { return JSON.parse(text) as unknown; }
    catch { throw new Error('The source returned invalid JSON.'); }
  } catch (error) {
    if (timedOut) { throw new Error('Request timed out after ' + timeoutMs + ' ms.'); }
    if (parentSignal?.aborted) { throw new Error('Request was cancelled.'); }
    throw error;
  } finally {
    clearTimeout(timer);
    parentSignal?.removeEventListener('abort', abortFromParent);
  }
}

async function readCache<T>(cache: IntelligenceCache | undefined, key: string, ttl: number, now: number): Promise<T | undefined> {
  if (!cache) { return undefined; }
  try {
    const raw = await cache.get(key);
    if (!raw || typeof raw !== 'object') { return undefined; }
    const envelope = raw as CacheEnvelope<T>;
    if (!Number.isFinite(envelope.cachedAt) || now - envelope.cachedAt < 0 || now - envelope.cachedAt > ttl) { return undefined; }
    return envelope.value;
  } catch { return undefined; }
}

async function writeCache<T>(cache: IntelligenceCache | undefined, key: string, value: T, now: number): Promise<void> {
  try { await cache?.set(key, { cachedAt: now, value }); } catch { /* Cache failure must not fail enrichment. */ }
}

/**
 * Downloads the public CISA KEV catalog and queries FIRST EPSS using CVE identifiers only.
 * No per-project identifiers are sent to CISA; source code, package coordinates, manifest contents,
 * workspace paths and credentials are never included in either request.
 * Each source can fail independently; an unavailable source is marked unknown, not "not listed".
 */
export async function enrichSupplyChainIntelligence(
  values: readonly string[],
  options: IntelligenceOptions = {},
): Promise<SupplyChainIntelligence> {
  const cves = extractCveIds(values);
  const limitRaw = options.maxCves ?? 500;
  const maxCves = Math.max(1, Math.min(5000, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : 500));
  const selected = cves.slice(0, maxCves);
  const timeoutRaw = options.requestTimeoutMs ?? 12000;
  const timeoutMs = Math.max(1000, Math.min(30000, Number.isFinite(timeoutRaw) ? Math.floor(timeoutRaw) : 12000));
  const cacheTtlMs = Math.max(60_000, Math.min(7 * 24 * 60 * 60 * 1000, options.cacheTtlMs ?? 12 * 60 * 60 * 1000));
  const now = (options.now ?? Date.now)();
  const fetcher = options.fetcher ?? fetch;
  const result: SupplyChainIntelligence = {
    generatedAt: new Date(now).toISOString(),
    kevStatus: selected.length ? 'unavailable' : 'available',
    epssStatus: selected.length ? 'unavailable' : 'available',
    kev: {},
    epss: {},
    errors: [],
    requestedCves: cves.length,
    enrichedCves: 0,
    truncatedCves: Math.max(0, cves.length - selected.length),
  };
  if (options.signal?.aborted) { throw new Error('Supply-chain intelligence enrichment was cancelled.'); }
  if (selected.length === 0) { return result; }

  const kevPromise = (async () => {
    const cachedCatalog = await readCache<unknown>(options.cache, KEV_CACHE_KEY, cacheTtlMs, now);
    let catalog: KevCatalog | undefined;
    if (cachedCatalog !== undefined) {
      try { catalog = parseKevCatalog(cachedCatalog); } catch { catalog = undefined; }
    }
    if (!catalog) {
      catalog = parseKevCatalog(await fetchJson(fetcher, options.kevUrl ?? DEFAULT_KEV_URL, options.signal, timeoutMs));
      await writeCache(options.cache, KEV_CACHE_KEY, catalog, now);
    }
    const requested = new Set(selected);
    for (const entry of catalog.vulnerabilities) { if (requested.has(entry.cveID)) { result.kev[entry.cveID] = entry; } }
    result.kevCatalogVersion = catalog.catalogVersion;
    result.kevDateReleased = catalog.dateReleased;
  })();

  const epssPromise = (async () => {
    let successful = 0;
    for (let offset = 0; offset < selected.length; offset += MAX_EPSS_BATCH) {
      if (options.signal?.aborted) { throw new Error('Request was cancelled.'); }
      const batch = selected.slice(offset, offset + MAX_EPSS_BATCH);
      const cached = await Promise.all(batch.map(async (cve) => {
        const value = await readCache<unknown>(options.cache, 'batats.sca.intelligence.epss.' + cve, cacheTtlMs, now);
        return isValidEpssScore(value, cve) ? value : undefined;
      }));
      for (const entry of cached) { if (entry) { result.epss[entry.cve] = entry; } }
      successful += cached.filter(Boolean).length;
      const missing = batch.filter((cve, index) => !cached[index]);
      if (missing.length === 0) { continue; }
      const baseUrl = options.epssUrl ?? DEFAULT_EPSS_URL;
      const separator = baseUrl.includes('?') ? '&' : '?';
      const url = baseUrl + separator + 'cve=' + encodeURIComponent(missing.join(','));
      try {
        const scores = parseEpssResponse(await fetchJson(fetcher, url, options.signal, timeoutMs));
        const requested = new Set(missing);
        const acceptedScores = scores.filter((score) => requested.has(score.cve));
        for (const score of acceptedScores) {
          result.epss[score.cve] = score;
          await writeCache(options.cache, 'batats.sca.intelligence.epss.' + score.cve, score, now);
        }
        // Count only unique requested identifiers for which FIRST returned a validated score.
        successful += new Set(acceptedScores.map((score) => score.cve)).size;
      } catch (error) {
        result.errors.push('FIRST EPSS batch ' + (Math.floor(offset / MAX_EPSS_BATCH) + 1) + ': ' + (error instanceof Error ? error.message : String(error)));
      }
    }
    result.epssStatus = successful === selected.length ? 'available' : successful > 0 ? 'partial' : 'unavailable';
  })();

  const [kevOutcome] = await Promise.allSettled([kevPromise, epssPromise]);
  if (kevOutcome.status === 'fulfilled') { result.kevStatus = 'available'; }
  else {
    result.kevStatus = 'unavailable';
    result.errors.push('CISA KEV: ' + (kevOutcome.reason instanceof Error ? kevOutcome.reason.message : String(kevOutcome.reason)));
  }
  if (options.signal?.aborted) { throw new Error('Supply-chain intelligence enrichment was cancelled.'); }
  if (result.truncatedCves > 0) {
    if (result.kevStatus === 'available') { result.kevStatus = 'partial'; }
    if (result.epssStatus === 'available') { result.epssStatus = 'partial'; }
    result.errors.push('The configured CVE limit was reached; ' + result.truncatedCves + ' identifier(s) were not enriched.');
  }
  result.enrichedCves = new Set([...Object.keys(result.kev), ...Object.keys(result.epss)]).size;
  return result;
}
