// Compares what a site actually served against the build its ENS name points to.
// Pure logic: no extension APIs, so it runs (and is tested) under Node too.

import { resolveContenthash } from './ens.js';
import { fetchVerifiedFile } from './ipfs.js';
import { cidToString } from './cid.js';
import { VerifierError, sha256Hex } from './util.js';

/** Resource statuses, worst first. */
export const DANGER = new Set(['mismatch', 'not-in-build']);
export const UNKNOWN = new Set(['unverifiable', 'unsupported']);

/**
 * Which files in the build may legitimately back a served URL path.
 * Documents get clean-URL and single-page-app fallbacks; scripts and styles must match exactly.
 */
export function candidatePaths(pathname, kind) {
  const p = pathname && pathname.startsWith('/') ? pathname : '/' + (pathname || '');
  if (kind !== 'document') return [p];
  const list = p.endsWith('/') ? [p + 'index.html'] : [p, p + '.html', p + '/index.html'];
  if (!list.includes('/index.html')) list.push('/index.html');
  return list;
}

/** Overall status for a set of resource results. */
export function summarize(resources) {
  if (resources.some((r) => DANGER.has(r.status))) return 'mismatch';
  if (resources.some((r) => UNKNOWN.has(r.status))) return 'unverifiable';
  if (resources.some((r) => r.status === 'external')) return 'warning';
  return resources.length ? 'verified' : 'unverifiable';
}

/** Merge a later batch (lazy-loaded chunks) into an existing report for the same page. */
export function mergeReports(prev, next) {
  if (!prev || prev.cid !== next.cid || prev.pageKey !== next.pageKey) return next;
  const byUrl = new Map(prev.resources.map((r) => [r.url, r]));
  for (const r of next.resources) byUrl.set(r.url, r);
  const resources = [...byUrl.values()];
  return { ...next, resources, status: next.error ? next.status : summarize(resources) };
}

async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx]);
    }
  });
  await Promise.all(workers);
  return out;
}

export class Verifier {
  constructor({ fetchImpl = (...a) => globalThis.fetch(...a), now = () => Date.now() } = {}) {
    this.fetchImpl = fetchImpl;
    this.now = now;
    this.ensCache = new Map();
    this.fileCache = new Map(); // `${cid}${path}` -> { sha256 } | { notFound: message }
    this.preferredGateway = null;
  }

  async resolve(ensName, config) {
    const hit = this.ensCache.get(ensName);
    if (hit && this.now() - hit.at < config.ensCacheSeconds * 1000) return hit.value;
    const value = await resolveContenthash(ensName, {
      rpcs: config.rpcs,
      quorum: config.quorum,
      fetchImpl: this.fetchImpl,
    });
    this.ensCache.set(ensName, { at: this.now(), value });
    return value;
  }

  async expectedFile(cid, path, config) {
    const key = cidToString(cid) + path;
    const cached = this.fileCache.get(key);
    if (cached) return cached;

    const gateways = [...config.gateways];
    if (this.preferredGateway && gateways.includes(this.preferredGateway)) {
      gateways.splice(gateways.indexOf(this.preferredGateway), 1);
      gateways.unshift(this.preferredGateway);
    }
    let result;
    try {
      const file = await fetchVerifiedFile(cid, path, { gateways, fetchImpl: this.fetchImpl });
      this.preferredGateway = file.gateway;
      result = { sha256: await sha256Hex(file.bytes) };
    } catch (e) {
      if (e instanceof VerifierError && e.code === 'not-found') result = { notFound: e.message };
      else throw e;
    }
    // Content under a CID is immutable, so definitive answers can be cached forever.
    this.fileCache.set(key, result);
    return result;
  }

  async checkResource(cid, res, config) {
    const base = { url: res.url, path: res.path, kind: res.kind, refetched: Boolean(res.refetched) };
    if (res.external) {
      return { ...base, status: 'external', detail: 'loaded from another origin, so it is not part of the ENS build' };
    }
    if (res.error || !res.sha256) {
      return { ...base, status: 'unverifiable', detail: `could not read the served bytes: ${res.error || 'no hash'}` };
    }
    let lastMissing = null;
    for (const candidate of candidatePaths(res.path, res.kind)) {
      let expected;
      try {
        expected = await this.expectedFile(cid, candidate, config);
      } catch (e) {
        const code = e instanceof VerifierError ? e.code : 'unverifiable';
        return { ...base, status: UNKNOWN.has(code) ? code : 'unverifiable', detail: e.message };
      }
      if (expected.notFound) {
        lastMissing = expected.notFound;
        continue;
      }
      if (expected.sha256 === res.sha256) return { ...base, status: 'match', buildPath: candidate };
      return {
        ...base,
        status: 'mismatch',
        buildPath: candidate,
        detail: `served sha256 ${res.sha256.slice(0, 16)}… but the build has ${expected.sha256.slice(0, 16)}…`,
      };
    }
    return { ...base, status: 'not-in-build', detail: lastMissing || 'not part of the published build' };
  }

  /**
   * pageKey identifies one loaded document (batches with the same key are merged).
   * resources: [{ url, path, kind, sha256?, refetched?, error?, external? }]
   * Returns { pageUrl, pageKey, ensName, cid, status, error?, checkedAt, resources }.
   */
  async verifyPage({ pageUrl, pageKey, ensName, resources }, config) {
    const report = { pageUrl, pageKey, ensName, cid: null, checkedAt: this.now(), resources: [] };
    let resolved;
    try {
      resolved = await this.resolve(ensName, config);
    } catch (e) {
      return { ...report, status: 'unverifiable', error: `ENS lookup for ${ensName} failed: ${e.message}` };
    }
    report.cid = cidToString(resolved.cid);
    report.resources = await pool(resources, 4, (r) => this.checkResource(resolved.cid, r, config));
    report.status = summarize(report.resources);
    return report;
  }
}
