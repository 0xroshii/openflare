#!/usr/bin/env node
// Command-line check, usable as a watcher bot (e.g. from cron or CI):
//
//   node scripts/check-site.mjs https://vitalik.eth.limo/
//   node scripts/check-site.mjs https://app.example.org/ example.eth
//
// Fetches the page and the same-origin scripts/styles it references, then compares them
// with the IPFS build the ENS name points to. Exit code: 0 verified/warning,
// 1 mismatch, 2 unverifiable. Unlike the extension it only sees statically referenced
// files, not chunks loaded later by JavaScript.

import { Verifier } from '../src/verify.js';
import { DEFAULT_CONFIG, ensNameForHost } from '../src/config.js';
import { sha256Hex } from '../src/util.js';

const [pageArg, ensArg, ...flags] = process.argv.slice(2);
if (!pageArg) {
  console.error('usage: check-site.mjs <page-url> [ens-name] [--json]');
  process.exit(2);
}
const page = new URL(pageArg);
const ensName = ensArg && !ensArg.startsWith('--') ? ensArg : ensNameForHost(page.hostname, DEFAULT_CONFIG);
if (!ensName) {
  console.error(`No ENS name for ${page.hostname}; pass one as the second argument.`);
  process.exit(2);
}

async function hashOf(url) {
  try {
    const res = await fetch(url);
    if (!res.ok) return { error: `HTTP ${res.status}` };
    const body = new Uint8Array(await res.arrayBuffer());
    return { sha256: await sha256Hex(body), body };
  } catch (e) {
    return { error: e.message };
  }
}

const doc = await hashOf(page.href);
const resources = [{ url: page.href, path: page.pathname, kind: 'document', sha256: doc.sha256, error: doc.error }];
if (doc.body) {
  const html = new TextDecoder().decode(doc.body);
  const seen = new Set();
  const refs = [
    ...[...html.matchAll(/<script[^>]*\bsrc=["']?([^"'\s>]+)/gi)].map((m) => [m[1], 'script']),
    ...[...html.matchAll(/<link[^>]*\bhref=["']?([^"'\s>]+)[^>]*>/gi)]
      .filter((m) => /rel=["']?(stylesheet|modulepreload)/i.test(m[0]))
      .map((m) => [m[1], /modulepreload/i.test(m[0]) ? 'script' : 'style']),
  ];
  for (const [ref, kind] of refs) {
    const u = new URL(ref, page);
    u.hash = '';
    if (seen.has(u.href)) continue;
    seen.add(u.href);
    if (u.origin !== page.origin) {
      resources.push({ url: u.href, path: u.pathname, kind, external: true });
      continue;
    }
    const h = await hashOf(u.href);
    resources.push({ url: u.href, path: u.pathname, kind, sha256: h.sha256, error: h.error });
  }
}

const report = await new Verifier().verifyPage(
  { pageUrl: page.origin + page.pathname, pageKey: page.href, ensName, resources },
  DEFAULT_CONFIG,
);

if (flags.includes('--json') || ensArg === '--json') {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`${report.status.toUpperCase()}  ${page.href}  ->  ${ensName}  ${report.cid || ''}`);
  if (report.error) console.log(`  ${report.error}`);
  for (const r of report.resources) {
    console.log(`  ${r.status.padEnd(13)} ${r.external ? r.url : r.path}${r.detail ? `  (${r.detail})` : ''}`);
  }
}
process.exit({ verified: 0, warning: 0, mismatch: 1 }[report.status] ?? 2);
