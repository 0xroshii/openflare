import test from 'node:test';
import assert from 'node:assert/strict';
import { Dag, fakeNetwork, sha256HexOf, TEST_CONFIG } from './helpers.js';
import { parseVerifiedCar, fetchVerifiedFile } from '../src/ipfs.js';
import { resolvePath, readFile } from '../src/unixfs.js';
import { Verifier, candidatePaths, mergeReports } from '../src/verify.js';
import { cidToString } from '../src/cid.js';

const INDEX = '<!doctype html><script src="/assets/app.js"></script>';
const APP_JS = 'console.log("real app");'.repeat(400); // ~10 KB, chunked below
const STYLE = 'body{color:red}';

function buildSite() {
  const dag = new Dag();
  const assets = dag.dir({ 'app.js': dag.file(APP_JS, 1024), 'style.css': dag.file(STYLE) });
  const root = dag.dir({ 'index.html': dag.file(INDEX), assets, big: dag.hamtDir() });
  return { dag, root };
}

const served = (path, content, kind = 'script') => ({
  url: `https://dapp.example${path}`,
  path,
  kind,
  sha256: sha256HexOf(content),
});

test('CAR parsing verifies every block and rejects tampering', async () => {
  const { dag, root } = buildSite();
  const blocks = await parseVerifiedCar(dag.car(root));
  assert.equal(blocks.size, dag.blocks.size);

  const bad = dag.car(root).slice();
  bad[bad.length - 1] ^= 1;
  await assert.rejects(parseVerifiedCar(bad), /does not match its CID/);
});

test('UnixFS path walk and multi-chunk file reassembly', async () => {
  const { dag, root } = buildSite();
  const blocks = await parseVerifiedCar(dag.car(root));
  const get = (c) => blocks.get(cidToString(c));
  const appCid = resolvePath(get, root, ['assets', 'app.js']);
  assert.equal(new TextDecoder().decode(readFile(get, appCid)), APP_JS);
  assert.throws(() => resolvePath(get, root, ['assets', 'evil.js']), (e) => e.code === 'not-found');
  assert.throws(() => resolvePath(get, root, ['index.html', 'x']), (e) => e.code === 'not-found');
  assert.throws(() => resolvePath(get, root, ['big', 'x']), (e) => e.code === 'unsupported');
  assert.throws(() => readFile(get, root), (e) => e.code === 'not-found');
});

test('a gateway serving corrupted blocks is skipped for the next one', async () => {
  const { dag, root } = buildSite();
  const net = fakeNetwork(dag, {}, { tamper: (u) => u.startsWith('https://gw-a.test') });
  const file = await fetchVerifiedFile(root, '/assets/app.js', { gateways: TEST_CONFIG.gateways, fetchImpl: net.fetchImpl });
  assert.equal(file.gateway, 'https://gw-b.test');
  assert.equal(new TextDecoder().decode(file.bytes), APP_JS);
});

test('candidatePaths: exact for code, clean-URL and SPA fallbacks for documents', () => {
  assert.deepEqual(candidatePaths('/assets/app.js', 'script'), ['/assets/app.js']);
  assert.deepEqual(candidatePaths('/', 'document'), ['/index.html']);
  assert.deepEqual(candidatePaths('/swap', 'document'), ['/swap', '/swap.html', '/swap/index.html', '/index.html']);
});

test('untampered site is verified', async () => {
  const { dag, root } = buildSite();
  const net = fakeNetwork(dag, { 'dapp.eth': root });
  const report = await new Verifier({ fetchImpl: net.fetchImpl }).verifyPage(
    {
      pageUrl: 'https://dapp.example/swap',
      pageKey: 'doc1',
      ensName: 'dapp.eth',
      resources: [served('/swap', INDEX, 'document'), served('/assets/app.js', APP_JS), served('/assets/style.css', STYLE, 'style')],
    },
    TEST_CONFIG,
  );
  assert.equal(report.status, 'verified', JSON.stringify(report.resources));
  assert.equal(report.cid, cidToString(root));
  assert.equal(report.resources[0].buildPath, '/index.html'); // SPA route fell back to index.html
});

test('modified script or injected script is flagged as a mismatch', async () => {
  const { dag, root } = buildSite();
  const net = fakeNetwork(dag, { 'dapp.eth': root });
  const report = await new Verifier({ fetchImpl: net.fetchImpl }).verifyPage(
    {
      pageUrl: 'https://dapp.example/',
      pageKey: 'doc1',
      ensName: 'dapp.eth',
      resources: [
        served('/', INDEX, 'document'),
        served('/assets/app.js', APP_JS + 'drainWallet()'),
        served('/assets/drainer.js', 'drainWallet()'),
      ],
    },
    TEST_CONFIG,
  );
  assert.equal(report.status, 'mismatch');
  const byPath = Object.fromEntries(report.resources.map((r) => [r.path, r.status]));
  assert.deepEqual(byPath, { '/': 'match', '/assets/app.js': 'mismatch', '/assets/drainer.js': 'not-in-build' });
});

test('modified HTML (inline script injection) is flagged', async () => {
  const { dag, root } = buildSite();
  const net = fakeNetwork(dag, { 'dapp.eth': root });
  const report = await new Verifier({ fetchImpl: net.fetchImpl }).verifyPage(
    { pageUrl: 'https://dapp.example/', pageKey: 'd', ensName: 'dapp.eth', resources: [served('/', INDEX + '<script>evil()</script>', 'document')] },
    TEST_CONFIG,
  );
  assert.equal(report.status, 'mismatch');
});

test('cross-origin scripts produce a warning, unreadable bytes are unverifiable', async () => {
  const { dag, root } = buildSite();
  const net = fakeNetwork(dag, { 'dapp.eth': root });
  const v = new Verifier({ fetchImpl: net.fetchImpl });
  const ext = await v.verifyPage(
    {
      pageUrl: 'https://dapp.example/',
      pageKey: 'd',
      ensName: 'dapp.eth',
      resources: [served('/', INDEX, 'document'), { url: 'https://cdn.other/x.js', path: '/x.js', kind: 'script', external: true }],
    },
    TEST_CONFIG,
  );
  assert.equal(ext.status, 'warning');
  const unread = await v.verifyPage(
    { pageUrl: 'https://dapp.example/', pageKey: 'd', ensName: 'dapp.eth', resources: [{ url: 'https://dapp.example/a.js', path: '/a.js', kind: 'script', error: 'HTTP 500' }] },
    TEST_CONFIG,
  );
  assert.equal(unread.status, 'unverifiable');
});

test('RPC disagreement or too few answers is unverifiable, never verified', async () => {
  const { dag, root } = buildSite();
  const other = new Dag().dir({ 'index.html': new Dag().file('evil') });
  const lying = fakeNetwork(dag, { 'dapp.eth': root }, { rpcOverride: (u) => (u.includes('rpc-b') ? other : null) });
  const r1 = await new Verifier({ fetchImpl: lying.fetchImpl }).verifyPage(
    { pageUrl: 'https://dapp.example/', pageKey: 'd', ensName: 'dapp.eth', resources: [served('/', INDEX, 'document')] },
    TEST_CONFIG,
  );
  assert.equal(r1.status, 'unverifiable');
  assert.match(r1.error, /different answers/);

  const down = fakeNetwork(dag, { 'dapp.eth': root }, { rpcDown: (u) => !u.includes('rpc-a') });
  const r2 = await new Verifier({ fetchImpl: down.fetchImpl }).verifyPage(
    { pageUrl: 'https://dapp.example/', pageKey: 'd', ensName: 'dapp.eth', resources: [served('/', INDEX, 'document')] },
    TEST_CONFIG,
  );
  assert.equal(r2.status, 'unverifiable');
  assert.match(r2.error, /only 1 of 3/);
});

test('name without a resolver is unverifiable', async () => {
  const { dag } = buildSite();
  const net = fakeNetwork(dag, {});
  const r = await new Verifier({ fetchImpl: net.fetchImpl }).verifyPage(
    { pageUrl: 'https://x/', pageKey: 'd', ensName: 'nobody.eth', resources: [served('/', INDEX, 'document')] },
    TEST_CONFIG,
  );
  assert.equal(r.status, 'unverifiable');
  assert.match(r.error, /no resolver/);
});

test('results are cached: a second check makes no network calls', async () => {
  const { dag, root } = buildSite();
  const net = fakeNetwork(dag, { 'dapp.eth': root });
  const v = new Verifier({ fetchImpl: net.fetchImpl });
  const page = { pageUrl: 'https://dapp.example/', pageKey: 'd', ensName: 'dapp.eth', resources: [served('/', INDEX, 'document'), served('/assets/app.js', APP_JS)] };
  await v.verifyPage(page, TEST_CONFIG);
  const before = { ...net.calls };
  await v.verifyPage(page, TEST_CONFIG);
  assert.deepEqual(net.calls, before);
});

test('mergeReports accumulates batches for the same document only', () => {
  const a = { pageKey: 'd1', cid: 'c', status: 'verified', resources: [{ url: 'u1', status: 'match' }] };
  const b = { pageKey: 'd1', cid: 'c', status: 'mismatch', resources: [{ url: 'u2', status: 'mismatch' }] };
  const m = mergeReports(a, b);
  assert.equal(m.resources.length, 2);
  assert.equal(m.status, 'mismatch');
  const fresh = mergeReports(m, { ...a, pageKey: 'd2' });
  assert.equal(fresh.resources.length, 1);
});
