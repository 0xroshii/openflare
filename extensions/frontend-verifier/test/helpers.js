// Builders for synthetic IPFS data (dag-pb/UnixFS blocks, CAR files) and a fake network.
import { createHash } from 'node:crypto';
import { CODEC, HASH, cidToString, cidV1Bytes } from '../src/cid.js';
import { concatBytes, encodeVarint, toHex } from '../src/util.js';
import { namehash, ENS_REGISTRY } from '../src/ens.js';

const enc = new TextEncoder();
export const bytes = (s) => (typeof s === 'string' ? enc.encode(s) : s);

function pbBytes(field, value) {
  return concatBytes([encodeVarint(field * 8 + 2), encodeVarint(value.length), value]);
}
function pbVarint(field, n) {
  return concatBytes([encodeVarint(field * 8), encodeVarint(n)]);
}

export function makeCid(codec, block) {
  return { version: 1, codec, hashCode: HASH.SHA2_256, digest: new Uint8Array(createHash('sha256').update(block).digest()) };
}

function unixfs(type, data, filesize) {
  const parts = [pbVarint(1, type)];
  if (data) parts.push(pbBytes(2, data));
  if (filesize !== undefined) parts.push(pbVarint(3, filesize));
  return concatBytes(parts);
}

function pbNode(links, data) {
  const parts = links.map((l) =>
    pbBytes(2, concatBytes([pbBytes(1, cidV1Bytes(l.cid)), pbBytes(2, bytes(l.name || '')), pbVarint(3, l.tsize || 0)])),
  );
  parts.push(pbBytes(1, data));
  return concatBytes(parts);
}

/** In-memory block store that can build UnixFS DAGs. */
export class Dag {
  constructor() {
    this.blocks = new Map();
  }
  put(codec, block) {
    const cid = makeCid(codec, block);
    this.blocks.set(cidToString(cid), { cid, block });
    return cid;
  }
  /** A file; chunked into raw leaves under a dag-pb parent when chunkSize is given. */
  file(content, chunkSize) {
    const data = bytes(content);
    if (!chunkSize || data.length <= chunkSize) return this.put(CODEC.RAW, data);
    const links = [];
    for (let i = 0; i < data.length; i += chunkSize) {
      const leaf = data.slice(i, i + chunkSize);
      links.push({ cid: this.put(CODEC.RAW, leaf), tsize: leaf.length });
    }
    return this.put(CODEC.DAG_PB, pbNode(links, unixfs(2, null, data.length)));
  }
  /** entries: { name: cid } */
  dir(entries) {
    const links = Object.entries(entries)
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([name, cid]) => ({ name, cid }));
    return this.put(CODEC.DAG_PB, pbNode(links, unixfs(1)));
  }
  hamtDir() {
    return this.put(CODEC.DAG_PB, pbNode([], unixfs(5)));
  }
  /** CARv1 containing the given CIDs (all blocks by default). */
  car(root, only) {
    const header = concatBytes([
      Uint8Array.from([0xa2, 0x65]), bytes('roots'), Uint8Array.from([0x81, 0xd8, 0x2a, 0x58, 0x25, 0x00]),
      cidV1Bytes(root), Uint8Array.from([0x67]), bytes('version'), Uint8Array.from([0x01]),
    ]);
    const sections = [encodeVarint(header.length), header];
    for (const { cid, block } of this.blocks.values()) {
      if (only && !only.has(cidToString(cid))) continue;
      const cb = cidV1Bytes(cid);
      sections.push(encodeVarint(cb.length + block.length), cb, block);
    }
    return concatBytes(sections);
  }
}

export function sha256HexOf(content) {
  return createHash('sha256').update(bytes(content)).digest('hex');
}

/** ABI-encode `bytes` as an eth_call return value. */
function abiBytes(b) {
  const word = (n) => n.toString(16).padStart(64, '0');
  const padded = toHex(b).padEnd(Math.ceil(b.length / 32) * 64, '0');
  return '0x' + word(32) + word(b.length) + padded;
}

/**
 * Fake fetch serving: ENS lookups for `names` ({ 'x.eth': rootCid }) from RPC URLs,
 * and CARs for any path under the DAG from gateway URLs.
 * opts.rpcOverride(url) may return a different contenthash CID to simulate a lying RPC.
 */
export function fakeNetwork(dag, names, opts = {}) {
  const resolver = '0x' + '11'.repeat(20);
  const calls = { rpc: 0, gateway: 0 };
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (init.method === 'POST') {
      calls.rpc++;
      if (opts.rpcDown?.(url)) throw new Error('connection refused');
      const { params } = JSON.parse(init.body);
      const { to, data } = params[0];
      const node = data.slice(10);
      const name = Object.keys(names).find((n) => toHex(namehash(n)) === node);
      let result;
      if (to === ENS_REGISTRY) {
        result = '0x' + (name ? resolver.slice(2).padStart(64, '0') : '0'.repeat(64));
      } else {
        const root = opts.rpcOverride?.(url) || names[name];
        const ch = concatBytes([Uint8Array.from([0xe3, 0x01]), cidV1Bytes(root)]);
        result = abiBytes(ch);
      }
      return Response.json({ jsonrpc: '2.0', id: 1, result });
    }
    calls.gateway++;
    if (opts.gatewayDown?.(url)) throw new Error('fetch failed');
    const rootStr = u.pathname.match(/^\/ipfs\/([^/]+)/)[1];
    // A superset of what a real gateway sends (path blocks + target subtree) is fine:
    // the verifier only follows links from the root.
    const entry = dag.blocks.get(rootStr);
    if (!entry) return new Response('not found', { status: 404 });
    let car = dag.car(entry.cid);
    if (opts.tamper?.(url)) {
      car = car.slice();
      car[car.length - 1] ^= 0xff;
    }
    return new Response(car, { status: 200, headers: { 'content-type': 'application/vnd.ipld.car' } });
  };
  return { fetchImpl, calls };
}

export const TEST_CONFIG = {
  sites: {},
  rpcs: ['https://rpc-a.test', 'https://rpc-b.test', 'https://rpc-c.test'],
  quorum: 2,
  gateways: ['https://gw-a.test', 'https://gw-b.test'],
  ensCacheSeconds: 60,
};
