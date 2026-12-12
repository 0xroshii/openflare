// ENS contenthash resolution over several independent JSON-RPC endpoints.
//
// Trust model: we require `quorum` endpoints to answer and every answer to agree.
// A single lying RPC therefore causes "unverifiable", never a false "verified".
// The upgrade path is an embedded light client (e.g. Helios) that checks the
// state proof against Ethereum consensus instead of trusting RPC operators.

import { keccak256 } from './keccak.js';
import { decodeCid } from './cid.js';
import { VerifierError, concatBytes, fromHex, readVarint, toHex } from './util.js';

export const ENS_REGISTRY = '0x00000000000c2e074ec69a0dfb2997ba6c7d2e1e';
const SEL_RESOLVER = '0178b8bf'; // resolver(bytes32)
const SEL_CONTENTHASH = 'bc1c58d1'; // contenthash(bytes32)

const NS_IPFS = 0xe3;
const NS_IPNS = 0xe5;
const NS_SWARM = 0xe4;

/**
 * Lower-cases and validates a name. Full ENSIP-15 normalisation (Unicode,
 * emoji) is out of scope for the prototype, so only ASCII LDH labels pass.
 */
export function normalizeName(name) {
  const n = String(name).trim().toLowerCase().replace(/\.$/, '');
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(n)) {
    throw new VerifierError('unsupported', `ENS name "${name}" is not a plain ASCII name`);
  }
  return n;
}

export function namehash(name) {
  let node = new Uint8Array(32);
  if (!name) return node;
  const labels = name.split('.').reverse();
  for (const label of labels) {
    node = keccak256(concatBytes([node, keccak256(new TextEncoder().encode(label))]));
  }
  return node;
}

async function rpcCall(fetchImpl, url, to, data, timeoutMs) {
  let res;
  try {
    res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to, data }, 'latest'] }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw new Error(`${url}: ${e.message}`);
  }
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const json = await res.json();
  if (json.error) throw new Error(`${url}: ${json.error.message || 'RPC error'}`);
  if (typeof json.result !== 'string' || !/^0x[0-9a-fA-F]*$/.test(json.result)) {
    throw new Error(`${url}: malformed result`);
  }
  return json.result.toLowerCase();
}

/** eth_call against every RPC; succeed only if >= quorum answered and all answers agree. */
export async function quorumCall({ rpcs, quorum, fetchImpl, timeoutMs = 8000 }, to, data) {
  const results = await Promise.allSettled(rpcs.map((u) => rpcCall(fetchImpl, u, to, data, timeoutMs)));
  const ok = results.filter((r) => r.status === 'fulfilled').map((r) => r.value);
  const failed = results.filter((r) => r.status === 'rejected').map((r) => r.reason?.message || String(r.reason));
  if (ok.length < quorum) {
    throw new VerifierError(
      'unverifiable',
      `only ${ok.length} of ${rpcs.length} RPC endpoints answered (need ${quorum})` +
        (failed.length ? `: ${failed.join('; ')}` : ''),
    );
  }
  if (new Set(ok).size !== 1) {
    throw new VerifierError('unverifiable', 'RPC endpoints returned different answers; refusing to trust any of them');
  }
  return ok[0];
}

function decodeAbiBytes(hex) {
  const raw = fromHex(hex);
  if (raw.length < 64) return new Uint8Array(0);
  const word = (off) => Number(BigInt('0x' + toHex(raw.slice(off, off + 32))));
  const offset = word(0);
  const len = word(offset);
  if (offset + 32 + len > raw.length) throw new VerifierError('unverifiable', 'malformed contenthash ABI encoding');
  return raw.slice(offset + 32, offset + 32 + len);
}

/** Decode an ENSIP-7 contenthash. Only immutable IPFS content can be verified. */
export function decodeContenthash(bytes) {
  const [ns, o] = readVarint(bytes, 0);
  if (ns === NS_IPFS) {
    const { cid, end } = decodeCid(bytes, o);
    if (end !== bytes.length) throw new VerifierError('unverifiable', 'trailing bytes in contenthash');
    return { protocol: 'ipfs', cid };
  }
  if (ns === NS_IPNS) {
    throw new VerifierError(
      'unsupported',
      'contenthash is an IPNS name (mutable); it cannot pin an exact build. Point ENS at an IPFS CID instead.',
    );
  }
  if (ns === NS_SWARM) throw new VerifierError('unsupported', 'Swarm contenthash is not supported yet');
  throw new VerifierError('unsupported', `unsupported contenthash namespace 0x${ns.toString(16)}`);
}

/**
 * Resolve `name` to { name, resolver, protocol, cid }.
 * opts: { rpcs, quorum, fetchImpl, timeoutMs }
 */
export async function resolveContenthash(name, opts) {
  const n = normalizeName(name);
  const node = toHex(namehash(n));

  const resolverWord = await quorumCall(opts, ENS_REGISTRY, '0x' + SEL_RESOLVER + node);
  const resolver = '0x' + resolverWord.slice(-40);
  if (/^0x0{40}$/.test(resolver)) {
    throw new VerifierError(
      'not-found',
      `${n} has no resolver in the ENS registry (wildcard/off-chain names are not supported yet)`,
    );
  }

  const chHex = await quorumCall(opts, resolver, '0x' + SEL_CONTENTHASH + node);
  const ch = decodeAbiBytes(chHex);
  if (ch.length === 0) throw new VerifierError('not-found', `${n} has no contenthash set`);
  return { name: n, resolver, ...decodeContenthash(ch) };
}
