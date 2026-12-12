// Trustless retrieval from IPFS gateways (https://specs.ipfs.tech/http-gateways/trustless-gateway/).
//
// We ask for a CAR file: every block the gateway returns is re-hashed and checked
// against its CID before use, and the walk from the root CID to the file uses only
// verified blocks. A gateway can therefore refuse to answer, but it cannot lie.

import { HASH, cidToString, decodeCid } from './cid.js';
import { resolvePath, readFile } from './unixfs.js';
import { VerifierError, bytesEqual, readVarint, sha256 } from './util.js';

const CAR_ACCEPT = 'application/vnd.ipld.car; version=1; order=dfs; dups=y';

async function verifyBlock(cid, block) {
  if (cid.hashCode === HASH.SHA2_256) {
    if (!bytesEqual(await sha256(block), cid.digest)) {
      throw new VerifierError('unverifiable', `gateway returned a block that does not match its CID ${cidToString(cid)}`);
    }
  } else if (cid.hashCode === HASH.IDENTITY) {
    if (!bytesEqual(block, cid.digest)) throw new VerifierError('unverifiable', 'identity block mismatch');
  } else {
    throw new VerifierError('unsupported', `unsupported multihash 0x${cid.hashCode.toString(16)}`);
  }
}

/** Parse a CARv1 and verify every block. Returns Map<cidString, Uint8Array>. */
export async function parseVerifiedCar(bytes) {
  let o = 0;
  let headerLen;
  [headerLen, o] = readVarint(bytes, o);
  const header = bytes.subarray(o, o + headerLen);
  o += headerLen;
  // dag-cbor header {version: 1, roots: [...]}: the text key "version" followed by uint 1.
  const versionKey = [0x67, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e];
  let versionOk = false;
  for (let i = 0; i + versionKey.length < header.length; i++) {
    if (versionKey.every((b, j) => header[i + j] === b)) {
      versionOk = header[i + versionKey.length] === 0x01;
      break;
    }
  }
  if (!versionOk) throw new VerifierError('unverifiable', 'gateway did not return a CARv1 response');

  const blocks = new Map();
  while (o < bytes.length) {
    let sectionLen;
    [sectionLen, o] = readVarint(bytes, o);
    const end = o + sectionLen;
    if (end > bytes.length) throw new VerifierError('unverifiable', 'truncated CAR response');
    const { cid, end: cidEnd } = decodeCid(bytes, o);
    const block = bytes.slice(cidEnd, end);
    await verifyBlock(cid, block);
    blocks.set(cidToString(cid), block);
    o = end;
  }
  return blocks;
}

export function splitPath(path) {
  return path
    .split('/')
    .filter(Boolean)
    .map((s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    });
}

/**
 * Fetch `path` inside the DAG rooted at `rootCid` from the first gateway that
 * returns a complete, verifiable answer.
 *
 * opts: { gateways, fetchImpl, timeoutMs, maxBytes }
 * Throws VerifierError 'not-found' when the path provably does not exist.
 */
export async function fetchVerifiedFile(rootCid, path, opts) {
  const { gateways, fetchImpl, timeoutMs = 20000, maxBytes } = opts;
  const root = cidToString(rootCid);
  const segments = splitPath(path);
  const suffix = segments.length ? '/' + segments.map(encodeURIComponent).join('/') : '';
  const errors = [];
  let gateway404s = 0;

  for (const gw of gateways) {
    const url = `${gw.replace(/\/+$/, '')}/ipfs/${root}${suffix}?format=car`;
    try {
      const res = await fetchImpl(url, { headers: { accept: CAR_ACCEPT }, signal: AbortSignal.timeout(timeoutMs) });
      if (res.status === 404) {
        gateway404s++;
        errors.push(`${gw}: 404`);
        continue;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blocks = await parseVerifiedCar(new Uint8Array(await res.arrayBuffer()));
      const getBlock = (cid) => {
        const b = blocks.get(cidToString(cid));
        if (!b) throw new VerifierError('unverifiable', `gateway response is missing block ${cidToString(cid)}`);
        return b;
      };
      const fileCid = resolvePath(getBlock, rootCid, segments);
      return { bytes: readFile(getBlock, fileCid, maxBytes), gateway: gw };
    } catch (e) {
      // A verified "does not exist" is authoritative; any other failure means try the next gateway.
      if (e instanceof VerifierError && (e.code === 'not-found' || e.code === 'unsupported')) throw e;
      errors.push(`${gw}: ${e.message}`);
    }
  }
  if (gateway404s === gateways.length) {
    // Not cryptographically proven, but every gateway agrees. Treating it as "not in the
    // build" fails safe: a lying gateway set can only cause a false alarm, never a false pass.
    throw new VerifierError('not-found', `${path} was not found by any gateway`);
  }
  throw new VerifierError('unverifiable', `no gateway returned verifiable data for ${path} (${errors.join('; ')})`);
}
