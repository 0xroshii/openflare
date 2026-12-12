// Just enough of the CID / multihash / multibase specs to verify IPFS content.

import { VerifierError, concatBytes, encodeVarint, readVarint } from './util.js';

export const CODEC = { RAW: 0x55, DAG_PB: 0x70 };
export const HASH = { IDENTITY: 0x00, SHA2_256: 0x12 };

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Decode a binary CID starting at `offset`.
 * Returns { cid: { version, codec, hashCode, digest }, end }.
 */
export function decodeCid(bytes, offset = 0) {
  if (bytes[offset] === 0x12 && bytes[offset + 1] === 0x20) {
    // CIDv0: a bare sha2-256 multihash, implicitly dag-pb.
    const end = offset + 34;
    if (end > bytes.length) throw new Error('truncated CIDv0');
    return {
      cid: { version: 0, codec: CODEC.DAG_PB, hashCode: HASH.SHA2_256, digest: bytes.slice(offset + 2, end) },
      end,
    };
  }
  let o = offset;
  let version, codec, hashCode, len;
  [version, o] = readVarint(bytes, o);
  if (version !== 1) throw new VerifierError('unsupported', `unsupported CID version ${version}`);
  [codec, o] = readVarint(bytes, o);
  [hashCode, o] = readVarint(bytes, o);
  [len, o] = readVarint(bytes, o);
  if (o + len > bytes.length) throw new Error('truncated CID digest');
  return { cid: { version: 1, codec, hashCode, digest: bytes.slice(o, o + len) }, end: o + len };
}

/** Binary CIDv1 form (CIDv0 is upgraded, which is lossless). */
export function cidV1Bytes(cid) {
  return concatBytes([
    encodeVarint(1),
    encodeVarint(cid.codec),
    encodeVarint(cid.hashCode),
    encodeVarint(cid.digest.length),
    cid.digest,
  ]);
}

/** Canonical string form: CIDv1, base32 lower-case ("b..."). Also used as a map key. */
export function cidToString(cid) {
  return 'b' + base32Encode(cidV1Bytes(cid));
}

export function parseCid(str) {
  const s = str.trim();
  let bytes;
  if (s.startsWith('Qm')) bytes = base58Decode(s);
  else if (s.startsWith('b')) bytes = base32Decode(s.slice(1));
  else throw new VerifierError('unsupported', `unsupported CID encoding: ${s.slice(0, 10)}`);
  const { cid, end } = decodeCid(bytes, 0);
  if (end !== bytes.length) throw new Error('trailing bytes after CID');
  return cid;
}

export function base32Encode(bytes) {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const out = [];
  let bits = 0;
  let value = 0;
  for (const ch of str.toLowerCase()) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base32 character '${ch}'`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

export function base58Decode(str) {
  const bytes = [];
  for (const ch of str) {
    const idx = B58.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base58 character '${ch}'`);
    let carry = idx;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (const ch of str) {
    if (ch !== '1') break;
    bytes.push(0);
  }
  return Uint8Array.from(bytes.reverse());
}
