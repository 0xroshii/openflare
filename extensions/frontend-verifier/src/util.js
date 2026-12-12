// Shared byte helpers and the error type every module throws.

/**
 * code is one of:
 *  - 'mismatch'     served bytes differ from the published build (the dangerous case)
 *  - 'not-found'    the path provably does not exist in the published build
 *  - 'unverifiable' we could not get a trustworthy answer (network, RPC disagreement, ...)
 *  - 'unsupported'  the content uses a format this prototype does not handle yet
 */
export class VerifierError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VerifierError';
    this.code = code;
  }
}

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function fromHex(hex) {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error(`invalid hex: ${hex.slice(0, 20)}`);
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function concatBytes(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
}

export async function sha256Hex(bytes) {
  return toHex(await sha256(bytes));
}

/** Unsigned LEB128 varint. Returns [value, nextOffset]. Safe up to 2^53. */
export function readVarint(bytes, offset) {
  let value = 0;
  let mul = 1;
  for (let i = 0; i < 9; i++) {
    if (offset >= bytes.length) throw new Error('truncated varint');
    const b = bytes[offset++];
    value += (b & 0x7f) * mul;
    if ((b & 0x80) === 0) return [value, offset];
    mul *= 128;
  }
  throw new Error('varint too long');
}

export function encodeVarint(n) {
  const out = [];
  let v = n;
  while (v >= 0x80) {
    out.push((v % 128) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return Uint8Array.from(out);
}
