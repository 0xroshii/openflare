// dag-pb + UnixFS decoding and path traversal over hash-verified blocks.

import { CODEC, HASH, decodeCid } from './cid.js';
import { VerifierError, concatBytes, readVarint } from './util.js';

export const UNIXFS = { RAW: 0, DIRECTORY: 1, FILE: 2, METADATA: 3, SYMLINK: 4, HAMT: 5 };

/** Iterate protobuf fields: yields { field, wire, value } (value is a number or Uint8Array). */
function* pbFields(bytes) {
  let o = 0;
  while (o < bytes.length) {
    let key;
    [key, o] = readVarint(bytes, o);
    const field = Math.floor(key / 8);
    const wire = key % 8;
    if (wire === 0) {
      let v;
      [v, o] = readVarint(bytes, o);
      yield { field, wire, value: v };
    } else if (wire === 2) {
      let len;
      [len, o] = readVarint(bytes, o);
      if (o + len > bytes.length) throw new Error('truncated protobuf field');
      yield { field, wire, value: bytes.subarray(o, o + len) };
      o += len;
    } else if (wire === 1) {
      o += 8;
    } else if (wire === 5) {
      o += 4;
    } else {
      throw new Error(`unsupported protobuf wire type ${wire}`);
    }
    if (o > bytes.length) throw new Error('truncated protobuf');
  }
}

export function decodePBNode(bytes) {
  let data = null;
  const links = [];
  for (const f of pbFields(bytes)) {
    if (f.field === 1 && f.wire === 2) data = f.value;
    else if (f.field === 2 && f.wire === 2) {
      const link = { cid: null, name: '', tsize: 0 };
      for (const lf of pbFields(f.value)) {
        if (lf.field === 1 && lf.wire === 2) {
          const { cid, end } = decodeCid(lf.value, 0);
          if (end !== lf.value.length) throw new Error('trailing bytes in link CID');
          link.cid = cid;
        } else if (lf.field === 2 && lf.wire === 2) link.name = new TextDecoder().decode(lf.value);
        else if (lf.field === 3 && lf.wire === 0) link.tsize = lf.value;
      }
      if (!link.cid) throw new Error('dag-pb link without hash');
      links.push(link);
    }
  }
  return { data, links };
}

export function decodeUnixFS(bytes) {
  if (!bytes) throw new VerifierError('unsupported', 'dag-pb node has no UnixFS data');
  const fs = { type: null, data: null, filesize: null };
  for (const f of pbFields(bytes)) {
    if (f.field === 1 && f.wire === 0) fs.type = f.value;
    else if (f.field === 2 && f.wire === 2) fs.data = f.value;
    else if (f.field === 3 && f.wire === 0) fs.filesize = f.value;
  }
  if (fs.type === null) throw new Error('UnixFS node without type');
  return fs;
}

function blockOf(getBlock, cid) {
  if (cid.hashCode === HASH.IDENTITY) return cid.digest; // inline data, nothing to fetch
  return getBlock(cid);
}

function loadNode(getBlock, cid) {
  const bytes = blockOf(getBlock, cid);
  if (cid.codec === CODEC.RAW) return { raw: bytes };
  if (cid.codec !== CODEC.DAG_PB) {
    throw new VerifierError('unsupported', `unsupported IPLD codec 0x${cid.codec.toString(16)}`);
  }
  const pb = decodePBNode(bytes);
  return { pb, fs: decodeUnixFS(pb.data) };
}

/** Walk `segments` from `rootCid`. Throws 'not-found' if a segment provably does not exist. */
export function resolvePath(getBlock, rootCid, segments) {
  let cid = rootCid;
  for (const seg of segments) {
    const node = loadNode(getBlock, cid);
    if (node.raw || node.fs.type === UNIXFS.FILE || node.fs.type === UNIXFS.RAW) {
      throw new VerifierError('not-found', `path segment "${seg}" is inside a file`);
    }
    if (node.fs.type === UNIXFS.HAMT) {
      throw new VerifierError('unsupported', 'HAMT-sharded directories (very large folders) are not supported yet');
    }
    if (node.fs.type !== UNIXFS.DIRECTORY) {
      throw new VerifierError('unsupported', `unsupported UnixFS node type ${node.fs.type}`);
    }
    const link = node.pb.links.find((l) => l.name === seg);
    if (!link) throw new VerifierError('not-found', `"${seg}" does not exist in the published build`);
    cid = link.cid;
  }
  return cid;
}

/** Reassemble a UnixFS file. Every block came from a hash-verified source. */
export function readFile(getBlock, cid, maxBytes = 32 * 1024 * 1024) {
  let total = 0;
  const parts = [];
  const visit = (c, depth) => {
    if (depth > 64) throw new Error('UnixFS DAG too deep');
    const node = loadNode(getBlock, c);
    if (node.raw) {
      parts.push(node.raw);
      total += node.raw.length;
    } else if (node.fs.type === UNIXFS.FILE || node.fs.type === UNIXFS.RAW) {
      if (node.fs.data && node.fs.data.length) {
        parts.push(node.fs.data);
        total += node.fs.data.length;
      }
      for (const l of node.pb.links) visit(l.cid, depth + 1);
    } else if (node.fs.type === UNIXFS.DIRECTORY || node.fs.type === UNIXFS.HAMT) {
      throw new VerifierError('not-found', 'path is a directory, not a file');
    } else {
      throw new VerifierError('unsupported', `unsupported UnixFS node type ${node.fs.type}`);
    }
    if (total > maxBytes) throw new VerifierError('unsupported', `file larger than ${maxBytes} bytes`);
  };
  visit(cid, 0);
  return concatBytes(parts);
}
