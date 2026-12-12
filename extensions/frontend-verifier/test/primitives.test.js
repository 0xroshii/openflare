import test from 'node:test';
import assert from 'node:assert/strict';
import { keccak256 } from '../src/keccak.js';
import { namehash, normalizeName, decodeContenthash } from '../src/ens.js';
import { parseCid, cidToString, base32Encode, base32Decode } from '../src/cid.js';
import { toHex, readVarint, encodeVarint, fromHex } from '../src/util.js';
import { ensNameForHost, DEFAULT_CONFIG } from '../src/config.js';

const utf8 = (s) => new TextEncoder().encode(s);

test('keccak256 known vectors', () => {
  assert.equal(toHex(keccak256(new Uint8Array())), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(toHex(keccak256(utf8('abc'))), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
  // Exactly one rate block (136 bytes) forces a second, padding-only absorb.
  assert.equal(keccak256(new Uint8Array(136)).length, 32);
});

test('ENS namehash matches EIP-137 vectors', () => {
  assert.equal(toHex(namehash('')), '0'.repeat(64));
  assert.equal(toHex(namehash('eth')), '93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae');
  assert.equal(toHex(namehash('foo.eth')), 'de9b09fd7c5f901e23a3f19fecc54828e9c848539801e86591bd9801b019f84f');
});

test('normalizeName accepts plain names and rejects the rest', () => {
  assert.equal(normalizeName(' Vitalik.ETH. '), 'vitalik.eth');
  assert.throws(() => normalizeName('eth'), /not a plain ASCII name/);
  assert.throws(() => normalizeName('vitalík.eth'), /not a plain ASCII name/);
});

test('varint round trip', () => {
  for (const n of [0, 1, 127, 128, 300, 0xe3, 2 ** 31, 2 ** 40]) {
    const [v, end] = readVarint(encodeVarint(n), 0);
    assert.equal(v, n);
    assert.equal(end, encodeVarint(n).length);
  }
});

test('base32 matches RFC 4648', () => {
  assert.equal(base32Encode(utf8('foobar')), 'mzxw6ytboi');
  assert.equal(new TextDecoder().decode(base32Decode('mzxw6ytboi')), 'foobar');
});

test('CIDv0 and CIDv1 strings normalise to the same CID', () => {
  const v1 = 'bafybeihjwbshmaedjd2uqbcslpmpxfuebqzmbn2zye77d4k3qa6cf7v2km';
  assert.equal(cidToString(parseCid(v1)), v1);
  const v0 = parseCid('QmY7Yh4UquoXHLPFo2XbhXkhBvFoPwmQUSa92pxnxjQuPU');
  assert.equal(v0.version, 0);
  assert.equal(cidToString(parseCid(cidToString(v0))), cidToString(v0));
});

test('contenthash decoding: IPFS accepted, IPNS refused', () => {
  const cid = parseCid('bafybeihjwbshmaedjd2uqbcslpmpxfuebqzmbn2zye77d4k3qa6cf7v2km');
  const ipfs = fromHex('e301' + '017012' + '20' + toHex(cid.digest));
  assert.equal(cidToString(decodeContenthash(ipfs).cid), cidToString(cid));
  const ipns = fromHex('e501' + '0172' + '002408011220' + '00'.repeat(32));
  assert.throws(() => decodeContenthash(ipns), (e) => e.code === 'unsupported' && /IPNS/.test(e.message));
});

test('ensNameForHost uses explicit sites and ENS gateway hostnames only', () => {
  const cfg = { ...DEFAULT_CONFIG, sites: { 'app.example.org': 'example.eth' } };
  assert.equal(ensNameForHost('app.example.org', cfg), 'example.eth');
  assert.equal(ensNameForHost('vitalik.eth.limo', cfg), 'vitalik.eth');
  assert.equal(ensNameForHost('app.uniswap.eth.link', cfg), 'app.uniswap.eth');
  assert.equal(ensNameForHost('eth.limo', cfg), null);
  assert.equal(ensNameForHost('example.org', cfg), null);
});
