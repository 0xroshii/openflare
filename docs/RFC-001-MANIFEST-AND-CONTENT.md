# RFC-001: Signed Zone Manifests & BLAKE3 Content Bundles

- **Status:** Draft v1 (Implemented in `openflare-manifest` and `openflare-content`)
- **Goal:** Define deterministic, transport-agnostic wire formats so any independent node implementation, CLI, or browser verifier can interoperate without a central registry.

---

## 1. Signed Zone Manifest (`ZoneManifest` v1)

### 1.1 Signing Payload
To prevent cross-protocol signature replay, the Ed25519 signature MUST be computed over:

```text
payload = "openflare-zone-manifest-v1\n" || canonical_json(manifest)
```

Where `canonical_json(manifest)` is UTF-8 JSON serialized with the exact field structure of `ZoneManifest` (v1) and no insignificant whitespace.

### 1.2 Verification Rules
Every edge node MUST reject a `SignedZoneManifest` if any of the following fail:
1. `owner_pubkey_hex` does not decode to a valid 32-byte Ed25519 verifying key.
2. `signature_hex` does not decode to a valid 64-byte Ed25519 signature over `payload`.
3. `manifest.expires_at != 0` and `now_unix > manifest.expires_at`.
4. When updating an existing manifest for `domain`:
   - `incoming.owner_pubkey_hex != current.owner_pubkey_hex` (key rotation requires an explicit root anchor update, e.g. DNSSEC TXT `_openflare.<domain>` or ENS record).
   - `incoming.manifest.revision <= current.manifest.revision` (anti-rollback).
5. Any `waf_rules[i].expression` fails to parse/compile under the standard OpenFlare Wirefilter scheme.

---

## 2. Verifiable Content Bundles (`BundleIndex` v1)

### 2.1 Chunking
- Files are split sequentially into chunks of at most **`262,144` bytes (256 KiB)**.
- Empty files (0 bytes) produce a single chunk whose CID is `BLAKE3("")`.
- Each chunk's Content ID (`CID`) is its 64-character lowercase hexadecimal BLAKE3-256 digest.

### 2.2 Bundle Index
A `BundleIndex` maps normalized absolute URL paths (starting with `/`, sorted lexicographically via `BTreeMap`) to:
- `file_hash`: BLAKE3-256 hex digest of the full file.
- `size`: exact byte length of the full file.
- `content_type`: MIME essence string.
- `chunks`: ordered array of 64-hex-char chunk CIDs.

The `BundleIndex` itself is serialized to compact JSON and stored as a chunk. Its BLAKE3-256 hex digest is the **`content_root`** embedded inside `ZoneManifest`.

### 2.3 Trustless Peer Fetch Invariant
Whenever a node fetches a chunk with expected ID `cid` from any peer over any transport (HTTP, `iroh`, `libp2p`, WebRTC):
1. Compute `actual = BLAKE3(received_bytes)`.
2. If `actual != cid`, **immediately discard the bytes**, do NOT cache them, and try another peer.
3. After assembling all chunks for a requested file, compute `BLAKE3(assembled_bytes)` and verify it equals `entry.file_hash` before transmitting bytes to the HTTP client.
