# OpenFlare

[![CI](https://github.com/0xroshii/openflare/actions/workflows/ci.yml/badge.svg)](https://github.com/0xroshii/openflare/actions/workflows/ci.yml)

**An open-source, un-deplatformable, federated edge network + P2P verifiable CDN** built directly on permissively licensed Rust edge engines (`cloudflare/pingora` and `cloudflare/wirefilter`) plus Ed25519 signed manifests, BLAKE3 Merkle content addressing, and stateless Proof-of-Work DDoS protection.

> No central control plane. No single CEO kill switch. Cryptographically verifiable frontends.

---

## Architecture at a Glance

```mermaid
flowchart LR
    Owner["Site / dApp Owner<br/>(Ed25519 Key)"] -->|Signs ZoneManifest + BLAKE3 Root| Mesh["Federated Operator Edge Nodes<br/>(Pingora + Wirefilter + PoW Shield)"]
    Mesh <-->|BLAKE3-Verified Chunk Sync| Mesh2["Sibling Edge Nodes / P2P Swarm"]
    Browser["Standard Web Browser"] -->|HTTPS / HTTP| Mesh
    Mesh -->|Verified Static dApp Assets| Browser
    Mesh -->|Filtered Dynamic API / RPC| Origin["Origin / RPC Pool"]
```

### What's Already Working in v0.1

| Crate | Purpose | Upstream Foundation |
| :--- | :--- | :--- |
| `openflare-manifest` | Ed25519-signed `ZoneManifest`s with revision rollback protection & zero central DB | `ed25519-dalek` |
| `openflare-waf` | Cloudflare-compatible WAF rule compilation & evaluation (`http.request.uri.path`, `ip.src`, `http.user_agent`, etc.) | **`cloudflare/wirefilter`** (MIT) |
| `openflare-shield` | Open, stateless SHA-256 Proof-of-Work browser shield + signed clearance cookies + per-IP rate limiter | WebCrypto + `sha2` / `hmac` |
| `openflare-content` | Deterministic 256 KiB BLAKE3 content-addressed static/dApp bundle store + trustless peer chunk replication | `blake3` |
| `openflare-p2p` | Reputation-scored P2P chunk fetcher (immediately bans peers serving corrupted chunks) + gossip manifest envelopes | `openflare-content` (ready for `iroh` / `libp2p`) |
| `openflare-node` | High-performance multi-threaded edge proxy serving verified static content, signed operator receipts (`X-OpenFlare-Node-Sig`), Wirefilter WAF, PoW challenges, peer chunk sync, and dynamic origin proxying | **`cloudflare/pingora` 0.9** (Apache 2.0) |
| `openflare-cli` | Operator & site-owner CLI (`keygen`, `pack`, `sign-manifest`, `verify-manifest`, `solve-pow`) | `clap` |
| `extensions/frontend-verifier` | Browser extension + CLI watcher that checks a dApp's served frontend against the IPFS build its ENS `contenthash` points to (RPC quorum + trustless CAR verification) | Dependency-free JS (MV3) |
| `contracts/OpenFlareRegistry.sol` | Reference EVM contract for permissionless operator collateral staking, on-chain zone anchoring, customer-funded escrow, and fraud-proof slashing | Solidity `^0.8.24` |

---

## Quickstart: Run a 2-Node Federated Edge Mesh Locally

Requires Linux or WSL2 (Pingora's Tier-1 platform) with Rust 1.85+ (or Docker).

```bash
# Build node + CLI
cargo build --workspace

# Run the automated 2-node federated demo (Node A has the packed dApp; Node B starts empty
# and pulls + BLAKE3-verifies chunks peer-to-peer from Node A on cache miss!)
bash examples/local-federation.sh
```

Or run step-by-step manually:

```bash
# 1. Generate a domain owner Ed25519 keypair
cargo run -p openflare-cli -- keygen --out .demo/zone.key.json

# 2. Pack the sample static dApp into BLAKE3 content-addressed chunks
cargo run -p openflare-cli -- pack examples/demo-dapp --store .demo/store-a
# Copy the printed CONTENT_ROOT=<64-hex-chars>

# 3. Sign a ZoneManifest with Wirefilter WAF rules + PoW shield
cargo run -p openflare-cli -- sign-manifest \
  --key .demo/zone.key.json \
  --domain dapp.example.org \
  --content-root <CONTENT_ROOT> \
  --block-rule 'http.request.uri.path contains "/admin"' \
  --challenge-rule 'http.user_agent contains "BadBot" and not openflare.pow_verified' \
  --pow-difficulty 12 \
  --out .demo/manifests/dapp.json

# 4. Start Node A (holds chunks) and Node B (empty store, peers with Node A)
cargo run -p openflare-node -- --listen 127.0.0.1:8080 --manifests-dir .demo/manifests --content-dir .demo/store-a --default-host dapp.example.org &
cargo run -p openflare-node -- --listen 127.0.0.1:8081 --manifests-dir .demo/manifests --content-dir .demo/store-b --peer http://127.0.0.1:8080 --default-host dapp.example.org &

# 5. Fetch verified dApp through Node B (pulled P2P from Node A + BLAKE3 verified!)
curl -i http://127.0.0.1:8081/

# 6. Test Cloudflare Wirefilter WAF blocking /admin
curl -i http://127.0.0.1:8081/admin/secret

# 7. Test open PoW challenge for suspicious bots
curl -i -A "BadBot/1.0" http://127.0.0.1:8081/
```

---

## Documentation

- [Architecture & Threat Model](docs/ARCHITECTURE.md)
- [Frontend Verifier (ENS + IPFS build checking)](extensions/frontend-verifier/README.md)
- [RFC-001: Signed Zone Manifests & BLAKE3 Content Bundles](docs/RFC-001-MANIFEST-AND-CONTENT.md)
- [RFC-002: Crypto-Backed Staking, Response Receipts & Fraud-Proof Slashing](docs/RFC-002-CRYPTO-ECONOMICS-AND-SLASHING.md)
- [Roadmap (Phase 1 -> Phase 4)](docs/ROADMAP.md)
- [Contributing Guide](CONTRIBUTING.md)
- [AI Coding Agent Guidelines (`AGENTS.md`)](AGENTS.md)
- [Third-Party Notices & Attributions](THIRD_PARTY_NOTICES.md)

## License

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). OpenFlare is an independent open-source project and is not affiliated with Cloudflare, Inc.
