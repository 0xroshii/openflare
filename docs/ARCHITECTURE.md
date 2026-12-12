# OpenFlare Architecture & Threat Model

## 1. Design Thesis: Why Hybrid Federated Edge + P2P Content?

A pure residential BitTorrent-style P2P network cannot serve live HTTPS websites reliably:
- Residential nodes behind NAT cannot announce BGP Anycast or absorb volumetric DDoS floods.
- Untrusted home peers cannot safely hold domain TLS private keys.
- Residential churn and upload asymmetry destroy sub-50ms web tail latency (p99).

Conversely, a single centralized CDN creates an existential censorship and single-point-of-failure chokepoint.

**OpenFlare resolves this with a strict two-tier hybrid architecture:**

1. **Tier 1 — Federated Operator Edge (Datacenter Bare-Metal / Validator Fleet):**
   - Operated by dozens to thousands of independent infrastructure teams (regional ISPs, crypto validator operators, bare-metal co-ops) running the open-source `openflare-node` binary.
   - Built on **Cloudflare Pingora** (Rust L7 proxy), **Cloudflare Wirefilter** (WAF), and (Phase 3) **Linux eBPF/XDP** for L3/L4 flood dropping.
   - Controlled exclusively by **Ed25519-signed `ZoneManifest`s** published by site owners—no central dashboard, no single admin key, no single kill switch.
2. **Tier 2 — Zero-Trust Content-Addressed P2P Layer (BLAKE3 Chunks):**
   - All static dApp frontends, JS bundles, media, and downloads are split into deterministic 256 KiB chunks addressed by BLAKE3 digest.
   - Edge nodes pull missing chunks peer-to-peer from sibling nodes (Phase 1: HTTP peer mesh; Phase 2: `iroh` / `libp2p` swarm + browser WebRTC offload).
   - **Zero trust required on content peers:** every single chunk is re-hashed against its BLAKE3 CID before caching or serving. A malicious peer trying to inject a wallet-drainer into a dApp's `app.js` is caught immediately and rejected.

---

## 2. Request Lifecycle (`openflare-node`)

Every HTTP request entering a Pingora worker passes through a deterministic 6-stage pipeline:

1. **Control & Federation Hooks (`/__openflare/*`):**
   - `/__openflare/health` — operator liveness & peer status.
   - `/__openflare/chunk/{cid}` — raw immutable content chunk endpoint for sibling peer sync.
   - `/__openflare/manifest/{host}` — serves Ed25519-signed zone manifest for gossip sync.
   - `/__openflare/pow/verify` — stateless SHA-256 Proof-of-Work solution verifier & clearance cookie minter.
2. **Verified Zone Resolution:**
   - Matches `Host` against manifests whose Ed25519 signatures and revision monotonicity were verified at load/sync time.
3. **Wirefilter WAF Evaluation (`openflare-waf`):**
   - Evaluates compiled `cloudflare/wirefilter` AST rules against `http.host`, `http.request.method`, `http.request.uri.path`, `http.request.uri.query`, `http.user_agent`, `ip.src`, and `openflare.pow_verified`.
   - Actions: `Block` (403), `Challenge` (429 PoW HTML), `Allow`, `Log`.
4. **Open L7 PoW Shield (`openflare-shield`):**
   - If a client lacks a valid `__openflare_clearance` cookie and either triggers a WAF `Challenge`, exceeds per-IP rate limits, or hits a zone in `always_challenge` mode, the node serves an auditable HTML page that solves a stateless SHA-256 PoW via browser WebCrypto (`crypto.subtle.digest`).
   - Zero central database, zero CAPTCHAs, zero proprietary bot-fingerprinting scripts.
5. **Verifiable Static Content Serving (`openflare-content`):**
   - If the path is not in `dynamic_prefixes` and `content_root` is pinned in the signed manifest, the node resolves the file from the BLAKE3 `BundleIndex`, pulls missing chunks from sibling peers if needed, verifies both chunk hashes and full file hash, and responds with `X-OpenFlare-Verified: blake3` and `X-OpenFlare-File-Hash`.
6. **Dynamic / RPC Upstream Proxying (Pingora `upstream_peer`):**
   - Dynamic routes (`/api`, `/rpc`, etc.) fall through to Pingora's connection-pooled async upstream load balancer.

---

## 3. Threat Model & Trust Boundaries

| Threat | Mitigation in v0.1 | Planned Hardening (Phases 2–3) |
| :--- | :--- | :--- |
| **Centralized deplatforming / censorship** | No central control plane; any operator can serve a signed manifest. | Multi-operator DNS + ENS/DNSSEC hash pinning + libp2p gossip. |
| **Tampered config / rogue operator modifying WAF or routing** | Nodes reject unsigned, tampered, expired, or rolled-back `ZoneManifest`s (Ed25519). | Gossip quorum + on-chain / DNSSEC public key anchoring (`_openflare.<domain>` TXT). |
| **Malicious peer injecting backdoored JS (supply-chain / wallet drain)** | Every chunk and assembled file is verified against BLAKE3 hashes anchored to the signed `content_root`. | Optional browser Service Worker / extension verifying `X-OpenFlare-Content-Root` against on-chain/DNSSEC root. |
| **L7 HTTP floods / RPC scraping** | Wirefilter WAF + per-IP rate limiter + stateless SHA-256 PoW challenge. | Privacy Pass anonymous tokens + optional Lightning/ecash micro-stamps for API/RPC bursts. |
| **Untrusted operator reading TLS private keys** | v0.1 targets trusted/self-hosted or federated operator sets. | **Confidential Computing TEEs (AMD SEV-SNP / Intel TDX)** with remote attestation gating ACME/TLS key provisioning. |
| **L3/L4 volumetric SYN/UDP DDoS** | Relies on datacenter upstream transit filtering in v0.1. | Native Linux **eBPF/XDP** packet dropper (`aya`) + BGP Anycast across independent bare-metal operators. |

---

## 4. Crate Boundaries (Designed for Parallel AI & Human Contributions)

To prevent architectural drift when many contributors and coding agents work simultaneously:
- **`openflare-manifest`**: Pure data structures + Ed25519 cryptography. **Zero** network or HTTP dependencies.
- **`openflare-waf`**: Thin wrapper over `wirefilter-engine`. **Zero** async runtime or I/O dependencies.
- **`openflare-shield`**: Pure stateless crypto + rate limiting + HTML template. **Zero** HTTP server coupling.
- **`openflare-content`**: Storage + BLAKE3 verification + pluggable `ChunkPeer` trait. Transport-agnostic so Phase 2 can drop in `iroh` or `libp2p` without touching `openflare-node` proxy logic.
- **`openflare-node`**: Composes the 4 library crates into a `pingora-proxy` server. Business logic belongs in the library crates, not in `main.rs`.
