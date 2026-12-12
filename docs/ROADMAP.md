# OpenFlare Roadmap

## Phase 1 — Core Sovereign Edge Stack (v0.1 — Shipped in this repo)
- [x] `openflare-manifest`: Ed25519-signed zone manifests with anti-rollback revision checks.
- [x] `openflare-waf`: Cloudflare `wirefilter-engine` WAF integration (`Block`, `Challenge`, `Allow`, `Log`).
- [x] `openflare-shield`: Open stateless SHA-256 WebCrypto PoW shield + clearance cookies + per-IP rate limiter.
- [x] `openflare-content`: BLAKE3 256 KiB content-addressed static/dApp bundles + trustless HTTP peer chunk sync.
- [x] `openflare-node`: Runnable `pingora` 0.9 edge proxy composing all four crates.
- [x] `openflare-cli`: `keygen`, `pack`, `sign-manifest`, `verify-manifest`, `solve-pow`.

## Phase 2 — True P2P Mesh, Gossip & Edge Compute (v0.2–v0.3)
- [ ] **libp2p / Iroh Chunk Swarm:** Implement `ChunkPeer` over `iroh` (QUIC/BLAKE3 verified streaming) or `libp2p` Bitswap so nodes discover and sync chunks without static `--peer` lists.
- [ ] **Manifest Gossip & DNSSEC/ENS Root Anchoring:** Automatically gossip signed `ZoneManifest` updates across operators; verify zone owner pubkey against `_openflare.<domain>` DNSSEC TXT or ENS text records.
- [ ] **Automated ACME / TLS Termination:** Enable Pingora's native `rustls` TLS listeners with automated Let's Encrypt / ZeroSSL ACME provisioning.
- [ ] **Browser P2P Offload (Service Worker + WebRTC):** Optional lightweight Service Worker injected via `cloudflare/lol-html` that fetches heavy verified chunks peer-to-peer between browsers while keeping TLS/HTML on Tier 1.
- [ ] **Edge Compute (`cloudflare/workerd`):** Sidecar or embedded `workerd` integration for running open-source edge Workers.

## Phase 3 — Production DDoS Hardening & Trustless Operator Security (v0.4–v0.5)
- [ ] **eBPF/XDP L3/L4 Packet Filter (`openflare-xdp`):** Rust `aya` XDP program for wire-speed SYN cookies, UDP flood dropping, and IP/ASN blocklists before packets reach the Linux kernel network stack.
- [ ] **Encrypted Origin Tunnels (`cloudflare/boringtun`):** Userspace WireGuard tunnels so origins never expose a public IP directly to the internet.
- [ ] **Hardware-Attested TEEs (AMD SEV-SNP / Intel TDX):** Remote attestation protocol so site owners can safely delegate TLS private keys to independent bare-metal operators without trusting the operator with plaintext keys.
- [ ] **QUIC / HTTP/3 Ingress (`cloudflare/quiche`):** End-to-end HTTP/3 support at the edge.

## Phase 4 — Global Independent Operator Federation (v1.0)
- [ ] **Federated Anycast & GeoDNS Routing:** Reference BIRD/FRRouting BGP templates + health-checked multi-operator DNS routing so any group of 20–500 independent bare-metal/validator operators can launch a resilient global edge network.
- [ ] **Operator Economics & Verifiable Accounting:** Bandwidth/request receipts enabling direct sustainable payments (USDC/BTC/fiat) to operators without inflationary Sybil-prone tokenomics.
- [ ] **Continuous Fuzzing & Third-Party Security Audits:** OSS-Fuzz integration for manifest parsing, Wirefilter evaluation, PoW tokens, and chunk reassembly.
