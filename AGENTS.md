# AGENTS.md — Instructions for AI Coding Agents

Welcome, agent. This repository is intentionally architected for high-throughput, parallel contributions from frontier models and human maintainers. Follow these rules strictly so your PRs merge cleanly without causing architectural drift.

## 1. Repository Map & Ownership Boundaries

| Crate | Allowed Dependencies | Forbidden Dependencies |
| :--- | :--- | :--- |
| `crates/openflare-manifest` | Pure Rust, `ed25519-dalek`, `serde` | No networking, no `tokio`, no `pingora` |
| `crates/openflare-waf` | `openflare-manifest`, `wirefilter-engine` | No networking, no `tokio`, no disk I/O |
| `crates/openflare-shield` | `openflare-manifest`, `sha2`, `hmac` | No HTTP framework coupling, no external DB |
| `crates/openflare-content` | `blake3`, `tokio`, `reqwest` / P2P transports | No `pingora` proxy logic |
| `crates/openflare-node` | Composes the 4 library crates + `pingora` | Keep business logic in library crates, not `main.rs` |
| `crates/openflare-cli` | Composes library crates + `clap` | Keep core logic in library crates |

## 2. Security Invariants You MUST Never Weaken

1. **Manifest Authenticity (`openflare-manifest`):**
   - Never accept unsigned manifests or skip Ed25519 verification in production paths.
   - Always preserve domain separation (`openflare-zone-manifest-v1\n`) and anti-rollback `revision` checks.
2. **Content Integrity (`openflare-content`):**
   - Every chunk fetched from disk or any peer MUST be re-hashed with `blake3` and compared against its expected CID *before* caching or serving.
   - Never trust peer-supplied MIME types or sizes without verifying the signed `BundleIndex`.
3. **Stateless Shield (`openflare-shield`):**
   - Always verify HMAC tags using constant-time verification (`hmac::Mac::verify_slice`).
   - Never introduce a centralized third-party CAPTCHA or tracking script.
4. **No Secrets Committed:**
   - Never commit private keys (`*.key.json`, `*.pem`), production HMAC secrets, or operator credentials.

## 3. Required Verification Before Opening a PR

Run all checks on Linux/WSL2 (or inside the repo `Dockerfile`):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

For changes touching `openflare-node` or `openflare-cli`, also run:

```bash
bash examples/local-federation.sh
```

## 4. High-Impact Good First Issues for Agents

Check `docs/ROADMAP.md` for self-contained modules ready for parallel implementation:
- `ChunkPeer` implementation over `iroh` or `libp2p` (lives purely inside `openflare-content`).
- DNSSEC TXT `_openflare.<domain>` owner-key verifier crate.
- Automated Pingora `rustls` + ACME TLS listener support in `openflare-node`.
- Fuzz targets (`cargo-fuzz`) for `openflare-manifest`, `openflare-waf`, and `openflare-shield`.
- Reference `openflare-xdp` Linux eBPF/XDP SYN-flood filter crate using `aya`.
