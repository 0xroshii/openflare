# Contributing to OpenFlare

OpenFlare is built to scale across **hundreds of human engineers and AI coding agents** without losing architectural coherence or security rigor.

## Core Principles

1. **Spec First, Code Second:** Any change to wire formats, signatures, chunking, or federation protocols MUST update or add an RFC in `docs/` before implementation.
2. **Strict Crate Boundaries:** Keep crates decoupled:
   - Do not import `pingora` or `tokio` into `openflare-manifest`, `openflare-waf`, or `openflare-shield`.
   - New P2P transports (`iroh`, `libp2p`, WebRTC) must implement `openflare_content::ChunkPeer` without modifying proxy internals.
3. **Every PR Needs Deterministic Verification:**
   - Unit tests for happy paths and adversarial/tampered inputs.
   - Zero `cargo clippy --workspace --all-targets -- -D warnings` warnings.
   - `cargo fmt --all -- --check` clean.
4. **No Proprietary Dependencies or Trademarks:**
   - Only permissively licensed open-source dependencies (Apache-2.0, MIT, BSD, CC0, ISC, MPL-2.0).
   - Preserve upstream notices in `THIRD_PARTY_NOTICES.md`.
   - Never use Cloudflare trademarks or copy non-open-source assets.
5. **Security-Critical Review Gate:**
   - PRs touching Ed25519 signature verification, BLAKE3 chunk verification, PoW/HMAC validation, TLS/TEE attestation, or eBPF/XDP require explicit human security review before merge.

## Local Development

```bash
# Run all unit & integration tests (Linux or WSL2 recommended for Pingora Tier-1)
cargo test --workspace

# Format & lint
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run the 2-node federated local demo
bash examples/local-federation.sh
```

If you are using an AI coding agent, make sure it reads [`AGENTS.md`](AGENTS.md) first.
