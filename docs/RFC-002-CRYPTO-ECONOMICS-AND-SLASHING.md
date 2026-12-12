# RFC-002: Crypto-Backed Staking, Response Receipts & Fraud-Proof Slashing

- **Status:** Draft v1 (Core receipt/fraud-proof verification implemented in `openflare-manifest`; reference EVM contract in `contracts/OpenFlareRegistry.sol`)
- **Goal:** Enable permissionless, independent edge operators backed by economic collateral, verifiable slashing, and customer-funded crypto rails—without Sybil-farmable inflationary token emissions.

---

## 1. Signed Edge Response Receipts

Every `openflare-node` holds an Ed25519 operator identity key (`operator_pubkey_hex`) bound to its on-chain stake in `OpenFlareRegistry`.

Whenever a node serves a verified static asset from a zone's `content_root`, it attaches:

- `X-OpenFlare-Node-Pubkey`: 64-char hex Ed25519 operator public key.
- `X-OpenFlare-Receipt-Timestamp`: Unix timestamp (seconds).
- `X-OpenFlare-Node-Sig`: 128-char hex Ed25519 signature over:

```text
receipt_payload = "openflare-response-receipt-v1\n"
    || domain || "\n"
    || normalized_path || "\n"
    || content_root || "\n"
    || served_file_hash || "\n"
    || timestamp_unix_decimal
```

### Why This Matters
If a rogue operator alters a single byte of a dApp's `index.html` or `app.js`, either:
1. They refuse to sign it (client/watcher immediately flags an unsigned response), OR
2. They sign the tampered `served_file_hash`—creating an **irrefutable cryptographic fraud proof** that gets their on-chain stake slashed!

---

## 2. Deterministic Fraud-Proof Slashing

Anyone (a user's browser, a wallet extension, or an independent watcher bot) can prove misbehavior by presenting:
1. The domain owner's Ed25519-signed `ZoneManifest` (binding `domain` -> `content_root`).
2. The `BundleIndex` whose BLAKE3 digest equals `content_root` (binding `normalized_path` -> `expected_file_hash`).
3. The operator's signed `ResponseReceipt` for `(domain, normalized_path, content_root)` where `served_file_hash != expected_file_hash`.

If all three cryptographic checks pass:
- The operator's bonded collateral in `OpenFlareRegistry` is slashed immediately.
- **50%** of the slashed bond is paid to the watcher who submitted the proof (incentivizing permissionless auditing).
- **50%** is credited to the affected zone's customer escrow.

---

## 3. Sustainable Customer-Funded Economics (Anti-Sybil)

OpenFlare explicitly rejects inflationary "mine-traffic-for-tokens" designs, which are trivially exploited by Sybil nodes generating fake requests to themselves.

Instead:
1. **Hard Collateral Bonding:** Operators bond ETH, USDC, or wrapped BTC (`MIN_STAKE`) with an unbonding cooldown period (`UNBONDING_PERIOD`, e.g., 7 days) so fraud proofs can settle before an operator exits.
2. **Real Customer Escrow:** Site owners deposit real funds (ETH/USDC on an L2, or Bitcoin Lightning channels) into their zone escrow.
3. **Audited Epoch Settlement:** Independent availability/latency auditors measure operator liveness and valid responses, distributing only the zone's funded escrow to operators that actually met SLA.
4. **HTTP 402 Anti-DDoS (Phase 2):** Under volumetric L7 attack, `openflare-shield` can optionally accept tiny micro-payments (Lightning / Cashu ecash / L2 micro-vouchers) as an alternative to SHA-256 Proof-of-Work—turning bot floods into direct operator revenue.
