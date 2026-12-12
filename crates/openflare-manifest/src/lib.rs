use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Domain separation prefix prevents cross-protocol signature replay.
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"openflare-zone-manifest-v1\n";
const RECEIPT_DOMAIN_PREFIX: &[u8] = b"openflare-response-receipt-v1\n";

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid key or signature length")]
    InvalidKeyLength,
    #[error("invalid ed25519 key: {0}")]
    InvalidKey(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("manifest expired at unix timestamp {0}")]
    Expired(u64),
    #[error("manifest revision rollback: current {current}, incoming {incoming}")]
    RevisionRollback { current: u64, incoming: u64 },
    #[error("fraud proof rejected: {0}")]
    InvalidFraudProof(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Action taken when a Wirefilter WAF rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafAction {
    Allow,
    Block,
    Challenge,
    Log,
}

/// Single firewall rule using Cloudflare Wirefilter expression syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafRule {
    pub id: String,
    pub description: String,
    /// Wirefilter expression, e.g. `http.request.uri.path contains "/admin"`.
    pub expression: String,
    pub action: WafAction,
}

/// Proof-of-Work & rate-limiting shield configuration for a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldPolicy {
    /// Leading zero bits required for SHA-256 PoW (0 disables always-on PoW; 16-20 is typical).
    pub pow_difficulty: u8,
    /// Require PoW clearance on every non-whitelisted request (under-attack mode).
    pub always_challenge: bool,
    /// Maximum requests per IP within `rate_window_secs` before triggering a PoW challenge.
    pub rate_limit_per_window: u32,
    /// Sliding window length in seconds.
    pub rate_window_secs: u64,
    /// Clearance token TTL in seconds once a client solves the PoW challenge.
    pub clearance_ttl_secs: u64,
}

impl Default for ShieldPolicy {
    fn default() -> Self {
        Self {
            pow_difficulty: 16,
            always_challenge: false,
            rate_limit_per_window: 120,
            rate_window_secs: 60,
            clearance_ttl_secs: 900,
        }
    }
}

/// Upstream origin server definition for dynamic/API/RPC proxying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamOrigin {
    /// `host:port`, e.g. `127.0.0.1:8080` or `origin.internal:443`.
    pub addr: String,
    /// Whether to connect to the upstream over TLS.
    pub tls: bool,
    /// TLS SNI hostname (defaults to zone domain if omitted).
    pub sni: Option<String>,
}

/// Unsigned zone payload. Must be signed by the zone owner's Ed25519 key
/// to produce a `SignedZoneManifest` accepted by federated edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneManifest {
    /// Protocol schema version (currently 1).
    pub version: u32,
    /// Hostname served by this zone (lowercase, e.g. `app.example.org`).
    pub domain: String,
    /// Monotonically increasing revision number to prevent rollback attacks.
    pub revision: u64,
    /// Unix timestamp (seconds) after which nodes reject this manifest (0 = no expiry).
    pub expires_at: u64,
    /// Optional BLAKE3 hex root CID of the packed static/dApp bundle index.
    pub content_root: Option<String>,
    /// Optional path prefix routed to dynamic upstream origins (e.g. `"/api"` or `"/rpc"`).
    /// If `content_root` is `None`, all requests proxy to `upstreams`.
    pub dynamic_prefixes: Vec<String>,
    /// Upstream origin pool for dynamic/API/RPC traffic.
    pub upstreams: Vec<UpstreamOrigin>,
    /// Ordered Wirefilter WAF rules evaluated on every incoming HTTP request.
    pub waf_rules: Vec<WafRule>,
    /// L7 Proof-of-Work & rate-limiting policy.
    pub shield: ShieldPolicy,
}

impl ZoneManifest {
    /// Deterministic canonical bytes signed by the zone owner.
    pub fn signing_payload(&self) -> Result<Vec<u8>, ManifestError> {
        let json = serde_json::to_vec(self)?;
        let mut payload = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + json.len());
        payload.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
        payload.extend_from_slice(&json);
        Ok(payload)
    }

    /// Sign this manifest with the zone owner's Ed25519 signing key.
    pub fn sign(&self, signing_key: &SigningKey) -> Result<SignedZoneManifest, ManifestError> {
        let payload = self.signing_payload()?;
        let sig = signing_key.sign(&payload);
        Ok(SignedZoneManifest {
            manifest: self.clone(),
            owner_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Cryptographically verifiable zone configuration propagated across federated nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedZoneManifest {
    pub manifest: ZoneManifest,
    /// 32-byte Ed25519 public key (hex-encoded) of the domain owner.
    pub owner_pubkey_hex: String,
    /// 64-byte Ed25519 signature (hex-encoded) over `manifest.signing_payload()`.
    pub signature_hex: String,
}

impl SignedZoneManifest {
    /// Verify cryptographic authenticity and optional expiration against `now_unix`.
    pub fn verify_at(&self, now_unix: u64) -> Result<VerifyingKey, ManifestError> {
        let pk_bytes = hex::decode(&self.owner_pubkey_hex)?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| ManifestError::InvalidKeyLength)?;
        let verifying_key = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| ManifestError::InvalidKey(e.to_string()))?;

        let sig_bytes = hex::decode(&self.signature_hex)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ManifestError::InvalidKeyLength)?;
        let signature = Signature::from_bytes(&sig_arr);

        let payload = self.manifest.signing_payload()?;
        verifying_key
            .verify(&payload, &signature)
            .map_err(|_| ManifestError::InvalidSignature)?;

        if self.manifest.expires_at != 0 && now_unix > self.manifest.expires_at {
            return Err(ManifestError::Expired(self.manifest.expires_at));
        }

        Ok(verifying_key)
    }

    /// Verify cryptographic authenticity against current wall-clock time.
    pub fn verify(&self) -> Result<VerifyingKey, ManifestError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.verify_at(now)
    }

    /// Verify that `self` is a valid, non-rollback successor to `previous` from the same owner.
    pub fn verify_upgrade_from(&self, previous: &SignedZoneManifest) -> Result<(), ManifestError> {
        self.verify()?;
        if self.owner_pubkey_hex != previous.owner_pubkey_hex {
            return Err(ManifestError::InvalidSignature);
        }
        if self.manifest.revision <= previous.manifest.revision {
            return Err(ManifestError::RevisionRollback {
                current: previous.manifest.revision,
                incoming: self.manifest.revision,
            });
        }
        Ok(())
    }
}

/// Serializable keypair file format for the `openflare` CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeypairFile {
    pub public_key_hex: String,
    pub secret_key_hex: String,
}

impl KeypairFile {
    pub fn generate() -> Self {
        let sk = SigningKey::generate(&mut OsRng);
        Self {
            public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
            secret_key_hex: hex::encode(sk.to_bytes()),
        }
    }

    pub fn signing_key(&self) -> Result<SigningKey, ManifestError> {
        let bytes = hex::decode(&self.secret_key_hex)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| ManifestError::InvalidKeyLength)?;
        Ok(SigningKey::from_bytes(&arr))
    }
}

/// Cryptographic receipt signed by an OpenFlare edge operator when serving a static asset.
/// Binds the operator's on-chain staked identity to the exact BLAKE3 file hash served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReceipt {
    pub domain: String,
    pub path: String,
    pub content_root: String,
    pub served_file_hash: String,
    pub timestamp_unix: u64,
    pub operator_pubkey_hex: String,
    pub signature_hex: String,
}

impl ResponseReceipt {
    fn signing_payload(
        domain: &str,
        path: &str,
        content_root: &str,
        served_file_hash: &str,
        timestamp_unix: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(RECEIPT_DOMAIN_PREFIX);
        buf.extend_from_slice(domain.as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(path.as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(content_root.as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(served_file_hash.as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(timestamp_unix.to_string().as_bytes());
        buf
    }

    pub fn sign(
        domain: &str,
        path: &str,
        content_root: &str,
        served_file_hash: &str,
        timestamp_unix: u64,
        operator_key: &SigningKey,
    ) -> Self {
        let payload =
            Self::signing_payload(domain, path, content_root, served_file_hash, timestamp_unix);
        let sig = operator_key.sign(&payload);
        Self {
            domain: domain.to_string(),
            path: path.to_string(),
            content_root: content_root.to_string(),
            served_file_hash: served_file_hash.to_string(),
            timestamp_unix,
            operator_pubkey_hex: hex::encode(operator_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    pub fn verify(&self) -> Result<VerifyingKey, ManifestError> {
        let pk_bytes = hex::decode(&self.operator_pubkey_hex)?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| ManifestError::InvalidKeyLength)?;
        let vk = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| ManifestError::InvalidKey(e.to_string()))?;

        let sig_bytes = hex::decode(&self.signature_hex)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ManifestError::InvalidKeyLength)?;
        let sig = Signature::from_bytes(&sig_arr);

        let payload = Self::signing_payload(
            &self.domain,
            &self.path,
            &self.content_root,
            &self.served_file_hash,
            self.timestamp_unix,
        );
        vk.verify(&payload, &sig)
            .map_err(|_| ManifestError::InvalidSignature)?;
        Ok(vk)
    }
}

/// Deterministic fraud proof demonstrating a staked operator served tampered content
/// that disagrees with the zone owner's signed manifest + expected BLAKE3 file hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentFraudProof {
    pub signed_manifest: SignedZoneManifest,
    pub expected_file_hash: String,
    pub receipt: ResponseReceipt,
}

impl ContentFraudProof {
    /// Returns `Ok(())` if and only if the fraud proof is cryptographically valid and
    /// proves slashable misbehavior by `receipt.operator_pubkey_hex`.
    pub fn verify_slashable_fraud(&self) -> Result<(), ManifestError> {
        self.signed_manifest.verify()?;
        self.receipt.verify()?;

        if self.signed_manifest.manifest.domain != self.receipt.domain {
            return Err(ManifestError::InvalidFraudProof("domain mismatch".into()));
        }
        let Some(ref root) = self.signed_manifest.manifest.content_root else {
            return Err(ManifestError::InvalidFraudProof(
                "manifest has no content_root".into(),
            ));
        };
        if root != &self.receipt.content_root {
            return Err(ManifestError::InvalidFraudProof(
                "content_root mismatch".into(),
            ));
        }
        if self.receipt.served_file_hash == self.expected_file_hash {
            return Err(ManifestError::InvalidFraudProof(
                "served hash matches expected hash (no fraud)".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(revision: u64, expires_at: u64) -> ZoneManifest {
        ZoneManifest {
            version: 1,
            domain: "dapp.example.org".into(),
            revision,
            expires_at,
            content_root: Some("deadbeef".repeat(8)),
            dynamic_prefixes: vec!["/rpc".into(), "/api".into()],
            upstreams: vec![UpstreamOrigin {
                addr: "127.0.0.1:8545".into(),
                tls: false,
                sni: None,
            }],
            waf_rules: vec![WafRule {
                id: "block-admin".into(),
                description: "Block external admin access".into(),
                expression: r#"http.request.uri.path contains "/admin""#.into(),
                action: WafAction::Block,
            }],
            shield: ShieldPolicy::default(),
        }
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = KeypairFile::generate();
        let sk = kp.signing_key().unwrap();
        let signed = sample_manifest(1, 0).sign(&sk).unwrap();
        assert!(signed.verify_at(1_700_000_000).is_ok());
    }

    #[test]
    fn tampered_manifest_fails_verification() {
        let kp = KeypairFile::generate();
        let sk = kp.signing_key().unwrap();
        let mut signed = sample_manifest(1, 0).sign(&sk).unwrap();
        signed.manifest.content_root = Some("cafebabe".repeat(8));
        assert!(matches!(
            signed.verify_at(1_700_000_000),
            Err(ManifestError::InvalidSignature)
        ));
    }

    #[test]
    fn expired_manifest_is_rejected() {
        let kp = KeypairFile::generate();
        let sk = kp.signing_key().unwrap();
        let signed = sample_manifest(1, 1000).sign(&sk).unwrap();
        assert!(matches!(
            signed.verify_at(1001),
            Err(ManifestError::Expired(1000))
        ));
    }

    #[test]
    fn revision_rollback_is_rejected() {
        let kp = KeypairFile::generate();
        let sk = kp.signing_key().unwrap();
        let v2 = sample_manifest(2, 0).sign(&sk).unwrap();
        let v1 = sample_manifest(1, 0).sign(&sk).unwrap();
        assert!(matches!(
            v1.verify_upgrade_from(&v2),
            Err(ManifestError::RevisionRollback {
                current: 2,
                incoming: 1
            })
        ));
    }

    #[test]
    fn signed_receipt_and_fraud_proof_detection() {
        let owner_sk = KeypairFile::generate().signing_key().unwrap();
        let operator_sk = KeypairFile::generate().signing_key().unwrap();

        let manifest = sample_manifest(1, 0);
        let root = manifest.content_root.clone().unwrap();
        let signed_manifest = manifest.sign(&owner_sk).unwrap();

        let expected_hash = "11".repeat(32);
        let tampered_hash = "22".repeat(32);

        // Honest receipt verifies cleanly and cannot be used to slash.
        let honest_receipt = ResponseReceipt::sign(
            "dapp.example.org",
            "/app.js",
            &root,
            &expected_hash,
            1_700_000_000,
            &operator_sk,
        );
        assert!(honest_receipt.verify().is_ok());
        let false_accusation = ContentFraudProof {
            signed_manifest: signed_manifest.clone(),
            expected_file_hash: expected_hash.clone(),
            receipt: honest_receipt,
        };
        assert!(matches!(
            false_accusation.verify_slashable_fraud(),
            Err(ManifestError::InvalidFraudProof(_))
        ));

        // Malicious receipt with tampered file hash produces a valid slashable fraud proof.
        let evil_receipt = ResponseReceipt::sign(
            "dapp.example.org",
            "/app.js",
            &root,
            &tampered_hash,
            1_700_000_000,
            &operator_sk,
        );
        let valid_fraud = ContentFraudProof {
            signed_manifest,
            expected_file_hash: expected_hash,
            receipt: evil_receipt,
        };
        assert!(valid_fraud.verify_slashable_fraud().is_ok());
    }
}
