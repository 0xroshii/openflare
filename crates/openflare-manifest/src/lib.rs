use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Domain separation prefix prevents cross-protocol signature replay.
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"openflare-zone-manifest-v1\n";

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
}
