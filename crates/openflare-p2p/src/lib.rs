use async_trait::async_trait;
use bytes::Bytes;
use openflare_content::{blake3_hex, validate_cid, ChunkPeer, ContentError};
use openflare_manifest::SignedZoneManifest;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use tracing::{info, warn};

/// Gossip message exchanged between federated OpenFlare peers (transport-agnostic;
/// ready for `iroh-gossip` / `libp2p` GossipSub in Phase 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GossipMessage {
    /// Broadcast a newly signed ZoneManifest revision across the operator mesh.
    ManifestUpdate { signed_manifest: SignedZoneManifest },
    /// Announce an operator endpoint and its Ed25519 identity pubkey.
    PeerAnnounce {
        operator_pubkey_hex: String,
        endpoint_url: String,
    },
}

#[derive(Debug, Clone)]
pub struct PeerStatus {
    pub url: String,
    pub score: i32,
    pub banned: bool,
    pub served_chunks: u64,
}

/// Low-level chunk fetch transport abstraction so `ReputationChunkPeer` works
/// over HTTP peer mesh (v0.1/v0.2), `iroh` QUIC blobs, or mock test peers.
#[async_trait]
pub trait RawChunkTransport: Send + Sync {
    async fn fetch_raw(&self, peer_url: &str, cid: &str) -> Result<Bytes, ContentError>;
}

/// Default HTTP peer transport fetching `/__openflare/chunk/{cid}` from sibling nodes.
pub struct HttpChunkTransport {
    client: reqwest::Client,
}

impl Default for HttpChunkTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpChunkTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("reqwest client");
        Self { client }
    }
}

#[async_trait]
impl RawChunkTransport for HttpChunkTransport {
    async fn fetch_raw(&self, peer_url: &str, cid: &str) -> Result<Bytes, ContentError> {
        let base = peer_url.trim_end_matches('/');
        let url = format!("{base}/__openflare/chunk/{cid}");
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| ContentError::PeerError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ContentError::NotFound(cid.to_string()));
        }
        resp.bytes()
            .await
            .map_err(|e| ContentError::PeerError(e.to_string()))
    }
}

/// Reputation-scored P2P chunk fetcher implementing `openflare_content::ChunkPeer`.
///
/// Security invariant:
/// - Peers are queried in descending reputation order.
/// - Every returned chunk is hashed with BLAKE3 and checked against `cid`.
/// - Any peer returning corrupted/tampered bytes is **immediately banned** so
///   Sybil nodes attempting content poisoning are permanently evicted after 1 bad chunk.
pub struct ReputationChunkPeer<T: RawChunkTransport = HttpChunkTransport> {
    peers: Mutex<HashMap<String, PeerStatus>>,
    transport: T,
}

impl ReputationChunkPeer<HttpChunkTransport> {
    pub fn new_http(peer_urls: Vec<String>) -> Self {
        Self::with_transport(peer_urls, HttpChunkTransport::new())
    }
}

impl<T: RawChunkTransport> ReputationChunkPeer<T> {
    pub fn with_transport(peer_urls: Vec<String>, transport: T) -> Self {
        let mut map = HashMap::new();
        for url in peer_urls {
            map.insert(
                url.clone(),
                PeerStatus {
                    url,
                    score: 100,
                    banned: false,
                    served_chunks: 0,
                },
            );
        }
        Self {
            peers: Mutex::new(map),
            transport,
        }
    }

    pub fn add_peer(&self, url: String) {
        let mut guard = self.peers.lock().expect("peer lock");
        guard.entry(url.clone()).or_insert(PeerStatus {
            url,
            score: 100,
            banned: false,
            served_chunks: 0,
        });
    }

    pub fn snapshot(&self) -> Vec<PeerStatus> {
        let guard = self.peers.lock().expect("peer lock");
        guard.values().cloned().collect()
    }

    fn ordered_active_peers(&self) -> Vec<String> {
        let guard = self.peers.lock().expect("peer lock");
        let mut active: Vec<&PeerStatus> = guard.values().filter(|p| !p.banned).collect();
        active.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.url.cmp(&b.url)));
        active.into_iter().map(|p| p.url.clone()).collect()
    }

    fn reward_peer(&self, url: &str) {
        let mut guard = self.peers.lock().expect("peer lock");
        if let Some(p) = guard.get_mut(url) {
            p.score = (p.score + 5).min(500);
            p.served_chunks = p.served_chunks.saturating_add(1);
        }
    }

    fn penalize_failure(&self, url: &str) {
        let mut guard = self.peers.lock().expect("peer lock");
        if let Some(p) = guard.get_mut(url) {
            p.score = (p.score - 15).max(-100);
        }
    }

    fn ban_peer(&self, url: &str) {
        let mut guard = self.peers.lock().expect("peer lock");
        if let Some(p) = guard.get_mut(url) {
            p.banned = true;
            p.score = i32::MIN;
        }
    }
}

#[async_trait]
impl<T: RawChunkTransport> ChunkPeer for ReputationChunkPeer<T> {
    async fn fetch_chunk(&self, cid: &str) -> Result<Bytes, ContentError> {
        validate_cid(cid)?;
        let candidates = self.ordered_active_peers();
        for peer_url in candidates {
            match self.transport.fetch_raw(&peer_url, cid).await {
                Ok(bytes) => {
                    let actual = blake3_hex(&bytes);
                    if actual == cid {
                        self.reward_peer(&peer_url);
                        return Ok(bytes);
                    }
                    warn!(
                        "Banning malicious/corrupt peer {peer_url}: expected chunk {cid}, got {actual}"
                    );
                    self.ban_peer(&peer_url);
                }
                Err(err) => {
                    info!("Peer {peer_url} did not serve chunk {cid}: {err}");
                    self.penalize_failure(&peer_url);
                }
            }
        }
        Err(ContentError::NotFound(cid.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTransport {
        honest_bytes: Bytes,
    }

    #[async_trait]
    impl RawChunkTransport for MockTransport {
        async fn fetch_raw(&self, peer_url: &str, _cid: &str) -> Result<Bytes, ContentError> {
            if peer_url == "http://evil-peer" {
                Ok(Bytes::from_static(b"TAMPERED MALICIOUS JS"))
            } else {
                Ok(self.honest_bytes.clone())
            }
        }
    }

    #[tokio::test]
    async fn bans_malicious_peer_and_fails_over_to_honest_peer() {
        let payload = Bytes::from_static(b"console.log('verified');");
        let cid = blake3_hex(&payload);

        let peer_pool = ReputationChunkPeer::with_transport(
            vec!["http://evil-peer".into(), "http://honest-peer".into()],
            MockTransport {
                honest_bytes: payload.clone(),
            },
        );

        let fetched = peer_pool.fetch_chunk(&cid).await.unwrap();
        assert_eq!(fetched, payload);

        let snap = peer_pool.snapshot();
        let evil = snap.iter().find(|p| p.url == "http://evil-peer").unwrap();
        let honest = snap.iter().find(|p| p.url == "http://honest-peer").unwrap();
        assert!(evil.banned);
        assert!(!honest.banned);
        assert_eq!(honest.served_chunks, 1);
    }
}
