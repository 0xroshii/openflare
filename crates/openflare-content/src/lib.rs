use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

/// Deterministic chunk size (256 KiB) for P2P Merkle verification & replication.
pub const CHUNK_SIZE: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum ContentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid content ID: {0}")]
    InvalidCid(String),
    #[error("chunk not found: {0}")]
    NotFound(String),
    #[error("content hash mismatch for {expected}: computed {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("peer fetch failed: {0}")]
    PeerError(String),
}

/// Content-addressed metadata for a single file inside a packed static/dApp bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEntry {
    /// BLAKE3 hex hash of the full reconstructed file bytes.
    pub file_hash: String,
    /// Total file size in bytes.
    pub size: u64,
    /// MIME type inferred at pack time.
    pub content_type: String,
    /// Ordered list of 256 KiB chunk CIDs (BLAKE3 hex digests).
    pub chunks: Vec<String>,
}

/// Deterministic content-addressed bundle index.
/// Its canonical JSON BLAKE3 digest is the `content_root` pinned inside `ZoneManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndex {
    pub version: u32,
    /// Normalized URL path (e.g. `"/index.html"`, `"/assets/app.js"`) -> entry.
    pub files: BTreeMap<String, AssetEntry>,
}

#[derive(Debug, Clone)]
pub struct VerifiedAsset {
    pub path: String,
    pub content_type: String,
    pub file_hash: String,
    pub body: Bytes,
}

/// Pluggable peer transport for pulling missing content-addressed chunks from sibling
/// federated edge nodes (v1 HTTP peer mesh; Phase 2 `iroh` / `libp2p` P2P swarm).
#[async_trait]
pub trait ChunkPeer: Send + Sync {
    async fn fetch_chunk(&self, cid: &str) -> Result<Bytes, ContentError>;
}

/// HTTP peer fetcher that queries a list of federated OpenFlare sibling nodes
/// and rejects any peer whose returned bytes do not match the expected BLAKE3 CID.
pub struct HttpPeerPool {
    peers: Vec<String>,
    client: reqwest::Client,
}

impl HttpPeerPool {
    pub fn new(peers: Vec<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("reqwest client");
        Self { peers, client }
    }
}

#[async_trait]
impl ChunkPeer for HttpPeerPool {
    async fn fetch_chunk(&self, cid: &str) -> Result<Bytes, ContentError> {
        validate_cid(cid)?;
        for peer in &self.peers {
            let base = peer.trim_end_matches('/');
            let url = format!("{base}/__openflare/chunk/{cid}");
            if let Ok(resp) = self.client.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(bytes) = resp.bytes().await {
                        let actual = blake3_hex(&bytes);
                        if actual == cid {
                            return Ok(bytes);
                        }
                        // Malicious or corrupted peer response: ignore and try next peer.
                    }
                }
            }
        }
        Err(ContentError::NotFound(cid.to_string()))
    }
}

/// Local disk content-addressed chunk store with cryptographic BLAKE3 verification.
#[derive(Clone)]
pub struct ContentStore {
    root_dir: PathBuf,
}

impl ContentStore {
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self, ContentError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(root_dir.join("chunks"))?;
        Ok(Self { root_dir })
    }

    fn chunk_path(&self, cid: &str) -> Result<PathBuf, ContentError> {
        validate_cid(cid)?;
        Ok(self.root_dir.join("chunks").join(&cid[..2]).join(cid))
    }

    /// Store raw bytes and return their BLAKE3 hex CID.
    pub fn put_chunk(&self, data: &[u8]) -> Result<String, ContentError> {
        let cid = blake3_hex(data);
        let path = self.chunk_path(&cid)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            fs::write(path, data)?;
        }
        Ok(cid)
    }

    /// Read a local chunk and strictly verify its BLAKE3 hash before returning.
    pub fn get_chunk_local(&self, cid: &str) -> Result<Bytes, ContentError> {
        let path = self.chunk_path(cid)?;
        if !path.exists() {
            return Err(ContentError::NotFound(cid.to_string()));
        }
        let data = fs::read(path)?;
        verify_bytes(cid, &data)?;
        Ok(Bytes::from(data))
    }

    /// Fetch a chunk from local store, falling back to federated peers on cache miss.
    /// Every fetched chunk is BLAKE3-verified before being cached locally.
    pub async fn get_chunk_or_fetch(
        &self,
        cid: &str,
        peer: Option<&dyn ChunkPeer>,
    ) -> Result<Bytes, ContentError> {
        match self.get_chunk_local(cid) {
            Ok(bytes) => Ok(bytes),
            Err(ContentError::NotFound(_)) => {
                let Some(peer) = peer else {
                    return Err(ContentError::NotFound(cid.to_string()));
                };
                let fetched = peer.fetch_chunk(cid).await?;
                verify_bytes(cid, &fetched)?;
                self.put_chunk(&fetched)?;
                Ok(fetched)
            }
            Err(other) => Err(other),
        }
    }

    /// Pack a static website / dApp directory into content-addressed chunks and return
    /// `(bundle_root_cid, BundleIndex)`.
    pub fn pack_directory(&self, source_dir: &Path) -> Result<(String, BundleIndex), ContentError> {
        let mut files = BTreeMap::new();

        for entry in WalkDir::new(source_dir).follow_links(false) {
            let entry = entry.map_err(|e| std::io::Error::other(e.to_string()))?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(source_dir)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let url_path = format!(
                "/{}",
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/")
            );

            let bytes = fs::read(entry.path())?;
            let file_hash = blake3_hex(&bytes);
            let mut chunks = Vec::new();
            if bytes.is_empty() {
                chunks.push(self.put_chunk(&[])?);
            } else {
                for slice in bytes.chunks(CHUNK_SIZE) {
                    chunks.push(self.put_chunk(slice)?);
                }
            }

            let content_type = mime_guess::from_path(entry.path())
                .first_or_octet_stream()
                .essence_str()
                .to_string();

            files.insert(
                url_path,
                AssetEntry {
                    file_hash,
                    size: bytes.len() as u64,
                    content_type,
                    chunks,
                },
            );
        }

        let index = BundleIndex { version: 1, files };
        let index_bytes = serde_json::to_vec(&index)?;
        let root_cid = self.put_chunk(&index_bytes)?;
        Ok((root_cid, index))
    }

    /// Resolve and cryptographically verify a static asset from `bundle_root_cid` for `url_path`.
    pub async fn get_verified_asset(
        &self,
        bundle_root_cid: &str,
        url_path: &str,
        peer: Option<&dyn ChunkPeer>,
    ) -> Result<Option<VerifiedAsset>, ContentError> {
        let index_bytes = self.get_chunk_or_fetch(bundle_root_cid, peer).await?;
        let index: BundleIndex = serde_json::from_slice(&index_bytes)?;

        let normalized = if url_path == "/" || url_path.is_empty() {
            "/index.html".to_string()
        } else if url_path.ends_with('/') {
            format!("{url_path}index.html")
        } else {
            url_path.to_string()
        };

        let entry = match index.files.get(&normalized) {
            Some(e) => e,
            None => return Ok(None),
        };

        let mut assembled = Vec::with_capacity(entry.size as usize);
        for chunk_cid in &entry.chunks {
            let chunk = self.get_chunk_or_fetch(chunk_cid, peer).await?;
            assembled.extend_from_slice(&chunk);
        }
        verify_bytes(&entry.file_hash, &assembled)?;

        Ok(Some(VerifiedAsset {
            path: normalized,
            content_type: entry.content_type.clone(),
            file_hash: entry.file_hash.clone(),
            body: Bytes::from(assembled),
        }))
    }
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub fn validate_cid(cid: &str) -> Result<(), ContentError> {
    if cid.len() != 64 || !cid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ContentError::InvalidCid(cid.to_string()));
    }
    Ok(())
}

fn verify_bytes(expected_cid: &str, data: &[u8]) -> Result<(), ContentError> {
    let actual = blake3_hex(data);
    if actual != expected_cid {
        return Err(ContentError::HashMismatch {
            expected: expected_cid.to_string(),
            actual,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockPeer {
        source: ContentStore,
        corrupt: bool,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ChunkPeer for MockPeer {
        async fn fetch_chunk(&self, cid: &str) -> Result<Bytes, ContentError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut bytes = self.source.get_chunk_local(cid)?.to_vec();
            if self.corrupt && !bytes.is_empty() {
                bytes[0] ^= 0xff;
            }
            Ok(Bytes::from(bytes))
        }
    }

    #[tokio::test]
    async fn pack_and_peer_replicate_with_blake3_verification() {
        let tmp = std::env::temp_dir().join(format!("openflare-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let site_dir = tmp.join("site");
        fs::create_dir_all(&site_dir).unwrap();
        fs::write(site_dir.join("index.html"), b"<h1>Verified dApp</h1>").unwrap();

        let store_a = ContentStore::new(tmp.join("store_a")).unwrap();
        let store_b = ContentStore::new(tmp.join("store_b")).unwrap();

        let (root_cid, _index) = store_a.pack_directory(&site_dir).unwrap();

        // Store B starts empty and fetches verified chunks from Peer A.
        let peer_ok = MockPeer {
            source: store_a.clone(),
            corrupt: false,
            calls: AtomicUsize::new(0),
        };
        let asset = store_b
            .get_verified_asset(&root_cid, "/", Some(&peer_ok))
            .await
            .unwrap()
            .expect("index.html should resolve");
        assert_eq!(asset.body.as_ref(), b"<h1>Verified dApp</h1>");
        assert!(peer_ok.calls.load(Ordering::SeqCst) >= 2);

        // Corrupt peer must be rejected by BLAKE3 verification.
        let store_c = ContentStore::new(tmp.join("store_c")).unwrap();
        let peer_evil = MockPeer {
            source: store_a,
            corrupt: true,
            calls: AtomicUsize::new(0),
        };
        let res = store_c
            .get_verified_asset(&root_cid, "/", Some(&peer_evil))
            .await;
        assert!(matches!(res, Err(ContentError::HashMismatch { .. })));

        let _ = fs::remove_dir_all(&tmp);
    }
}
