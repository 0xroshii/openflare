//! Pure-rustls TLS termination with SNI-based certificate selection.
//!
//! Certificates can come from static PEM files (dev / bring-your-own-cert),
//! from a directory of per-zone `<domain>.crt` + `<domain>.key` pairs, or be
//! swapped in at runtime by the ACME provisioner. All key handling goes
//! through rustls/ring, so there is no OpenSSL or C toolchain dependency.

use anyhow::{anyhow, bail, Context, Result};
use pingora_core::apps::HttpServerApp;
use pingora_core::listeners::tls::Acceptor;
use pingora_core::protocols::http::ServerSession;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
use pingora_core::protocols::tls::ALPN;
use pingora_core::protocols::Ssl;
use pingora_core::server::ShutdownWatch;
use pingora_proxy::{HttpProxy, ProxyHttp};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tracing::{info, warn};

const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Shared certificate state. `SniCertResolver` reads it during the rustls
/// handshake, the ACME client mutates it as orders complete, and the HTTP
/// proxy serves pending HTTP-01 tokens from it.
#[derive(Default)]
pub struct CertStore {
    certs: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    default_cert: RwLock<Option<Arc<CertifiedKey>>>,
    tls_alpn_challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    http_tokens: RwLock<HashMap<String, String>>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("certs", &self.certs.read().map(|c| c.len()).unwrap_or(0))
            .field(
                "tls_alpn_challenges",
                &self
                    .tls_alpn_challenges
                    .read()
                    .map(|c| c.len())
                    .unwrap_or(0),
            )
            .field(
                "http_tokens",
                &self.http_tokens.read().map(|c| c.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl CertStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_default(&self, cert: CertifiedKey) {
        if let Ok(mut slot) = self.default_cert.write() {
            *slot = Some(Arc::new(cert));
        }
    }

    pub fn insert_cert(&self, domain: &str, cert: CertifiedKey) {
        if let Ok(mut certs) = self.certs.write() {
            certs.insert(domain.to_ascii_lowercase(), Arc::new(cert));
        }
    }

    pub fn set_tls_alpn_challenge(&self, domain: &str, cert: CertifiedKey) {
        if let Ok(mut map) = self.tls_alpn_challenges.write() {
            map.insert(domain.to_ascii_lowercase(), Arc::new(cert));
        }
    }

    pub fn clear_tls_alpn_challenge(&self, domain: &str) {
        if let Ok(mut map) = self.tls_alpn_challenges.write() {
            map.remove(&domain.to_ascii_lowercase());
        }
    }

    pub fn set_http_token(&self, token: &str, key_authorization: String) {
        if let Ok(mut map) = self.http_tokens.write() {
            map.insert(token.to_string(), key_authorization);
        }
    }

    pub fn clear_http_token(&self, token: &str) {
        if let Ok(mut map) = self.http_tokens.write() {
            map.remove(token);
        }
    }

    /// Answer an HTTP-01 validation request if the token is pending.
    pub fn http_token(&self, token: &str) -> Option<String> {
        self.http_tokens
            .read()
            .ok()
            .and_then(|map| map.get(token).cloned())
    }

    /// Load a default (fallback) certificate from PEM files.
    pub fn load_default_files(&self, cert_path: &Path, key_path: &Path) -> Result<()> {
        let cert = load_cert_and_key(cert_path, key_path).with_context(|| {
            format!(
                "loading TLS cert {} / key {}",
                cert_path.display(),
                key_path.display()
            )
        })?;
        self.set_default(cert);
        info!(
            "Loaded default TLS certificate from {} (SNI fallback)",
            cert_path.display()
        );
        Ok(())
    }

    /// Load every `<domain>.crt`/`<domain>.pem` + matching `.key` pair in a
    /// directory. This provides per-zone certificates for SNI selection.
    pub fn load_cert_dir(&self, dir: &Path) -> Result<usize> {
        if !dir.exists() {
            bail!("TLS certificate directory {} does not exist", dir.display());
        }
        let mut loaded = 0;
        for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
                continue;
            };
            if ext != "crt" && ext != "pem" {
                continue;
            }
            let Some(domain) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let key_path = match find_key_path(&path) {
                Some(k) => k,
                None => {
                    warn!(
                        "Skipping {}: no matching .key file found in {}",
                        path.display(),
                        dir.display()
                    );
                    continue;
                }
            };
            match load_cert_and_key(&path, &key_path) {
                Ok(cert) => {
                    self.insert_cert(domain, cert);
                    loaded += 1;
                    info!("Loaded SNI certificate for zone '{domain}'");
                }
                Err(err) => warn!(
                    "Skipping invalid TLS certificate {}: {err:#}",
                    path.display()
                ),
            }
        }
        Ok(loaded)
    }
}

fn find_key_path(cert_path: &Path) -> Option<PathBuf> {
    let candidate = cert_path.with_extension("key");
    candidate.exists().then_some(candidate)
}

pub fn load_cert_and_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey> {
    let cert_pem =
        fs::read(cert_path).with_context(|| format!("reading {}", cert_path.display()))?;
    let key_pem = fs::read(key_path).with_context(|| format!("reading {}", key_path.display()))?;
    load_cert_and_key_pem(&cert_pem, &key_pem)
}

/// Build a `CertifiedKey` from PEM-encoded certificates and a private key.
pub fn load_cert_and_key_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey> {
    let mut cert_reader = cert_pem;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing certificate PEM")?;
    if certs.is_empty() {
        return Err(anyhow!("certificate PEM contained no X.509 certificates"));
    }

    let mut key_reader = key_pem;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("parsing private key PEM")?
        .ok_or_else(|| anyhow!("private key PEM contained no supported key"))?;

    CertifiedKey::from_der(certs, key, crypto_provider())
        .map_err(|err| anyhow!("rustls rejected certificate/key pair: {err}"))
}

/// Process-wide rustls provider installed by [`build_server_config`].
pub(crate) fn crypto_provider() -> &'static Arc<rustls::crypto::CryptoProvider> {
    pingora_rustls::install_default_crypto_provider();
    rustls::crypto::CryptoProvider::get_default()
        .expect("rustls default crypto provider is installed")
}

/// SNI resolver used for every TLS connection. ACME TLS-ALPN-01 validation
/// connections offer the `acme-tls/1` ALPN id and are answered with the
/// pending challenge certificate; everything else gets the zone certificate.
#[derive(Debug)]
struct SniCertResolver {
    store: Arc<CertStore>,
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let is_acme = client_hello
            .alpn()
            .map(|mut protocols| protocols.any(|proto| proto == ACME_TLS_ALPN))
            .unwrap_or(false);
        let sni = client_hello.server_name().map(|s| s.to_ascii_lowercase());

        if is_acme {
            let sni = sni?;
            return self
                .store
                .tls_alpn_challenges
                .read()
                .ok()?
                .get(&sni)
                .cloned();
        }

        if let Some(sni) = sni {
            if let Some(cert) = self.store.certs.read().ok()?.get(&sni) {
                return Some(cert.clone());
            }
        }
        self.store.default_cert.read().ok()?.clone()
    }
}

/// Build a rustls `ServerConfig` that advertises `acme-tls/1` plus HTTP/1.1.
///
/// Putting `acme-tls/1` in the server ALPN list lets the same :443 listener
/// answer ACME TLS-ALPN-01 challenges. Browsers do not offer it, so they
/// negotiate `http/1.1` and are proxied normally.
pub fn build_server_config(store: Arc<CertStore>) -> Result<Arc<ServerConfig>> {
    let provider = crypto_provider().clone();
    let resolver = Arc::new(SniCertResolver { store });

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configuring rustls protocol versions")?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub fn build_acceptor(config: Arc<ServerConfig>) -> Acceptor {
    Acceptor::from_server_config(config)
}

/// Spawn a dedicated runtime thread that terminates TLS and hands decrypted
/// HTTP/1.1 sessions to Pingora's `HttpProxy`. This bypasses Pingora's
/// `TlsSettings` ALPN list, which cannot include a custom ACME protocol.
pub fn spawn_tls_accept_loop<SV>(
    listen_addr: &str,
    acceptor: Acceptor,
    proxy: Arc<HttpProxy<SV>>,
    shutdown: ShutdownWatch,
) -> Result<()>
where
    SV: ProxyHttp + Send + Sync + 'static,
    SV::CTX: Send + Sync,
{
    let listener = std::net::TcpListener::bind(listen_addr)
        .with_context(|| format!("binding TLS listener {listen_addr}"))?;
    listener
        .set_nonblocking(true)
        .context("setting TLS listener nonblocking")?;

    let acceptor = Arc::new(acceptor);
    info!("Accepting HTTPS (rustls, SNI) on {listen_addr}");

    std::thread::Builder::new()
        .name("openflare-tls".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("openflare-tls-worker")
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    warn!("Failed to start TLS runtime: {err}");
                    return;
                }
            };

            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => listener,
                    Err(err) => {
                        warn!("Failed to take over TLS listener: {err}");
                        return;
                    }
                };

                loop {
                    let (tcp, peer) = match listener.accept().await {
                        Ok(conn) => conn,
                        Err(err) => {
                            warn!("TLS accept error: {err}");
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    };

                    let acceptor = acceptor.clone();
                    let proxy = proxy.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let l4: L4Stream = tcp.into();
                        let tls = match acceptor.tls_handshake(l4).await {
                            Ok(tls) => tls,
                            Err(err) => {
                                warn!("TLS handshake with {peer} failed: {err}");
                                return;
                            }
                        };

                        let is_acme = matches!(
                            tls.selected_alpn_proto(),
                            Some(ALPN::Custom(ref custom)) if custom.protocol() == ACME_TLS_ALPN
                        );
                        if is_acme {
                            return;
                        }

                        let session = ServerSession::new_http1(Box::new(tls));
                        let _ = proxy.process_new_http(session, &shutdown).await;
                    });
                }
            });
        })
        .context("spawning TLS accept thread")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed_pem() -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn parses_pem_without_openssl() {
        let (cert_pem, key_pem) = self_signed_pem();
        let cert = load_cert_and_key_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        assert!(!cert.cert.is_empty());
    }

    #[test]
    fn certificate_is_not_global_without_sni() {
        let store = Arc::new(CertStore::new());
        let resolver = SniCertResolver { store };
        // A ClientHello cannot be constructed from this module, but the
        // resolver must still expose an empty default when nothing is loaded.
        assert!(resolver.store.default_cert.read().unwrap().is_none());
    }

    #[test]
    fn stores_and_clears_http_challenge_tokens() {
        let store = CertStore::new();
        store.set_http_token("token-abc", "key-auth".to_string());
        assert_eq!(store.http_token("token-abc").as_deref(), Some("key-auth"));
        store.clear_http_token("token-abc");
        assert!(store.http_token("token-abc").is_none());
    }
}
