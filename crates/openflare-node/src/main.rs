mod acme;
mod tls;

use acme::{AcmeChallenge, AcmeSettings};
use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use clap::Parser;
use openflare_content::{ChunkPeer, ContentStore};
use openflare_manifest::{KeypairFile, ResponseReceipt, SignedZoneManifest, WafAction};
use openflare_p2p::ReputationChunkPeer;
use openflare_shield::{IpRateLimiter, PowShield, CLEARANCE_COOKIE_NAME};
use openflare_waf::{RequestContext, WafEngine};
use pingora_core::server::Server;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::{Error, ErrorType, Result as PingoraResult};
use pingora_http::ResponseHeader;
use pingora_proxy::{http_proxy_service, ProxyHttp, Session};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "openflare-node",
    about = "OpenFlare federated edge proxy node built on Cloudflare Pingora + Wirefilter + BLAKE3 P2P content addressing"
)]
struct Args {
    /// Listen address for incoming HTTP traffic (e.g. 0.0.0.0:8080).
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,

    /// Directory containing Ed25519-signed *.json zone manifests.
    #[arg(long, default_value = "./manifests")]
    manifests_dir: PathBuf,

    /// Local content-addressed chunk store directory.
    #[arg(long, default_value = "./store")]
    content_dir: PathBuf,

    /// Federated sibling OpenFlare node URLs for peer-to-peer chunk replication (repeatable).
    #[arg(long = "peer")]
    peers: Vec<String>,

    /// Default zone hostname to serve if incoming Host header is an IP/localhost.
    #[arg(long)]
    default_host: Option<String>,

    /// Optional Ed25519 operator keypair JSON for signing verifiable response receipts.
    /// If omitted, an ephemeral operator key is generated at startup.
    #[arg(long)]
    operator_key: Option<PathBuf>,

    /// Shared federation HMAC secret for stateless Proof-of-Work cookies.
    #[arg(
        long,
        env = "OPENFLARE_SHIELD_SECRET",
        default_value = "openflare-dev-secret-change-me"
    )]
    shield_secret: String,

    /// Listen address for HTTPS with SNI-based certificate selection (e.g. 0.0.0.0:443).
    #[arg(long)]
    listen_tls: Option<String>,

    /// Default static TLS certificate chain in PEM format (dev / bring-your-own-cert).
    /// Used as the SNI fallback when no per-zone certificate matches.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,

    /// Private key in PEM format matching --tls-cert.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,

    /// Directory of per-zone `<domain>.crt` + `<domain>.key` PEM pairs for SNI selection.
    #[arg(long)]
    tls_cert_dir: Option<PathBuf>,

    /// Enable automated ACME (Let's Encrypt / ZeroSSL) certificate provisioning.
    #[arg(long)]
    acme: bool,

    /// ACME CA name (letsencrypt, letsencrypt-staging, zerossl) or a directory URL.
    #[arg(long, default_value = "letsencrypt")]
    acme_ca: String,

    /// Contact email registered with the ACME account (optional).
    #[arg(long)]
    acme_email: Option<String>,

    /// ACME challenge type: http-01 or tls-alpn-01.
    #[arg(long, default_value = "http-01")]
    acme_challenge: String,

    /// Domains to request certificates for (repeatable). Defaults to all loaded zones.
    #[arg(long = "acme-domain")]
    acme_domains: Vec<String>,

    /// Directory for persisted ACME account credentials.
    #[arg(long, default_value = "./acme-state")]
    acme_state_dir: PathBuf,

    /// Directory for issued ACME certificates and private keys.
    #[arg(long, default_value = "./acme-certs")]
    acme_cert_dir: PathBuf,

    /// Re-issue ACME certificates even when a cached certificate exists.
    #[arg(long)]
    acme_force: bool,
}

struct LoadedZone {
    signed: SignedZoneManifest,
    waf: WafEngine,
    rr_counter: AtomicUsize,
}

struct OpenFlareProxy {
    zones: HashMap<String, Arc<LoadedZone>>,
    default_host: Option<String>,
    content: ContentStore,
    peers: ReputationChunkPeer,
    peer_urls: Vec<String>,
    shield: PowShield,
    rate_limiter: IpRateLimiter,
    operator_keypair: KeypairFile,
    certs: Arc<tls::CertStore>,
}

#[derive(Default)]
struct ReqCtx {
    zone: Option<Arc<LoadedZone>>,
}

impl OpenFlareProxy {
    fn resolve_zone(&self, host_header: &str) -> Option<Arc<LoadedZone>> {
        let host = host_header
            .split(':')
            .next()
            .unwrap_or(host_header)
            .to_ascii_lowercase();
        if let Some(z) = self.zones.get(&host) {
            return Some(z.clone());
        }
        if let Some(ref fallback) = self.default_host {
            return self.zones.get(&fallback.to_ascii_lowercase()).cloned();
        }
        None
    }

    async fn send_response(
        session: &mut Session,
        status: u16,
        content_type: &str,
        extra_headers: &[(&'static str, &str)],
        body: Bytes,
    ) -> PingoraResult<bool> {
        let mut header = ResponseHeader::build(status, Some(extra_headers.len() + 3))?;
        header.insert_header("Content-Type", content_type)?;
        header.insert_header("Content-Length", body.len().to_string())?;
        header.insert_header("X-Powered-By", "OpenFlare/0.1 (Pingora)")?;
        for (k, v) in extra_headers {
            header.insert_header(*k, *v)?;
        }
        session.set_keepalive(None);
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session.write_response_body(Some(body), true).await?;
        Ok(true)
    }

    async fn handle_pow_verify(
        &self,
        session: &mut Session,
        client_ip: IpAddr,
    ) -> PingoraResult<bool> {
        let mut raw_body = Vec::new();
        while let Some(chunk) = session.read_request_body().await? {
            raw_body.extend_from_slice(&chunk);
            if raw_body.len() > 8192 {
                return Self::send_response(
                    session,
                    413,
                    "text/plain",
                    &[],
                    Bytes::from_static(b"payload too large"),
                )
                .await;
            }
        }

        let body_str = String::from_utf8_lossy(&raw_body);
        let mut challenge = None;
        let mut solution = None;
        for pair in body_str.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "challenge" => challenge = Some(url_decode(v)),
                    "solution" => solution = Some(url_decode(v)),
                    _ => {}
                }
            }
        }

        let (Some(challenge), Some(solution)) = (challenge, solution) else {
            return Self::send_response(
                session,
                400,
                "text/plain",
                &[],
                Bytes::from_static(b"missing challenge or solution"),
            )
            .await;
        };

        let ttl = 900;
        match self
            .shield
            .verify_solution_and_mint_clearance(&challenge, &solution, client_ip, ttl)
        {
            Ok(cookie_val) => {
                let set_cookie = format!(
                    "{CLEARANCE_COOKIE_NAME}={cookie_val}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax"
                );
                Self::send_response(
                    session,
                    200,
                    "application/json",
                    &[("Set-Cookie", &set_cookie)],
                    Bytes::from_static(br#"{"verified":true}"#),
                )
                .await
            }
            Err(err) => {
                warn!("PoW verification rejected from {client_ip}: {err}");
                Self::send_response(
                    session,
                    403,
                    "application/json",
                    &[],
                    Bytes::from(format!(r#"{{"verified":false,"error":"{err}"}}"#)),
                )
                .await
            }
        }
    }
}

#[async_trait]
impl ProxyHttp for OpenFlareProxy {
    type CTX = ReqCtx;

    fn new_ctx(&self) -> Self::CTX {
        ReqCtx::default()
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<bool> {
        let req_header = session.req_header();
        let method = req_header.method.as_str().to_string();
        let path = req_header.uri.path().to_string();
        let query = req_header.uri.query().unwrap_or("").to_string();
        let host = req_header
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let user_agent = req_header
            .headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let cookie_hdr = req_header
            .headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        let client_ip: IpAddr = session
            .client_addr()
            .and_then(|addr| addr.as_inet().map(|s| s.ip()))
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // ACME HTTP-01 validation tokens served from the live challenge store.
        if method == "GET" {
            if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
                return match self.certs.http_token(token) {
                    Some(key_authorization) => {
                        Self::send_response(
                            session,
                            200,
                            "text/plain",
                            &[],
                            Bytes::from(key_authorization),
                        )
                        .await
                    }
                    None => {
                        Self::send_response(
                            session,
                            404,
                            "text/plain",
                            &[],
                            Bytes::from_static(b"acme challenge not found"),
                        )
                        .await
                    }
                };
            }
        }

        // 1. Federated internal & health endpoints
        if path == "/__openflare/health" {
            let zone_names: Vec<&str> = self.zones.keys().map(|s| s.as_str()).collect();
            let payload = serde_json::json!({
                "status": "ok",
                "engine": "pingora",
                "operator_pubkey": self.operator_keypair.public_key_hex,
                "zones": zone_names,
                "peers": self.peer_urls,
            });
            return Self::send_response(
                session,
                200,
                "application/json",
                &[],
                Bytes::from(payload.to_string()),
            )
            .await;
        }

        if let Some(cid) = path.strip_prefix("/__openflare/chunk/") {
            return match self.content.get_chunk_local(cid) {
                Ok(bytes) => {
                    Self::send_response(
                        session,
                        200,
                        "application/octet-stream",
                        &[
                            ("X-OpenFlare-Chunk-CID", cid),
                            ("Cache-Control", "public, max-age=31536000, immutable"),
                        ],
                        bytes,
                    )
                    .await
                }
                Err(_) => {
                    Self::send_response(
                        session,
                        404,
                        "text/plain",
                        &[],
                        Bytes::from_static(b"chunk not found"),
                    )
                    .await
                }
            };
        }

        if let Some(zone_host) = path.strip_prefix("/__openflare/manifest/") {
            return match self.zones.get(&zone_host.to_ascii_lowercase()) {
                Some(z) => {
                    let body = serde_json::to_vec(&z.signed).unwrap_or_default();
                    Self::send_response(session, 200, "application/json", &[], Bytes::from(body))
                        .await
                }
                None => {
                    Self::send_response(
                        session,
                        404,
                        "text/plain",
                        &[],
                        Bytes::from_static(b"manifest not found"),
                    )
                    .await
                }
            };
        }

        if path == "/__openflare/pow/verify" && method == "POST" {
            return self.handle_pow_verify(session, client_ip).await;
        }

        // 2. Resolve verified zone manifest
        let Some(zone) = self.resolve_zone(&host) else {
            return Self::send_response(
                session,
                404,
                "text/plain",
                &[],
                Bytes::from(format!("OpenFlare: unknown zone for host '{host}'")),
            )
            .await;
        };
        ctx.zone = Some(zone.clone());

        let pow_verified = self.shield.verify_clearance_cookie(&cookie_hdr, client_ip);

        // 3. Evaluate Cloudflare Wirefilter WAF rules
        let waf_req = RequestContext {
            host: &zone.signed.manifest.domain,
            method: &method,
            path: &path,
            query: &query,
            user_agent: &user_agent,
            client_ip,
            pow_verified,
        };
        match zone.waf.evaluate(&waf_req) {
            Ok(decision) => match decision.action {
                WafAction::Block => {
                    let rule_id = decision.matched_rule_id.unwrap_or_else(|| "unknown".into());
                    info!("WAF blocked {client_ip} {method} {path} (rule={rule_id})");
                    return Self::send_response(
                        session,
                        403,
                        "application/json",
                        &[("X-OpenFlare-WAF", &format!("block:{rule_id}"))],
                        Bytes::from(format!(
                            r#"{{"blocked":true,"engine":"wirefilter","rule":"{rule_id}"}}"#
                        )),
                    )
                    .await;
                }
                WafAction::Challenge if !pow_verified => {
                    let diff = zone.signed.manifest.shield.pow_difficulty.max(1);
                    let challenge = self.shield.issue_challenge(client_ip, diff);
                    let html = PowShield::render_challenge_html(&challenge, diff, &path);
                    return Self::send_response(
                        session,
                        429,
                        "text/html; charset=utf-8",
                        &[
                            ("X-OpenFlare-Shield", "pow-challenge"),
                            ("X-OpenFlare-PoW-Challenge", &challenge),
                            ("X-OpenFlare-PoW-Difficulty", &diff.to_string()),
                        ],
                        Bytes::from(html),
                    )
                    .await;
                }
                _ => {}
            },
            Err(err) => {
                warn!("WAF evaluation error: {err}");
            }
        }

        // 4. Rate-limit or always-challenge L7 PoW Shield
        let shield_cfg = &zone.signed.manifest.shield;
        let rate_exceeded = self.rate_limiter.check_exceeded(
            client_ip,
            shield_cfg.rate_limit_per_window,
            Duration::from_secs(shield_cfg.rate_window_secs.max(1)),
        );
        if !pow_verified
            && shield_cfg.pow_difficulty > 0
            && (shield_cfg.always_challenge || rate_exceeded)
        {
            let diff = shield_cfg.pow_difficulty;
            let challenge = self.shield.issue_challenge(client_ip, diff);
            let html = PowShield::render_challenge_html(&challenge, diff, &path);
            return Self::send_response(
                session,
                429,
                "text/html; charset=utf-8",
                &[
                    ("X-OpenFlare-Shield", "pow-challenge"),
                    ("X-OpenFlare-PoW-Challenge", &challenge),
                    ("X-OpenFlare-PoW-Difficulty", &diff.to_string()),
                ],
                Bytes::from(html),
            )
            .await;
        }

        // 5. Route dynamic prefixes to Pingora upstream proxy; otherwise serve BLAKE3-verified content
        let manifest = &zone.signed.manifest;
        let is_dynamic = manifest
            .dynamic_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix));

        if !is_dynamic {
            if let Some(ref content_root) = manifest.content_root {
                let peer_ref: Option<&dyn ChunkPeer> = if self.peer_urls.is_empty() {
                    None
                } else {
                    Some(&self.peers)
                };
                match self
                    .content
                    .get_verified_asset(content_root, &path, peer_ref)
                    .await
                {
                    Ok(Some(asset)) => {
                        let ts = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let ts_str = ts.to_string();
                        let receipt = self.operator_keypair.signing_key().ok().map(|sk| {
                            ResponseReceipt::sign(
                                &manifest.domain,
                                &asset.path,
                                content_root,
                                &asset.file_hash,
                                ts,
                                &sk,
                            )
                        });
                        let sig_ref = receipt
                            .as_ref()
                            .map(|r| r.signature_hex.as_str())
                            .unwrap_or("");
                        return Self::send_response(
                            session,
                            200,
                            &asset.content_type,
                            &[
                                ("X-OpenFlare-Zone", &manifest.domain),
                                ("X-OpenFlare-Content-Root", content_root),
                                ("X-OpenFlare-File-Hash", &asset.file_hash),
                                ("X-OpenFlare-Verified", "blake3"),
                                (
                                    "X-OpenFlare-Node-Pubkey",
                                    &self.operator_keypair.public_key_hex,
                                ),
                                ("X-OpenFlare-Receipt-Timestamp", &ts_str),
                                ("X-OpenFlare-Node-Sig", sig_ref),
                            ],
                            asset.body,
                        )
                        .await;
                    }
                    Ok(None) => {
                        if manifest.upstreams.is_empty() {
                            return Self::send_response(
                                session,
                                404,
                                "text/plain",
                                &[("X-OpenFlare-Content-Root", content_root)],
                                Bytes::from_static(b"asset not found in verified bundle"),
                            )
                            .await;
                        }
                    }
                    Err(err) => {
                        warn!("Verified content fetch failed for {path}: {err}");
                        return Self::send_response(
                            session,
                            502,
                            "text/plain",
                            &[],
                            Bytes::from(format!("OpenFlare content verification error: {err}")),
                        )
                        .await;
                    }
                }
            }
        }

        // Continue to Pingora upstream_peer() for dynamic/RPC/API proxying.
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Box<HttpPeer>> {
        let zone = ctx
            .zone
            .as_ref()
            .ok_or_else(|| Error::new_str("missing resolved zone for upstream"))?;
        let upstreams = &zone.signed.manifest.upstreams;
        if upstreams.is_empty() {
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "no upstreams configured for zone",
            ));
        }

        let idx = zone.rr_counter.fetch_add(1, Ordering::Relaxed) % upstreams.len();
        let origin = &upstreams[idx];
        let sni = origin
            .sni
            .clone()
            .unwrap_or_else(|| zone.signed.manifest.domain.clone());

        let peer = HttpPeer::new(origin.addr.as_str(), origin.tls, sni);
        Ok(Box::new(peer))
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()>
    where
        Self::CTX: Send + Sync,
    {
        let _ = upstream_response.insert_header("X-Powered-By", "OpenFlare/0.1 (Pingora)");
        if let Some(ref zone) = ctx.zone {
            let _ =
                upstream_response.insert_header("X-OpenFlare-Zone", &zone.signed.manifest.domain);
        }
        Ok(())
    }
}

fn load_verified_zones(dir: &PathBuf) -> Result<HashMap<String, Arc<LoadedZone>>> {
    let mut zones = HashMap::new();
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        return Ok(zones);
    }

    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path)?;
        let signed: SignedZoneManifest = serde_json::from_str(&raw)
            .with_context(|| format!("parsing manifest {}", path.display()))?;
        signed
            .verify()
            .with_context(|| format!("verifying Ed25519 signature on {}", path.display()))?;

        let waf = WafEngine::compile(&signed.manifest.waf_rules)
            .with_context(|| format!("compiling wirefilter rules in {}", path.display()))?;

        let domain = signed.manifest.domain.to_ascii_lowercase();
        info!(
            "Loaded verified zone '{}' (rev={}, owner={}.., rules={}, content_root={:?})",
            domain,
            signed.manifest.revision,
            &signed.owner_pubkey_hex[..12],
            signed.manifest.waf_rules.len(),
            signed
                .manifest
                .content_root
                .as_deref()
                .map(|s| &s[..12.min(s.len())]),
        );

        zones.insert(
            domain,
            Arc::new(LoadedZone {
                signed,
                waf,
                rr_counter: AtomicUsize::new(0),
            }),
        );
    }

    Ok(zones)
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn build_proxy(
    args: &Args,
    zones: HashMap<String, Arc<LoadedZone>>,
    operator_keypair: KeypairFile,
    certs: Arc<tls::CertStore>,
) -> Result<OpenFlareProxy> {
    Ok(OpenFlareProxy {
        zones,
        default_host: args.default_host.clone(),
        content: ContentStore::new(&args.content_dir)?,
        peers: ReputationChunkPeer::new_http(args.peers.clone()),
        peer_urls: args.peers.clone(),
        shield: PowShield::new(args.shield_secret.clone().into_bytes()),
        rate_limiter: IpRateLimiter::new(),
        operator_keypair,
        certs,
    })
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let zones = load_verified_zones(&args.manifests_dir)?;
    let operator_keypair = match &args.operator_key {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("reading operator key {}", path.display()))?;
            let kp: KeypairFile = serde_json::from_str(&raw)?;
            let _ = kp.signing_key()?;
            kp
        }
        None => KeypairFile::generate(),
    };

    let certs = Arc::new(tls::CertStore::new());
    if let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) {
        certs.load_default_files(cert, key)?;
    }
    if let Some(dir) = &args.tls_cert_dir {
        let loaded = certs.load_cert_dir(dir)?;
        info!(
            "Loaded {loaded} per-zone SNI certificate(s) from {}",
            dir.display()
        );
    }

    if args.listen_tls.is_none()
        && args.tls_cert.is_none()
        && args.tls_cert_dir.is_none()
        && !args.acme
    {
        info!(
            "Starting OpenFlare Pingora node on {} (operator={}.., {} verified zones, {} peers)",
            args.listen,
            &operator_keypair.public_key_hex[..12],
            zones.len(),
            args.peers.len()
        );
    } else {
        info!(
            "Starting OpenFlare Pingora node (HTTP={}, HTTPS={:?}, ACME={}, operator={}.., {} verified zones, {} peers)",
            args.listen,
            args.listen_tls,
            args.acme,
            &operator_keypair.public_key_hex[..12],
            zones.len(),
            args.peers.len()
        );
    }

    let proxy = build_proxy(
        &args,
        zones.clone(),
        operator_keypair.clone(),
        certs.clone(),
    )?;

    let mut server = Server::new(None).context("initializing Pingora server")?;
    server.bootstrap();

    let mut proxy_service = http_proxy_service(&server.configuration, proxy);
    proxy_service.add_tcp(&args.listen);
    server.add_service(proxy_service);

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    if let Some(listen_tls) = &args.listen_tls {
        let config = tls::build_server_config(certs.clone())?;
        let acceptor = tls::build_acceptor(config);
        let tls_proxy = build_proxy(&args, zones.clone(), operator_keypair, certs.clone())?;
        let tls_proxy = Arc::new(pingora_proxy::http_proxy(&server.configuration, tls_proxy));
        tls::spawn_tls_accept_loop(listen_tls, acceptor, tls_proxy, shutdown_rx)?;
    }

    if args.acme {
        let challenge = AcmeChallenge::parse(&args.acme_challenge)?;
        if challenge == AcmeChallenge::TlsAlpn01 && args.listen_tls.is_none() {
            warn!("ACME tls-alpn-01 requires --listen-tls; validation connections arrive on :443");
        }

        let directory_url = acme::known_directory(&args.acme_ca)
            .map(str::to_string)
            .unwrap_or_else(|| args.acme_ca.clone());
        let mut domains = args.acme_domains.clone();
        if domains.is_empty() {
            domains = zones.keys().cloned().collect();
            domains.sort();
        }

        if domains.is_empty() {
            warn!("ACME enabled but no --acme-domain or loaded zones were provided");
        } else {
            let settings = AcmeSettings {
                directory_url,
                email: args.acme_email.clone(),
                challenge,
                domains,
                state_dir: args.acme_state_dir.clone(),
                cert_dir: args.acme_cert_dir.clone(),
                force: args.acme_force,
            };
            let store = certs.clone();
            std::thread::Builder::new()
                .name("openflare-acme".to_string())
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_multi_thread()
                        .enable_all()
                        .thread_name("openflare-acme-worker")
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(err) => {
                            warn!("Failed to start ACME runtime: {err}");
                            return;
                        }
                    };
                    if let Err(err) = runtime.block_on(acme::run(settings, store)) {
                        warn!("ACME provisioning error: {err:#}");
                    }
                })
                .context("spawning ACME thread")?;
        }
    }

    server.run_forever();
}
