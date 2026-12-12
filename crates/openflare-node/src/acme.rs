//! Automated ACME (RFC 8555) certificate provisioning for the edge TLS
//! listener. Uses `instant-acme` over rustls and supports both HTTP-01 and
//! TLS-ALPN-01 challenges. No OpenSSL or C toolchain is involved.

use anyhow::{anyhow, bail, Context, Result};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, CustomExtension, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::CertifiedKey;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

use crate::tls::{load_cert_and_key_pem, CertStore};

/// ACME challenge type to use for validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeChallenge {
    Http01,
    TlsAlpn01,
}

impl AcmeChallenge {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "http-01" | "http01" | "http" => Ok(Self::Http01),
            "tls-alpn-01" | "tlsalpn01" | "tls-alpn" | "tls" => Ok(Self::TlsAlpn01),
            other => {
                bail!("unsupported ACME challenge type '{other}' (use http-01 or tls-alpn-01)")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct AcmeSettings {
    pub directory_url: String,
    pub email: Option<String>,
    pub challenge: AcmeChallenge,
    pub domains: Vec<String>,
    pub state_dir: PathBuf,
    pub cert_dir: PathBuf,
    pub force: bool,
}

/// Provision certificates for every configured domain, then hand them to the
/// live SNI resolver. Runs on a background runtime so the HTTP listener can
/// answer HTTP-01 challenges while orders are pending.
pub async fn run(settings: AcmeSettings, store: Arc<CertStore>) -> Result<()> {
    pingora_rustls::install_default_crypto_provider();
    fs::create_dir_all(&settings.state_dir)
        .with_context(|| format!("creating ACME state dir {}", settings.state_dir.display()))?;
    fs::create_dir_all(&settings.cert_dir)
        .with_context(|| format!("creating ACME cert dir {}", settings.cert_dir.display()))?;

    let account = load_or_create_account(&settings).await?;
    info!(
        "ACME account ready (directory={}, challenge={:?})",
        settings.directory_url, settings.challenge
    );

    let mut seen = HashSet::new();
    for domain in &settings.domains {
        let domain = domain.to_ascii_lowercase();
        if !seen.insert(domain.clone()) {
            continue;
        }
        match provision_domain(&account, &settings, &store, &domain).await {
            Ok(()) => info!("ACME certificate ready for {domain}"),
            Err(err) => warn!("ACME provisioning failed for {domain}: {err:#}"),
        }
    }
    Ok(())
}

async fn load_or_create_account(settings: &AcmeSettings) -> Result<Account> {
    let credentials_path = settings.state_dir.join("account.json");
    let builder = Account::builder().map_err(|err| anyhow!("initializing ACME client: {err}"))?;

    if credentials_path.exists() && !settings.force {
        let raw = fs::read_to_string(&credentials_path)
            .with_context(|| format!("reading {}", credentials_path.display()))?;
        let credentials: AccountCredentials = serde_json::from_str(&raw)
            .with_context(|| format!("parsing {}", credentials_path.display()))?;
        return builder
            .from_credentials(credentials)
            .await
            .map_err(|err| anyhow!("restoring ACME account: {err}"));
    }

    let contact = settings
        .email
        .as_ref()
        .map(|email| format!("mailto:{email}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            settings.directory_url.clone(),
            None,
        )
        .await
        .map_err(|err| anyhow!("creating ACME account: {err}"))?;

    let encoded = serde_json::to_vec_pretty(&credentials).context("encoding ACME credentials")?;
    fs::write(&credentials_path, encoded)
        .with_context(|| format!("writing {}", credentials_path.display()))?;
    Ok(account)
}

async fn provision_domain(
    account: &Account,
    settings: &AcmeSettings,
    store: &Arc<CertStore>,
    domain: &str,
) -> Result<()> {
    let cert_path = settings.cert_dir.join(format!("{domain}.crt"));
    let key_path = settings.cert_dir.join(format!("{domain}.key"));

    if !settings.force && cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read(&cert_path)?;
        let key_pem = fs::read(&key_path)?;
        let cert = load_cert_and_key_pem(&cert_pem, &key_pem)?;
        store.insert_cert(domain, cert);
        info!("Using cached ACME certificate for {domain}");
        return Ok(());
    }

    let identifiers = [Identifier::Dns(domain.to_string())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|err| anyhow!("creating ACME order: {err}"))?;

    let mut http_token = None;
    {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.map_err(|err| anyhow!("fetching authorization: {err}"))?;
            match authz.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => bail!("authorization is not pending: {other:?}"),
            }

            match settings.challenge {
                AcmeChallenge::Http01 => {
                    let mut challenge = authz
                        .challenge(ChallengeType::Http01)
                        .ok_or_else(|| anyhow!("ACME server did not offer an http-01 challenge"))?;
                    let key_authorization = challenge.key_authorization().as_str().to_string();
                    let token = challenge.token.clone();
                    store.set_http_token(&token, key_authorization);
                    info!("Serving HTTP-01 token {token} for {domain}");
                    http_token = Some(token);
                    challenge
                        .set_ready()
                        .await
                        .map_err(|err| anyhow!("notifying ACME server: {err}"))?;
                }
                AcmeChallenge::TlsAlpn01 => {
                    let mut challenge =
                        authz.challenge(ChallengeType::TlsAlpn01).ok_or_else(|| {
                            anyhow!("ACME server did not offer a tls-alpn-01 challenge")
                        })?;
                    let key_authorization = challenge.key_authorization();
                    let digest = key_authorization.digest();
                    let challenge_cert = build_tls_alpn_cert(domain, digest.as_ref())
                        .context("building TLS-ALPN-01 challenge certificate")?;
                    store.set_tls_alpn_challenge(domain, challenge_cert);
                    info!("Serving TLS-ALPN-01 challenge certificate for {domain}");
                    challenge
                        .set_ready()
                        .await
                        .map_err(|err| anyhow!("notifying ACME server: {err}"))?;
                }
            }
        }
    }

    let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
    let status = order
        .poll_ready(&retry)
        .await
        .map_err(|err| anyhow!("polling ACME order: {err}"))?;
    if status != OrderStatus::Ready {
        bail!("ACME order for {domain} did not become ready (status={status:?})");
    }

    let private_key_pem = order
        .finalize()
        .await
        .map_err(|err| anyhow!("finalizing ACME order: {err}"))?;
    let cert_chain_pem = order
        .poll_certificate(&retry)
        .await
        .map_err(|err| anyhow!("downloading ACME certificate: {err}"))?;

    let cert = load_cert_and_key_pem(cert_chain_pem.as_bytes(), private_key_pem.as_bytes())
        .context("validating issued ACME certificate")?;

    write_atomic(&cert_path, cert_chain_pem.as_bytes())?;
    write_atomic(&key_path, private_key_pem.as_bytes())?;

    store.insert_cert(domain, cert);
    if let Some(token) = http_token {
        store.clear_http_token(&token);
    }
    store.clear_tls_alpn_challenge(domain);

    info!(
        "Persisted ACME certificate for {domain} to {}",
        cert_path.display()
    );
    Ok(())
}

/// Build the self-signed certificate required by RFC 8737 section 3. The
/// `id-pe-acmeIdentifier` extension (1.3.6.1.5.5.7.1.31) holds a DER OCTET
/// STRING wrapping the SHA-256 digest of the key authorization.
fn build_tls_alpn_cert(domain: &str, digest: &[u8]) -> Result<CertifiedKey> {
    let mut params = CertificateParams::new(vec![domain.to_string()])
        .map_err(|err| anyhow!("building challenge certificate params: {err}"))?;

    let mut extension_value = Vec::with_capacity(digest.len() + 2);
    extension_value.push(0x04);
    extension_value.push(digest.len() as u8);
    extension_value.extend_from_slice(digest);
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 31],
            extension_value,
        ));

    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|err| anyhow!("generating challenge key: {err}"))?;
    let certificate = params
        .self_signed(&key)
        .map_err(|err| anyhow!("self-signing challenge certificate: {err}"))?;

    let certs = vec![certificate.der().clone()];
    let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
    CertifiedKey::from_der(certs, key_der.into(), crate::tls::crypto_provider())
        .map_err(|err| anyhow!("building challenge CertifiedKey: {err}"))
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming {}", tmp.display()))?;
    Ok(())
}

/// Let's Encrypt and ZeroSSL directory endpoints for convenience.
pub fn known_directory(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "letsencrypt" | "le" | "production" => {
            Some("https://acme-v02.api.letsencrypt.org/directory")
        }
        "letsencrypt-staging" | "le-staging" | "staging" => {
            Some("https://acme-staging-v02.api.letsencrypt.org/directory")
        }
        "zerossl" => Some("https://acme.zerossl.com/v2/DV90"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_challenge_types() {
        assert_eq!(
            AcmeChallenge::parse("http-01").unwrap(),
            AcmeChallenge::Http01
        );
        assert_eq!(
            AcmeChallenge::parse("TLS-ALPN-01").unwrap(),
            AcmeChallenge::TlsAlpn01
        );
        assert!(AcmeChallenge::parse("dns-01").is_err());
    }

    #[test]
    fn maps_known_directories() {
        assert!(known_directory("letsencrypt").unwrap().contains("acme-v02"));
        assert!(known_directory("zerossl").unwrap().contains("zerossl"));
        assert!(known_directory("unknown-ca").is_none());
    }

    #[test]
    fn builds_tls_alpn_challenge_certificate() {
        let digest = [7u8; 32];
        let cert = build_tls_alpn_cert("example.com", &digest).unwrap();
        assert_eq!(cert.cert.len(), 1);
    }
}
