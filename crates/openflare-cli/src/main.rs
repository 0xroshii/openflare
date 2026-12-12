use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use openflare_content::ContentStore;
use openflare_manifest::{
    KeypairFile, ShieldPolicy, SignedZoneManifest, UpstreamOrigin, WafAction, WafRule, ZoneManifest,
};
use openflare_shield::solve_pow;
use openflare_waf::WafEngine;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "openflare",
    about = "OpenFlare CLI for zone key generation, BLAKE3 dApp packing, manifest signing, and PoW testing"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate an Ed25519 keypair for signing zone manifests.
    Keygen {
        #[arg(long, default_value = "./zone.key.json")]
        out: PathBuf,
    },

    /// Pack a static website / dApp directory into BLAKE3 content-addressed chunks.
    Pack {
        /// Source directory containing static site files (e.g. ./dist).
        source: PathBuf,
        /// Target content store directory.
        #[arg(long, default_value = "./store")]
        store: PathBuf,
    },

    /// Build and Ed25519-sign a ZoneManifest JSON file.
    SignManifest {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        domain: String,
        #[arg(long, default_value_t = 1)]
        revision: u64,
        #[arg(long)]
        content_root: Option<String>,
        /// Upstream address (host:port), repeatable.
        #[arg(long = "upstream")]
        upstreams: Vec<String>,
        /// Dynamic route prefixes proxied to upstreams (e.g. /api, /rpc), repeatable.
        #[arg(long = "dynamic-prefix")]
        dynamic_prefixes: Vec<String>,
        /// Wirefilter block expression, repeatable.
        #[arg(long = "block-rule")]
        block_rules: Vec<String>,
        /// Wirefilter challenge expression, repeatable.
        #[arg(long = "challenge-rule")]
        challenge_rules: Vec<String>,
        #[arg(long, default_value_t = 16)]
        pow_difficulty: u8,
        #[arg(long, default_value_t = false)]
        always_challenge: bool,
        #[arg(long, default_value_t = 120)]
        rate_limit: u32,
        #[arg(long, default_value = "./manifests/zone.json")]
        out: PathBuf,
    },

    /// Verify an Ed25519-signed ZoneManifest and validate its Wirefilter rules.
    VerifyManifest { manifest: PathBuf },

    /// Solve an OpenFlare SHA-256 Proof-of-Work challenge (useful for testing/scripts).
    SolvePow { challenge: String, difficulty: u8 },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out } => {
            let kp = KeypairFile::generate();
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&out, serde_json::to_string_pretty(&kp)?)?;
            println!("Generated Ed25519 zone keypair at {}", out.display());
            println!("Public key: {}", kp.public_key_hex);
        }

        Commands::Pack { source, store } => {
            let content = ContentStore::new(&store)?;
            let (root_cid, index) = content.pack_directory(&source)?;
            println!(
                "Packed {} files into {}",
                index.files.len(),
                store.display()
            );
            println!("CONTENT_ROOT={root_cid}");
            for (path, entry) in &index.files {
                println!(
                    "  {path} ({} bytes, {} chunks, blake3={}..)",
                    entry.size,
                    entry.chunks.len(),
                    &entry.file_hash[..16]
                );
            }
        }

        Commands::SignManifest {
            key,
            domain,
            revision,
            content_root,
            upstreams,
            dynamic_prefixes,
            block_rules,
            challenge_rules,
            pow_difficulty,
            always_challenge,
            rate_limit,
            out,
        } => {
            let kp: KeypairFile = serde_json::from_str(
                &fs::read_to_string(&key)
                    .with_context(|| format!("reading key {}", key.display()))?,
            )?;
            let sk = kp.signing_key()?;

            let mut waf_rules = Vec::new();
            for (i, expr) in block_rules.into_iter().enumerate() {
                waf_rules.push(WafRule {
                    id: format!("block-{}", i + 1),
                    description: "CLI block rule".into(),
                    expression: expr,
                    action: WafAction::Block,
                });
            }
            for (i, expr) in challenge_rules.into_iter().enumerate() {
                waf_rules.push(WafRule {
                    id: format!("challenge-{}", i + 1),
                    description: "CLI challenge rule".into(),
                    expression: expr,
                    action: WafAction::Challenge,
                });
            }

            // Validate Wirefilter expressions before signing!
            WafEngine::compile(&waf_rules).context("validating Wirefilter WAF rules")?;

            let manifest = ZoneManifest {
                version: 1,
                domain: domain.to_ascii_lowercase(),
                revision,
                expires_at: 0,
                content_root,
                dynamic_prefixes,
                upstreams: upstreams
                    .into_iter()
                    .map(|addr| UpstreamOrigin {
                        addr,
                        tls: false,
                        sni: None,
                    })
                    .collect(),
                waf_rules,
                shield: ShieldPolicy {
                    pow_difficulty,
                    always_challenge,
                    rate_limit_per_window: rate_limit,
                    ..ShieldPolicy::default()
                },
            };

            let signed = manifest.sign(&sk)?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&out, serde_json::to_string_pretty(&signed)?)?;
            println!(
                "Signed manifest for '{}' (rev={}) -> {}",
                signed.manifest.domain,
                signed.manifest.revision,
                out.display()
            );
        }

        Commands::VerifyManifest { manifest } => {
            let signed: SignedZoneManifest = serde_json::from_str(&fs::read_to_string(&manifest)?)?;
            signed.verify()?;
            WafEngine::compile(&signed.manifest.waf_rules)?;
            println!("VALID Ed25519 signature + valid Wirefilter rules");
            println!("  Domain:       {}", signed.manifest.domain);
            println!("  Owner PubKey: {}", signed.owner_pubkey_hex);
            println!("  Revision:     {}", signed.manifest.revision);
            println!("  Content Root: {:?}", signed.manifest.content_root);
            println!("  WAF Rules:    {}", signed.manifest.waf_rules.len());
        }

        Commands::SolvePow {
            challenge,
            difficulty,
        } => {
            let sol = solve_pow(&challenge, difficulty);
            println!("{sol}");
        }
    }

    Ok(())
}
