use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const CLEARANCE_COOKIE_NAME: &str = "__openflare_clearance";

#[derive(Debug, Error)]
pub enum ShieldError {
    #[error("malformed token")]
    MalformedToken,
    #[error("invalid token signature")]
    InvalidSignature,
    #[error("token expired")]
    Expired,
    #[error("invalid proof of work solution")]
    InvalidPow,
}

/// Stateless SHA-256 Proof-of-Work shield + signed clearance cookie issuer.
/// Designed so any federated edge node can issue and verify challenges with zero DB calls.
pub struct PowShield {
    secret: Vec<u8>,
    challenge_ttl_secs: u64,
}

impl PowShield {
    pub fn new(secret: Vec<u8>) -> Self {
        Self {
            secret,
            challenge_ttl_secs: 300,
        }
    }

    fn sign_tag(&self, payload: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts keys of any size");
        mac.update(payload.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn verify_tag(&self, payload: &str, tag_hex: &str) -> Result<(), ShieldError> {
        let tag_bytes = hex::decode(tag_hex).map_err(|_| ShieldError::MalformedToken)?;
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts keys of any size");
        mac.update(payload.as_bytes());
        mac.verify_slice(&tag_bytes)
            .map_err(|_| ShieldError::InvalidSignature)
    }

    fn hash_ip(ip: IpAddr) -> String {
        let mut hasher = Sha256::new();
        hasher.update(ip.to_string().as_bytes());
        hex::encode(&hasher.finalize()[..8])
    }

    /// Issue a signed stateless challenge token bound to client IP & difficulty.
    pub fn issue_challenge(&self, client_ip: IpAddr, difficulty: u8) -> String {
        let now = unix_now();
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let body = format!(
            "{}.{}.{}.{}",
            now,
            difficulty,
            Self::hash_ip(client_ip),
            hex::encode(nonce)
        );
        let sig = self.sign_tag(&body);
        format!("{body}.{sig}")
    }

    /// Verify a submitted PoW solution and mint a short-lived clearance cookie value.
    pub fn verify_solution_and_mint_clearance(
        &self,
        challenge_token: &str,
        solution: &str,
        client_ip: IpAddr,
        clearance_ttl_secs: u64,
    ) -> Result<String, ShieldError> {
        let parts: Vec<&str> = challenge_token.split('.').collect();
        if parts.len() != 5 {
            return Err(ShieldError::MalformedToken);
        }
        let body = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
        self.verify_tag(&body, parts[4])?;

        let issued: u64 = parts[0].parse().map_err(|_| ShieldError::MalformedToken)?;
        let difficulty: u8 = parts[1].parse().map_err(|_| ShieldError::MalformedToken)?;
        let ip_hash = parts[2];

        let now = unix_now();
        if now.saturating_sub(issued) > self.challenge_ttl_secs {
            return Err(ShieldError::Expired);
        }
        if ip_hash != Self::hash_ip(client_ip) {
            return Err(ShieldError::InvalidSignature);
        }

        if !verify_pow_hash(challenge_token, solution, difficulty) {
            return Err(ShieldError::InvalidPow);
        }

        let expires = now + clearance_ttl_secs;
        let clearance_body = format!("{expires}.{ip_hash}");
        let clearance_sig = self.sign_tag(&clearance_body);
        Ok(format!("{clearance_body}.{clearance_sig}"))
    }

    /// Validate a clearance cookie from an incoming `Cookie` header.
    pub fn verify_clearance_cookie(&self, cookie_header: &str, client_ip: IpAddr) -> bool {
        let Some(token) = extract_cookie(cookie_header, CLEARANCE_COOKIE_NAME) else {
            return false;
        };
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return false;
        }
        let body = format!("{}.{}", parts[0], parts[1]);
        if self.verify_tag(&body, parts[2]).is_err() {
            return false;
        }
        let Ok(expires) = parts[0].parse::<u64>() else {
            return false;
        };
        if unix_now() > expires {
            return false;
        }
        parts[1] == Self::hash_ip(client_ip)
    }

    /// Render a zero-dependency, auditable HTML+WebCrypto PoW challenge page.
    pub fn render_challenge_html(
        challenge_token: &str,
        difficulty: u8,
        redirect_to: &str,
    ) -> String {
        let safe_redirect = redirect_to.replace('"', "&quot;").replace('<', "&lt;");
        format!(
            r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>OpenFlare Verification</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0b0e14; color: #e6edf3; display: grid; place-items: center; min-height: 100vh; margin: 0; }}
    .card {{ background: #141a24; border: 1px solid #263042; border-radius: 12px; padding: 28px 32px; max-width: 460px; box-shadow: 0 12px 32px rgba(0,0,0,.45); }}
    h1 {{ margin: 0 0 10px; font-size: 1.25rem; }}
    p {{ color: #9fb0c7; line-height: 1.5; font-size: .95rem; }}
    code {{ color: #7ee787; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>OpenFlare Proof-of-Work Shield</h1>
    <p>Verifying your browser using open, auditable SHA-256 proof-of-work (difficulty: <code>{difficulty} bits</code>). No tracking, no centralized CAPTCHA.</p>
    <p id="status">Computing proof...</p>
  </div>
  <script>
    (async () => {{
      const challenge = "{challenge_token}";
      const difficulty = {difficulty};
      const redirectTo = "{safe_redirect}";
      const enc = new TextEncoder();

      function hasLeadingZeroBits(bytes, bits) {{
        let remaining = bits;
        for (let i = 0; i < bytes.length && remaining > 0; i++) {{
          if (remaining >= 8) {{
            if (bytes[i] !== 0) return false;
            remaining -= 8;
          }} else {{
            const mask = 0xff << (8 - remaining);
            return (bytes[i] & mask) === 0;
          }}
        }}
        return true;
      }}

      let nonce = 0;
      while (true) {{
        const sol = String(nonce);
        const buf = await crypto.subtle.digest("SHA-256", enc.encode(challenge + ":" + sol));
        if (hasLeadingZeroBits(new Uint8Array(buf), difficulty)) {{
          document.getElementById("status").textContent = "Proof accepted, redirecting...";
          const res = await fetch("/__openflare/pow/verify", {{
            method: "POST",
            headers: {{ "Content-Type": "application/x-www-form-urlencoded" }},
            body: "challenge=" + encodeURIComponent(challenge) + "&solution=" + encodeURIComponent(sol)
          }});
          if (res.ok) {{
            window.location.replace(redirectTo || "/");
            return;
          }}
          document.getElementById("status").textContent = "Verification rejected (" + res.status + "). Reloading...";
          setTimeout(() => window.location.reload(), 1000);
          return;
        }}
        nonce++;
      }}
    }})();
  </script>
</body>
</html>"#
        )
    }
}

/// Check if `SHA256("<challenge>:<solution>")` has at least `difficulty` leading zero bits.
pub fn verify_pow_hash(challenge: &str, solution: &str, difficulty: u8) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(challenge.as_bytes());
    hasher.update(b":");
    hasher.update(solution.as_bytes());
    let digest = hasher.finalize();
    leading_zero_bits(&digest) >= difficulty as u32
}

/// Brute-force solver for CLI tooling & integration tests.
pub fn solve_pow(challenge: &str, difficulty: u8) -> String {
    let mut nonce: u64 = 0;
    loop {
        let sol = nonce.to_string();
        if verify_pow_hash(challenge, &sol, difficulty) {
            return sol;
        }
        nonce += 1;
    }
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut count = 0u32;
    for &b in bytes {
        if b == 0 {
            count += 8;
        } else {
            count += b.leading_zeros();
            break;
        }
    }
    count
}

fn extract_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for pair in header.split(';') {
        let trimmed = pair.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Lightweight in-memory per-IP fixed-window rate limiter.
pub struct IpRateLimiter {
    buckets: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Default for IpRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl IpRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if the client exceeded `limit` within `window`.
    pub fn check_exceeded(&self, ip: IpAddr, limit: u32, window: Duration) -> bool {
        if limit == 0 {
            return false;
        }
        let mut guard = self.buckets.lock().expect("rate limiter lock");
        let now = Instant::now();
        let entry = guard.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 1);
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 > limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn pow_issue_solve_verify_and_cookie_roundtrip() {
        let shield = PowShield::new(b"test-federation-secret".to_vec());
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let challenge = shield.issue_challenge(ip, 10);
        let solution = solve_pow(&challenge, 10);

        let clearance = shield
            .verify_solution_and_mint_clearance(&challenge, &solution, ip, 600)
            .unwrap();
        let cookie_hdr = format!("foo=bar; {CLEARANCE_COOKIE_NAME}={clearance}");
        assert!(shield.verify_clearance_cookie(&cookie_hdr, ip));

        let other_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        assert!(!shield.verify_clearance_cookie(&cookie_hdr, other_ip));
    }

    #[test]
    fn rate_limiter_triggers_after_threshold() {
        let rl = IpRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(!rl.check_exceeded(ip, 2, Duration::from_secs(60)));
        assert!(!rl.check_exceeded(ip, 2, Duration::from_secs(60)));
        assert!(rl.check_exceeded(ip, 2, Duration::from_secs(60)));
    }
}
