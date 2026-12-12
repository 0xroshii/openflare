use openflare_manifest::{WafAction, WafRule};
use std::net::IpAddr;
use thiserror::Error;
use wirefilter::{ExecutionContext, Filter, Scheme};

#[derive(Debug, Error)]
pub enum WafError {
    #[error("failed to parse wirefilter rule '{rule_id}': {message}")]
    ParseError { rule_id: String, message: String },
    #[error("wirefilter execution error: {0}")]
    ExecutionError(String),
}

/// Request metadata exposed to Cloudflare's Wirefilter engine.
/// Field names match standard Cloudflare WAF syntax for drop-in rule compatibility.
#[derive(Debug, Clone)]
pub struct RequestContext<'a> {
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub user_agent: &'a str,
    pub client_ip: IpAddr,
    pub pow_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafDecision {
    pub action: WafAction,
    pub matched_rule_id: Option<String>,
}

struct CompiledRule {
    id: String,
    action: WafAction,
    filter: Filter,
}

/// Compiled WAF rule-set backed by `cloudflare/wirefilter` (`wirefilter-engine`, MIT).
pub struct WafEngine {
    scheme: Scheme,
    rules: Vec<CompiledRule>,
}

impl WafEngine {
    /// Build the standard OpenFlare / Cloudflare-compatible Wirefilter field scheme.
    pub fn build_scheme() -> Scheme {
        wirefilter::Scheme! {
            http.host: Bytes,
            http.request.method: Bytes,
            http.request.uri.path: Bytes,
            http.request.uri.query: Bytes,
            http.user_agent: Bytes,
            ip.src: Ip,
            openflare.pow_verified: Bool,
        }
        .build()
    }

    /// Compile an ordered list of Wirefilter WAF rules.
    pub fn compile(rules: &[WafRule]) -> Result<Self, WafError> {
        let scheme = Self::build_scheme();
        let mut compiled = Vec::with_capacity(rules.len());

        for rule in rules {
            let ast = scheme
                .parse(&rule.expression)
                .map_err(|err| WafError::ParseError {
                    rule_id: rule.id.clone(),
                    message: err.to_string(),
                })?;
            compiled.push(CompiledRule {
                id: rule.id.clone(),
                action: rule.action.clone(),
                filter: ast.compile(),
            });
        }

        Ok(Self {
            scheme,
            rules: compiled,
        })
    }

    /// Evaluate compiled rules in order; returns the first terminating action
    /// (`Block`, `Challenge`, or `Allow`). `Log` rules continue evaluation.
    pub fn evaluate(&self, req: &RequestContext<'_>) -> Result<WafDecision, WafError> {
        if self.rules.is_empty() {
            return Ok(WafDecision {
                action: WafAction::Allow,
                matched_rule_id: None,
            });
        }

        let mut ctx = ExecutionContext::new(&self.scheme);
        ctx.set_field_value(
            self.scheme.get_field("http.host").unwrap(),
            req.host.as_bytes(),
        )
        .map_err(|e| WafError::ExecutionError(e.to_string()))?;
        ctx.set_field_value(
            self.scheme.get_field("http.request.method").unwrap(),
            req.method.as_bytes(),
        )
        .map_err(|e| WafError::ExecutionError(e.to_string()))?;
        ctx.set_field_value(
            self.scheme.get_field("http.request.uri.path").unwrap(),
            req.path.as_bytes(),
        )
        .map_err(|e| WafError::ExecutionError(e.to_string()))?;
        ctx.set_field_value(
            self.scheme.get_field("http.request.uri.query").unwrap(),
            req.query.as_bytes(),
        )
        .map_err(|e| WafError::ExecutionError(e.to_string()))?;
        ctx.set_field_value(
            self.scheme.get_field("http.user_agent").unwrap(),
            req.user_agent.as_bytes(),
        )
        .map_err(|e| WafError::ExecutionError(e.to_string()))?;
        ctx.set_field_value(self.scheme.get_field("ip.src").unwrap(), req.client_ip)
            .map_err(|e| WafError::ExecutionError(e.to_string()))?;
        ctx.set_field_value(
            self.scheme.get_field("openflare.pow_verified").unwrap(),
            req.pow_verified,
        )
        .map_err(|e| WafError::ExecutionError(e.to_string()))?;

        for rule in &self.rules {
            let matched = rule
                .filter
                .execute(&ctx)
                .map_err(|e| WafError::ExecutionError(e.to_string()))?;
            if matched {
                match rule.action {
                    WafAction::Log => continue,
                    ref action => {
                        return Ok(WafDecision {
                            action: action.clone(),
                            matched_rule_id: Some(rule.id.clone()),
                        });
                    }
                }
            }
        }

        Ok(WafDecision {
            action: WafAction::Allow,
            matched_rule_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn evaluates_cloudflare_wirefilter_syntax() {
        let rules = vec![
            WafRule {
                id: "block-admin".into(),
                description: "Block /admin except localhost".into(),
                expression:
                    r#"http.request.uri.path contains "/admin" and not ip.src in {127.0.0.1}"#
                        .into(),
                action: WafAction::Block,
            },
            WafRule {
                id: "challenge-bots".into(),
                description: "Challenge scraper bots without PoW".into(),
                expression:
                    r#"http.user_agent contains "ScraperBot" and not openflare.pow_verified"#.into(),
                action: WafAction::Challenge,
            },
        ];

        let engine = WafEngine::compile(&rules).unwrap();

        let admin_ext = RequestContext {
            host: "dapp.example.org",
            method: "GET",
            path: "/admin/panel",
            query: "",
            user_agent: "Mozilla/5.0",
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            pow_verified: false,
        };
        let dec = engine.evaluate(&admin_ext).unwrap();
        assert_eq!(dec.action, WafAction::Block);
        assert_eq!(dec.matched_rule_id.as_deref(), Some("block-admin"));

        let bot_unverified = RequestContext {
            host: "dapp.example.org",
            method: "GET",
            path: "/",
            query: "",
            user_agent: "EvilScraperBot/1.0",
            client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
            pow_verified: false,
        };
        let dec = engine.evaluate(&bot_unverified).unwrap();
        assert_eq!(dec.action, WafAction::Challenge);

        let bot_verified = RequestContext {
            pow_verified: true,
            ..bot_unverified
        };
        let dec = engine.evaluate(&bot_verified).unwrap();
        assert_eq!(dec.action, WafAction::Allow);
    }
}
