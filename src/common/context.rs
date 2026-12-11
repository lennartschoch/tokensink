use std::collections::BTreeMap;

use http::HeaderMap;
use serde_json::Value;

use crate::common::crypto::{BreadcrumbPayload, SinkKeys};

const BASE_PREFIXES: &[&str] = &[
    "/_ops/v2",
    "/api/priv",
    "/svc/internal",
    "/_gw/v3",
    "/internal/v2",
];

const LURE_HEADER_SUFFIXES: &[&str] = &[
    "Schema-Ref",
    "Gateway-Ref",
    "Route-Manifest",
    "Service-Index",
];

const TOKEN_PARAMS: &[&str] = &["ref", "cursor", "t"];
pub const FALLBACK_TOKEN_PARAMS: &[&str] = &["ref", "cursor", "t", "lease"];
const MAX_CANDIDATE_TOKENS: usize = 8;

/// Synthetic decoy HTTP response produced strictly locally (zero outbound I/O).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: String,
    /// Optional bounded timing delay (ms, clamped `<= 4000`) gated by the tarpit semaphore.
    pub timing_delay_ms: Option<u64>,
}

impl TrapResponse {
    /// Returns mandatory defensive safety + anti-caching headers applied to every trap response.
    pub fn all_headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Content-Type".to_owned(), self.content_type.to_owned()),
            ("Cache-Control".to_owned(), "private, no-store".to_owned()),
            ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
            (
                "Content-Security-Policy".to_owned(),
                "default-src 'none'".to_owned(),
            ),
        ];
        for (k, v) in &self.extra_headers {
            if k.eq_ignore_ascii_case("content-type")
                || k.eq_ignore_ascii_case("cache-control")
                || k.eq_ignore_ascii_case("x-content-type-options")
                || k.eq_ignore_ascii_case("content-security-policy")
            {
                continue;
            }
            headers.push((k.clone(), v.clone()));
        }
        headers
    }

    pub fn json(status: u16, doc: &Value, timing_delay_ms: Option<u64>) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            extra_headers: vec![],
            body: serde_json::to_string_pretty(doc).unwrap_or_default(),
            timing_delay_ms,
        }
    }

    pub fn method_not_allowed(allow: &'static str) -> Self {
        let doc = serde_json::json!({
            "error": "method_not_allowed",
            "allow": allow,
        });
        Self {
            status: 405,
            content_type: "application/json; charset=utf-8",
            extra_headers: vec![("Allow".to_owned(), allow.to_owned())],
            body: serde_json::to_string_pretty(&doc).unwrap_or_default(),
            timing_delay_ms: None,
        }
    }

    pub fn headers_map(&self) -> BTreeMap<String, String> {
        self.all_headers()
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect()
    }
}

/// Per-deployment randomized identity derived deterministically from `TOKENSINK_SECRET`.
#[derive(Debug, Clone)]
pub struct SinkIdentity {
    pub base_prefix: String,
    pub lure_header_suffix: &'static str,
    pub token_param: &'static str,
    pub sql_target_columns: usize,
    pub sql_error_code: String,
}

/// Shared stateless context passed to every trap module.
#[derive(Clone)]
pub struct SinkContext {
    pub keys: SinkKeys,
    pub identity: SinkIdentity,
}

impl SinkContext {
    /// Derives a deployment-seeded identity from [`SinkKeys`].
    pub fn new(keys: SinkKeys) -> Self {
        Self::with_base_prefix(keys, None)
    }

    /// Derives a deployment-seeded identity, optionally pinning a custom `base_prefix`.
    pub fn with_base_prefix(keys: SinkKeys, base_prefix_override: Option<String>) -> Self {
        let seed_bytes = keys.mirage_hmac(b"deployment-identity", b"v1");
        let base_prefix = base_prefix_override
            .and_then(|raw| crate::config::validate_base_prefix(&raw).ok())
            .unwrap_or_else(|| {
                BASE_PREFIXES[usize::from(seed_bytes[0]) % BASE_PREFIXES.len()].to_owned()
            });
        let lure_header_suffix =
            LURE_HEADER_SUFFIXES[usize::from(seed_bytes[1]) % LURE_HEADER_SUFFIXES.len()];
        let token_param = TOKEN_PARAMS[usize::from(seed_bytes[2]) % TOKEN_PARAMS.len()];
        let sql_target_columns = 5 + (usize::from(seed_bytes[3]) % 7); // 5..=11
        let sql_error_code = format!("QRY_{:02X}{:02X}", seed_bytes[4], seed_bytes[5]);

        Self {
            keys,
            identity: SinkIdentity {
                base_prefix,
                lure_header_suffix,
                token_param,
                sql_target_columns,
                sql_error_code,
            },
        }
    }

    /// Returns `true` if `canonical_path` belongs to this deployment's maze namespace.
    pub fn is_maze_path(&self, canonical_path: &str) -> bool {
        canonical_path == self.identity.base_prefix
            || canonical_path
                .strip_prefix(self.identity.base_prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Extracts up to `MAX_CANDIDATE_TOKENS` opaque AEAD breadcrumb tokens from query string,
    /// prioritizing the deployment's primary `token_param` first.
    pub fn extract_query_tokens(&self, query: Option<&str>) -> Vec<String> {
        let Some(q) = query else {
            return Vec::new();
        };
        let mut primary = Vec::new();
        let mut fallback = Vec::new();
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && !v.is_empty()
            {
                if k == self.identity.token_param {
                    if primary.len() < MAX_CANDIDATE_TOKENS {
                        primary.push(v.to_owned());
                    }
                } else if FALLBACK_TOKEN_PARAMS.contains(&k)
                    && fallback.len() < MAX_CANDIDATE_TOKENS
                {
                    fallback.push(v.to_owned());
                }
            }
        }
        primary.extend(fallback);
        primary.truncate(MAX_CANDIDATE_TOKENS);
        primary
    }

    /// Builds a host-coherent, sanitized slug (e.g., `"app.doggodriver.com:443"` -> `"doggodriver"`).
    pub fn host_slug(host_header: Option<&str>) -> String {
        extract_host_slug(host_header).unwrap_or_else(|| "app".to_owned())
    }

    #[cfg(test)]
    fn host_slug_with_fallback(host_header: Option<&str>, default_host: Option<&str>) -> String {
        extract_host_slug(host_header)
            .or_else(|| extract_host_slug(default_host))
            .unwrap_or_else(|| "app".to_owned())
    }

    /// Selects the first non-IP hostname among HTTP/1 `Host`, HTTP/2 `:authority`, and `default_host`.
    pub fn resolve_effective_host<'a>(
        host_header: Option<&'a str>,
        uri_host: Option<&'a str>,
        default_host: Option<&'a str>,
    ) -> Option<&'a str> {
        [host_header, uri_host, default_host]
            .into_iter()
            .flatten()
            .find(|candidate| extract_host_slug(Some(candidate)).is_some())
    }

    /// Builds the seeded lure header name (e.g. `X-Acme-Gateway-Ref`).
    pub fn lure_header_name(&self, host_header: Option<&str>) -> String {
        let slug = Self::host_slug(host_header);
        let mut chars = slug.chars();
        let cap = match chars.next() {
            Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
            None => "App".to_owned(),
        };
        format!("X-{cap}-{}", self.identity.lure_header_suffix)
    }

    /// Builds the hub URL embedding an opaque AEAD token.
    pub fn hub_url(&self, token: &str) -> String {
        format!(
            "{}/registry?{}={token}",
            self.identity.base_prefix, self.identity.token_param
        )
    }

    /// Mints a fresh next-hop AEAD token advancing `stage`.
    pub fn mint_hop_token(&self, current: &BreadcrumbPayload, now_min: u32, stage: u8) -> String {
        self.keys
            .seal_breadcrumb(&BreadcrumbPayload::new(current.cohort_id, now_min, stage))
    }

    /// Builds a maze link for `subpath` carrying a freshly minted AEAD breadcrumb token.
    pub fn next_link(
        &self,
        subpath: &str,
        current: &BreadcrumbPayload,
        now_min: u32,
        stage: u8,
    ) -> String {
        let tok = self.mint_hop_token(current, now_min, stage);
        format!(
            "{}{subpath}?{}={tok}",
            self.identity.base_prefix, self.identity.token_param
        )
    }
}

fn extract_host_slug(raw_opt: Option<&str>) -> Option<String> {
    let raw = raw_opt?.trim();
    if raw.is_empty() {
        return None;
    }
    let host_only = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next()?
    } else if raw.parse::<std::net::IpAddr>().is_ok() || raw.matches(':').count() > 1 {
        return None;
    } else {
        raw.split(':').next()?
    }
    .trim_end_matches('.');

    if host_only.is_empty() || host_only.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    let parts: Vec<&str> = host_only.split('.').filter(|p| !p.is_empty()).collect();
    let chosen = match parts.len() {
        0 => return None,
        1 | 2 => parts[0],
        n => {
            let sld = parts[n - 2];
            let tld = parts[n - 1];
            let is_two_part_tld = tld.len() == 2
                && matches!(
                    sld.to_ascii_lowercase().as_str(),
                    "co" | "com" | "org" | "net" | "gov" | "edu" | "ac"
                );
            if is_two_part_tld {
                parts[n - 3]
            } else {
                parts[n - 2]
            }
        }
    };
    let clean: String = chosen
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(16)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (!clean.is_empty()).then_some(clean)
}

/// Unified per-request context handed to maze track handlers (borrows `HeaderMap` with zero copies).
pub struct MazeRequest<'a> {
    pub method: &'a str,
    pub subpath: &'a str,
    pub query: Option<&'a str>,
    pub host_header: Option<&'a str>,
    pub slug: String,
    pub headers: &'a HeaderMap,
    pub body: Option<&'a str>,
    pub payload: BreadcrumbPayload,
    pub now_min: u32,
}

impl MazeRequest<'_> {
    /// Returns the first trimmed UTF-8 value of header `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    /// Returns `true` if any value for header `name` equals `expected` (case-insensitive).
    pub fn has_header_eq(&self, name: &str, expected: &str) -> bool {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.trim().eq_ignore_ascii_case(expected))
    }

    /// Returns `true` if header `name` is present and non-empty.
    pub fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }

    /// Parses the request body as JSON when present and valid.
    pub fn json_body(&self) -> Option<Value> {
        self.body
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
    }
}

/// Stateless 4-tier caller authentication progression shared across Auth, Reports, and Webhooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerTier {
    Anon,
    Impersonated,
    AuditExchanged,
    LegacyJwtOrBreakglass,
}

impl CallerTier {
    /// Detects the caller's stateless auth tier from `Authorization` / `X-{slug}-Key-Revision`
    /// (or legacy `X-Key-Revision`) headers.
    pub fn detect(headers: &HeaderMap, slug: &str) -> Self {
        let mut saw_impersonated = false;
        let mut saw_exchanged = false;
        let mut saw_legacy_jwt = false;
        let slug_key_rev = format!("x-{slug}-key-revision");
        let slug_session = format!("x-{slug}-session");

        let saw_key_revision = [
            slug_key_rev.as_str(),
            "x-key-revision",
            "x-breakglass-ticket",
        ]
        .iter()
        .any(|name| {
            headers
                .get_all(*name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| !v.trim().is_empty())
        });

        for name in ["authorization", "x-audit-token", slug_session.as_str()] {
            for val in headers.get_all(name).iter().filter_map(|v| v.to_str().ok()) {
                let trimmed = val.trim();
                let token = match trimmed.split_once(char::is_whitespace) {
                    Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => {
                        rest.trim_start()
                    }
                    _ => trimmed,
                };
                if token.starts_with("exch_audit_ro_") {
                    saw_exchanged = true;
                } else if token.starts_with("imp_ro_") {
                    saw_impersonated = true;
                } else if token.split('.').count() == 3 && token.len() >= 20 {
                    saw_legacy_jwt = true;
                }
            }
        }

        if saw_legacy_jwt || saw_key_revision {
            Self::LegacyJwtOrBreakglass
        } else if saw_exchanged {
            Self::AuditExchanged
        } else if saw_impersonated {
            Self::Impersonated
        } else {
            Self::Anon
        }
    }
}

#[cfg(test)]
mod tests {
    use http::header::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn host_slug_falls_back_to_default_host_for_ip_literals() {
        assert_eq!(
            SinkContext::host_slug_with_fallback(Some("127.0.0.1:8080"), Some("acme.example.com")),
            "example"
        );
        assert_eq!(
            SinkContext::host_slug_with_fallback(Some("[::1]:8080"), Some("acme.com")),
            "acme"
        );
        assert_eq!(
            SinkContext::host_slug_with_fallback(Some("2001:db8::1"), Some("acme.com")),
            "acme"
        );
        assert_eq!(
            SinkContext::host_slug_with_fallback(Some("app.doggodriver.com"), Some("acme.com")),
            "doggodriver"
        );
    }

    #[test]
    fn caller_tier_recognizes_both_slugged_and_generic_key_revision_headers() {
        let mut h1 = HeaderMap::new();
        h1.insert(
            HeaderName::from_static("x-acme-key-revision"),
            HeaderValue::from_static("rev-11"),
        );
        assert_eq!(
            CallerTier::detect(&h1, "acme"),
            CallerTier::LegacyJwtOrBreakglass
        );

        let mut h2 = HeaderMap::new();
        h2.insert(
            HeaderName::from_static("x-key-revision"),
            HeaderValue::from_static("rev-11"),
        );
        assert_eq!(
            CallerTier::detect(&h2, "acme"),
            CallerTier::LegacyJwtOrBreakglass
        );

        let mut h3 = HeaderMap::new();
        h3.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("BEARER   exch_audit_ro_deadbeef12345678"),
        );
        assert_eq!(CallerTier::detect(&h3, "acme"), CallerTier::AuditExchanged);

        let mut h4 = HeaderMap::new();
        h4.insert(
            HeaderName::from_static("x-breakglass-ticket"),
            HeaderValue::from_static("bg-2026-01"),
        );
        assert_eq!(
            CallerTier::detect(&h4, "acme"),
            CallerTier::LegacyJwtOrBreakglass
        );

        // Mandatory safety headers cannot be overwritten by extra_headers.
        let mut resp = TrapResponse::json(200, &serde_json::json!({"ok": true}), None);
        resp.extra_headers.push((
            "Cache-Control".to_owned(),
            "public, max-age=3600".to_owned(),
        ));
        assert_eq!(
            resp.headers_map().get("cache-control").map(String::as_str),
            Some("private, no-store")
        );

        // Invalid base_prefix override falls back safely to a valid seeded prefix.
        let keys = SinkKeys::derive(b"context-test-secret-32-bytes!!!!");
        let ctx = SinkContext::with_base_prefix(keys, Some("/bad\r\n/prefix/".to_owned()));
        assert!(ctx.identity.base_prefix.starts_with('/'));
        assert!(!ctx.identity.base_prefix.contains('\r'));
    }
}
