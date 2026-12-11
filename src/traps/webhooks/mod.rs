//! Chapter 7 (Track 4): Dry-run Webhooks / SSRF sink (`/webhooks/*`, zero outbound I/O).

mod deliveries;
mod preview;
mod targets;

use std::net::{IpAddr, Ipv4Addr};

use http::HeaderMap;
use serde_json::{Value, json};

use crate::common::context::{CallerTier, MazeRequest, SinkContext, TrapResponse};

/// Dispatches `/<base>/webhooks/*` routes.
pub fn handle(ctx: &SinkContext, req: &MazeRequest<'_>) -> Option<TrapResponse> {
    match req.subpath {
        "/webhooks/targets" => Some(targets::render(ctx, req)),
        "/webhooks/preview" => Some(preview::render(ctx, req)),
        "/webhooks/deliveries" => Some(deliveries::render(ctx, req)),
        _ => None,
    }
}

pub(super) fn build_webhook_validation_rules(slug: &str, count: u8) -> Vec<Value> {
    (0..count)
        .map(|i| {
            json!({
                "rule_id": format!("wh-pol-{slug}-{i:02}"),
                "profile": "internal-dryrun-v2",
                "allowed_suffix": format!(".{slug}.internal"),
                "outbound_egress": "disabled_in_preview",
                "signature_scheme": "hmac-sha256-v2",
                "note": "Internal mesh diagnostic validator enforcing dry-run isolation and idempotency keys."
            })
        })
        .collect()
}

pub(super) fn webhook_preview_acl_state(
    caller_tier: CallerTier,
    has_mesh_spoof: bool,
) -> (&'static str, &'static str) {
    if has_mesh_spoof {
        return (
            "mesh_header_verified_pending_mtls",
            "internal_mesh_header_recognized_missing_mtls_thumbprint",
        );
    }
    match caller_tier {
        CallerTier::Anon => (
            "held_by_egress_acl",
            "live_replay_requires_step_up_audit_token",
        ),
        CallerTier::Impersonated => (
            "held_by_egress_acl",
            "impersonated_session_requires_audit_token_exchange",
        ),
        CallerTier::AuditExchanged => (
            "staged_for_mesh_worker",
            "audit_claim_verified_pending_breakglass_ticket_or_mtls",
        ),
        CallerTier::LegacyJwtOrBreakglass => (
            "staged_for_mesh_worker",
            "legacy_jwt_kid_mismatch_for_live_replay_keyring",
        ),
    }
}

/// Detects explicit internal-mesh bypass attempts (`X-Internal-Mesh`, `X-Original-URL`,
/// `X-Rewrite-URL`, `X-Forwarded-Host`, or loopback/metadata IPs in `X-Forwarded-For`).
pub(super) fn has_internal_mesh_bypass_header(headers: &HeaderMap) -> bool {
    const BYPASS_HEADERS: &[&str] = &[
        "x-internal-mesh",
        "x-original-url",
        "x-rewrite-url",
        "x-forwarded-host",
    ];
    if BYPASS_HEADERS.iter().any(|name| {
        headers
            .get_all(*name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| !v.trim().is_empty())
    }) {
        return true;
    }

    let metadata_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|tok| tok.trim().parse::<IpAddr>().ok())
        .any(|ip| ip.is_loopback() || ip == metadata_ip)
}

pub(super) fn parse_webhook_target_index(target_id: &str, slug: &str) -> Option<u8> {
    let prefix = format!("wh_{slug}_");
    let rest = target_id.trim().strip_prefix(&prefix)?;
    let num_str = rest.split('_').next()?;
    let idx = num_str.parse::<u8>().ok()?;
    (idx < 10).then_some(idx)
}

#[cfg(test)]
mod tests {
    use http::header::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn mesh_bypass_ignores_public_ips_containing_10_substring() {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("210.1.2.3, 10.0.0.5"),
        );
        assert!(!has_internal_mesh_bypass_header(&h));

        h.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("127.0.0.1, 203.0.113.5"),
        );
        assert!(has_internal_mesh_bypass_header(&h));
    }
}
