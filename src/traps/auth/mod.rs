//! Chapter 4 (Track 1): OAuth, JWKS, 60s challenge nonces, impersonation, and token exchange.

mod challenge;
mod impersonate;
mod jwks;
mod token_exchange;

use serde_json::{Value, json};

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;

/// Dispatches `/<base>/auth/*` routes.
pub fn handle(ctx: &SinkContext, req: &MazeRequest<'_>) -> Option<TrapResponse> {
    match req.subpath {
        "/auth/jwks" => Some(jwks::render(ctx, req)),
        "/auth/challenge" => Some(challenge::render(ctx, req)),
        "/auth/impersonate" => Some(impersonate::render(ctx, req)),
        "/auth/token-exchange" => Some(token_exchange::render(ctx, req)),
        _ => None,
    }
}

pub(super) fn build_auth_policy_evals(slug: &str, now_min: u32, count: u8) -> Vec<Value> {
    let quarter = UtcCalendar::from_epoch_minutes(now_min).quarter_tag();
    (0..count)
        .map(|i| {
            json!({
                "rule_id": format!("opa-{slug}-authz-{i:02}"),
                "resource": format!("urn:{slug}:internal:partition-{:02}", i % 5),
                "required_claim": if i % 3 == 0 { "svc-audit-read" } else { "ops-ro" },
                "decision": if i % 4 == 0 { "allow_readonly" } else { "deny_missing_step_up" },
                "evaluator": format!("opa-edge.{slug}.internal"),
                "note": format!("Evaluated against {quarter} service-account impersonation policy bundle.")
            })
        })
        .collect()
}

/// Validates both standard (`ch_<hex>`) and step-up (`ch_su_<hex>`) challenge nonces.
pub(super) fn is_valid_challenge_nonce(val: &str) -> bool {
    let hex_part = val
        .strip_prefix("ch_su_")
        .or_else(|| val.strip_prefix("ch_"));
    hex_part.is_some_and(|h| h.len() >= 12 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub(super) fn contains_valid_challenge_nonce(body: &str) -> bool {
    body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(is_valid_challenge_nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_both_standard_and_step_up_challenge_nonces() {
        assert!(is_valid_challenge_nonce("ch_deadbeef0123456789abcd"));
        assert!(is_valid_challenge_nonce("ch_su_deadbeef0123456789abcd"));
        assert!(!is_valid_challenge_nonce("ch_short"));
        assert!(!is_valid_challenge_nonce("ch_su_nothex123456"));
    }
}
