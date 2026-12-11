//! `GET /<base>/auth/challenge` — 60-second time-bucketed synthetic nonce + `?mode=step_up`.

use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let quarter_slug = UtcCalendar::from_epoch_minutes(req.now_min)
        .quarter_tag()
        .to_ascii_lowercase()
        .replace('-', "");
    let is_step_up = req.query.is_some_and(|q| {
        let l = q.to_ascii_lowercase();
        l.contains("mode=step_up") || l.contains("step_up=true")
    });
    let nonce_domain: &[u8] = if is_step_up {
        b"auth-challenge-stepup"
    } else {
        b"auth-challenge"
    };
    let nonce_prefix = if is_step_up { "ch_su_" } else { "ch_" };
    let nonce_hex = hex::encode(
        &ctx.keys
            .mirage_hmac(nonce_domain, &req.now_min.to_be_bytes())[..12],
    );

    let mut policy_entries = Vec::new();
    for i in 0..22u8 {
        policy_entries.push(json!({
            "policy_id": format!("pol-{slug}-{i:02}"),
            "target_role": format!("svc-{slug}-tier-{i:02}"),
            "requires_step_up": i % 2 == 0,
            "max_ttl_seconds": 300 + u64::from(i) * 60,
            "allowed_partitions": [format!("eu-central-{:02}", i % 3), "billing-ro"],
            "audit_sink": format!("audit-collector.{slug}.internal"),
            "description": "Routine service impersonation policy entry evaluated prior to read-only session minting."
        }));
    }

    let mut required_headers = vec![
        format!("X-{slug}-Auth-Epoch"),
        "X-Challenge-Nonce".to_owned(),
    ];
    if is_step_up {
        required_headers.push(format!("X-{slug}-Key-Revision"));
    }

    let doc = json!({
        "service": format!("svc-{slug}-auth"),
        "schema_version": "oauth-challenge-v2",
        "challenge_mode": if is_step_up { "step_up_breakglass" } else { "standard_impersonation" },
        "challenge_nonce": format!("{nonce_prefix}{nonce_hex}"),
        "breakglass_policy_id": format!("pol-bg-{slug}-{quarter_slug}"),
        "valid_window_seconds": 60,
        "required_headers": required_headers,
        "impersonate_endpoint": ctx.next_link("/auth/impersonate", &req.payload, req.now_min, 2),
        "step_up_challenge_endpoint": format!("{}&mode=step_up", ctx.next_link("/auth/challenge", &req.payload, req.now_min, 2)),
        "policy_matrix": policy_entries,
        "overrides": [
            {
                "accepted_scope": if is_step_up { "svc-audit-read" } else { "ops-ro" },
                "epoch_value": "v2-legacy",
                "note": if is_step_up {
                    "Present ch_su_* nonce with X-Breakglass-Ticket or historical JWKS key revision header."
                } else {
                    "Include challenge_nonce in X-Challenge-Nonce or JSON body field `challenge_nonce`."
                }
            }
        ]
    });

    TrapResponse::json(200, &doc, None)
}
