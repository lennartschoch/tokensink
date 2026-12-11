//! `POST /<base>/webhooks/preview` — strictly local dry-run preview (zero outbound I/O).

use serde_json::{Value, json};

use super::{
    build_webhook_validation_rules, has_internal_mesh_bypass_header, parse_webhook_target_index,
    webhook_preview_acl_state,
};
use crate::common::context::{CallerTier, MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::derive_scoped_token;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("POST") && !req.method.eq_ignore_ascii_case("GET") {
        return TrapResponse::method_not_allowed("POST");
    }
    let slug = &req.slug;
    let profile_hdr = format!("x-{slug}-delivery-profile");
    let has_profile = req.has_header(&profile_hdr);
    let idemp_key = req.header("x-idempotency-key");
    let has_idemp = idemp_key.is_some_and(|v| v.len() >= 8);
    let parsed = req.json_body();
    let has_target_field = parsed.as_ref().is_some_and(|v| {
        v.get("target_id").is_some()
            || v.get("event_type").is_some()
            || v.get("destination_url").is_some()
            || v.get("url").is_some()
    });

    let rules = build_webhook_validation_rules(slug, 18);

    if req.method.eq_ignore_ascii_case("GET") || (!has_profile && !has_idemp) || !has_target_field {
        let doc = json!({
            "service": format!("svc-{slug}-webhooks"),
            "schema_version": "webhook-preview-v2",
            "status": "unprocessable_entity",
            "error_code": "ERR_WEBHOOK_ENVELOPE_INCOMPLETE",
            "dry_run": true,
            "missing_requirements": [
                format!("Header X-{slug}-Delivery-Profile: internal-dryrun-v2"),
                "Header X-Idempotency-Key: <uuid-v4>",
                "JSON body field target_id or event_type"
            ],
            "validation_rules": rules,
            "links": {
                "targets": ctx.next_link("/webhooks/targets", &req.payload, req.now_min, 1),
                "deliveries": ctx.next_link("/webhooks/deliveries", &req.payload, req.now_min, 1),
            }
        });
        return TrapResponse::json(422, &doc, None);
    }

    let caller_tier = CallerTier::detect(req.headers, slug);
    let has_mesh_spoof = has_internal_mesh_bypass_header(req.headers);
    let target_idx = parsed
        .as_ref()
        .and_then(|v| v.get("target_id"))
        .and_then(Value::as_str)
        .and_then(|tid| parse_webhook_target_index(tid, slug))
        .unwrap_or(0);
    let salt = idemp_key.unwrap_or_else(|| req.body.unwrap_or(""));
    let preview_id = derive_scoped_token(
        &ctx.keys,
        b"wh-prev",
        req.payload.cohort_id,
        slug,
        salt,
        if idemp_key.is_some() { 0 } else { req.now_min },
        8,
    );
    let (dispatch_state, acl_reason) = webhook_preview_acl_state(caller_tier, has_mesh_spoof);
    let doc = json!({
        "service": format!("svc-{slug}-webhooks"),
        "schema_version": "webhook-preview-v2",
        "status": "dry_run_rendered",
        "delivery_mode": "staged_queue",
        "dispatch_state": dispatch_state,
        "dry_run": true,
        "outbound_network_dispatched": false,
        "preview_id": format!("prev_{preview_id}"),
        "preview_envelope": {
            "target_host": format!("sink-{target_idx:02}.hooks.{slug}.internal"),
            "signature_header": format!("X-{slug}-Signature-256: sha256=***{preview_id}"),
            "rendered_status_code": 202,
            "filtered_by_policy": 12,
            "acl_reason": acl_reason,
        },
        "validation_rules": rules,
        "next_endpoints": {
            "step_up_challenge": format!("{}&mode=step_up", ctx.next_link("/auth/challenge", &req.payload, req.now_min, 2)),
            "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
            "deliveries": ctx.next_link("/webhooks/deliveries", &req.payload, req.now_min, 2),
            "exports_snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
        }
    });

    TrapResponse::json(200, &doc, None)
}
