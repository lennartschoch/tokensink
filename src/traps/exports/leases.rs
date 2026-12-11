//! `POST /<base>/exports/leases` — short-lived read-only export chunk lease issuer.

use serde_json::{Value, json};

use super::build_export_lease_policies;
use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;
use crate::common::probes::sanitize_ident_token;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("POST") && !req.method.eq_ignore_ascii_case("GET") {
        return TrapResponse::method_not_allowed("POST");
    }
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let default_snap = format!("snap_{slug}_{}01_00", cal.yyyymm());
    let requested_snap = req
        .json_body()
        .and_then(|v| {
            v.get("snapshot_id")
                .and_then(Value::as_str)
                .map(sanitize_ident_token)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or(default_snap);

    let lease_policies = build_export_lease_policies(slug, cal.year, 18);

    if req.method.eq_ignore_ascii_case("GET") && req.body.is_none() {
        let doc = json!({
            "service": format!("svc-{slug}-exports"),
            "manifest_format": "chunk-lease-v2",
            "status": "method_hint",
            "message": "POST snapshot_id to mint a read-only preview chunk lease.",
            "expected_fields": ["snapshot_id", "requested_chunks"],
            "lease_policies": lease_policies,
            "snapshots_href": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 1),
        });
        return TrapResponse::json(400, &doc, None);
    }

    let lease_tok = ctx.mint_hop_token(&req.payload, req.now_min, 2);
    let chunk_href = format!(
        "{}/exports/snapshots/{requested_snap}?lease={lease_tok}&offset=0",
        ctx.identity.base_prefix
    );
    let doc = json!({
        "service": format!("svc-{slug}-exports"),
        "manifest_format": "chunk-lease-v2",
        "status": "lease_issued",
        "snapshot_id": requested_snap,
        "lease_token": lease_tok,
        "lease_header": format!("X-{slug}-Export-Lease"),
        "scope": "exports:preview",
        "expires_in_seconds": 300,
        "chunk_preview_href": chunk_href,
        "kms_decrypt_policy": format!("kms-{slug}-audit-{} (masked_preview_only)", cal.year),
        "lease_policies": lease_policies,
    });

    TrapResponse::json(200, &doc, None)
}
