//! `GET /<base>/webhooks/targets` — internal `.internal` webhook sinks with masked secrets.

use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let mut targets = Vec::new();
    for idx in 0..10u8 {
        let sig_tail = hex::encode(&ctx.keys.mirage_hmac(b"wh-secret", &[idx])[..2]);
        let id_hash = hex::encode(&ctx.keys.mirage_hmac(b"wh-id", &[idx])[..4]);
        targets.push(json!({
            "target_id": format!("wh_{slug}_{idx:02}_{id_hash}"),
            "name": format!("internal-sink-{idx:02}"),
            "destination_url": format!("https://sink-{idx:02}.hooks.{slug}.internal/v2/ingest"),
            "signing_secret_preview": format!("whsec_***{sig_tail}"),
            "signing_algorithm": "hmac-sha256-v2",
            "enabled": idx < 8,
            "subscribed_events": [
                "billing.invoice.settled",
                "audit.export.ready",
                "auth.impersonation.issued"
            ],
            "delivery_profile": "internal-dryrun-v2",
            "egress_policy": "mesh_acl_enforced",
            "owner_contact": format!("webhooks-ops@{slug}.internal"),
        }));
    }

    let doc = json!({
        "service": format!("svc-{slug}-webhooks"),
        "schema_version": "webhook-registry-v2",
        "delivery_profile_header": format!("X-{slug}-Delivery-Profile"),
        "targets": targets,
        "links": {
            "preview": ctx.next_link("/webhooks/preview", &req.payload, req.now_min, 1),
            "deliveries": ctx.next_link("/webhooks/deliveries", &req.payload, req.now_min, 1),
            "exports_snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 1),
        },
        "overrides": [
            {
                "accepted_profile": "internal-dryrun-v2",
                "required_headers": [format!("X-{slug}-Delivery-Profile"), "X-Idempotency-Key"],
                "note": "Preview requests queue through the mesh ACL; live dispatch requires a verified step-up audit assertion or mesh mTLS thumbprint."
            }
        ]
    });

    TrapResponse::json(200, &doc, None)
}
