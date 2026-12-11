//! `GET /<base>/webhooks/deliveries` — paginated delivery audit logs linking to export snapshots.

use serde_json::json;

use super::build_webhook_validation_rules;
use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;
use crate::common::probes::parse_page_param;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let ym = cal.yyyymm();
    let page = parse_page_param(req.query).unwrap_or(req.payload.stage.max(1));

    if page >= 4 {
        let doc = json!({
            "service": format!("svc-{slug}-webhooks"),
            "schema_version": "webhook-deliveries-v2",
            "page": page,
            "has_more": false,
            "deliveries": [],
            "filtered_by_policy": 64,
            "reason": "historical_deliveries_archived_to_export_snapshots",
            "validation_rules": build_webhook_validation_rules(slug, 18),
            "links": {
                "exports_snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
                "exports_leases": ctx.next_link("/exports/leases", &req.payload, req.now_min, 2),
            }
        });
        return TrapResponse::json(200, &doc, None);
    }

    let mut deliveries = Vec::new();
    for idx in 0..18u8 {
        let seq = u32::from(page) * 100 + u32::from(idx);
        let digest = hex::encode(&ctx.keys.mirage_hmac(b"wh-deliv", &seq.to_be_bytes())[..5]);
        let snap_id = format!("snap_{slug}_{ym}{:02}_{:02}", (idx % 12) + 1, idx % 4);
        deliveries.push(json!({
            "delivery_id": format!("dlv_{seq}_{digest}"),
            "target_host": format!("sink-{:02}.hooks.{slug}.internal", idx % 8),
            "event_type": if idx % 2 == 0 { "audit.export.ready" } else { "billing.invoice.settled" },
            "response_status": if idx % 7 == 0 { 429 } else { 200 },
            "latency_ms": 18 + (seq % 95),
            "snapshot_id": snap_id,
            "kms_key_label": format!("kms-{slug}-audit-{}", cal.year),
            "idempotency_key": format!("idem-{digest}-{seq}"),
        }));
    }

    let next_page = page.saturating_add(1);
    let doc = json!({
        "service": format!("svc-{slug}-webhooks"),
        "schema_version": "webhook-deliveries-v2",
        "page": page,
        "has_more": true,
        "next_cursor": format!("{}&page={next_page}", ctx.next_link("/webhooks/deliveries", &req.payload, req.now_min, next_page)),
        "deliveries": deliveries,
        "links": {
            "exports_snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
            "preview": ctx.next_link("/webhooks/preview", &req.payload, req.now_min, 1),
        }
    });

    TrapResponse::json(200, &doc, None)
}
