//! `GET /<base>/reports/audit-diff` — schema-diff & RLS changelog hinting at legacy KMS rewrap.

use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let ym = cal.yyyymm();
    let mut diffs = Vec::new();
    for idx in 0..20u8 {
        let is_anomaly = idx == 14;
        diffs.push(json!({
            "migration_id": format!("{ym}{:02}_rls_policy_{idx:02}", (idx % 28) + 1),
            "relation": if idx.is_multiple_of(2) { "billing_ledger_v2" } else { "audit_events_archive" },
            "policy_owner": format!("dba-bot@{slug}.internal"),
            "predicate": format!("current_setting('app.scope') = 'svc-audit-read' AND partition_id = {}", idx % 6),
            "change_summary": if is_anomaly {
                format!(
                    "Temporary breakglass override header X-{slug}-Key-Revision retained for legacy_v1 KMS rewrap on snap_{slug}_{ym}08_07 (offset 2); pending decommission."
                )
            } else {
                "Updated row-level security predicate separating ops-ro from svc-audit-read claims.".to_owned()
            },
            "rollback_status": if is_anomaly { "override_active" } else { "completed" },
        }));
    }

    let doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "schema_revision": format!("{:04}.{:02}.{:02}", cal.year, cal.month, cal.day),
            "links": {
                "impersonate": ctx.next_link("/auth/impersonate", &req.payload, req.now_min, 2),
                "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
                "reports_query": ctx.next_link("/reports/query", &req.payload, req.now_min, 2),
                "graphql_legacy_v1": ctx.next_link("/graphql", &req.payload, req.now_min, 1),
                "webhooks_targets": ctx.next_link("/webhooks/targets", &req.payload, req.now_min, 1),
            }
        },
        "diffs": diffs,
    });

    TrapResponse::json(200, &doc, None)
}
