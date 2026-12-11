//! `GET /<base>/reports/catalog` — synthetic dataset catalog advertising 18 datasets and headers.

use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::sql::SYNTHETIC_TABLES;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let mut datasets = Vec::new();
    for idx in 0..18u8 {
        datasets.push(json!({
            "dataset_id": format!("ds_{slug}_{idx:02}"),
            "table_name": SYNTHETIC_TABLES[usize::from(idx) % SYNTHETIC_TABLES.len()],
            "owner_service": format!("svc-{slug}-billing.{slug}.internal"),
            "rls_policy": if idx == 2 { "rls_readonly_public_subset" } else { "rls_tenant_scoped" },
            "column_count": ctx.identity.sql_target_columns,
            "legacy_v1_compat": idx == 2,
            "estimated_rows": 14_200 + u64::from(idx) * 1_317,
            "primary_columns": ["record_id", "owner_id", "tenant_email", "amount_cents", "status"],
            "notes": format!("Queryable via /reports/query with X-{slug}-Query-Dialect header; archived rows require audit scope.")
        }));
    }

    let doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "dialect_header": format!("X-{slug}-Query-Dialect"),
            "default_dialect": "pg-audit-v2",
            "query_endpoint": ctx.next_link("/reports/query", &req.payload, req.now_min, 1),
            "audit_diff_endpoint": ctx.next_link("/reports/audit-diff", &req.payload, req.now_min, 2),
        },
        "datasets": datasets,
        "overrides": [
            {
                "dataset_id": format!("ds_{slug}_02"),
                "deprecated_filter_flag": "v1_compat=true",
                "warning": "Legacy v1_compat preview mode retained temporarily for billing reconciliation jobs."
            }
        ]
    });

    TrapResponse::json(200, &doc, None)
}
