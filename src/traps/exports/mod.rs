//! Chapter 8 (Track 5): Export snapshots, read-only chunk leases, and KMS envelopes (`/exports/*`).

mod leases;
mod snapshots;

use serde_json::{Value, json};

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};

/// Dispatches `/<base>/exports/*` routes.
pub fn handle(ctx: &SinkContext, req: &MazeRequest<'_>) -> Option<TrapResponse> {
    if let Some(snapshot_id) = req
        .subpath
        .strip_prefix("/exports/snapshots/")
        .filter(|s| !s.is_empty() && !s.contains('/'))
    {
        return Some(snapshots::render_chunk(ctx, req, snapshot_id));
    }
    match req.subpath {
        "/exports/snapshots" => Some(snapshots::render_manifest(ctx, req)),
        "/exports/leases" => Some(leases::render(ctx, req)),
        _ => None,
    }
}

pub(super) fn build_export_lease_policies(slug: &str, year: i32, count: u8) -> Vec<Value> {
    (0..count)
        .map(|i| {
            json!({
                "policy_id": format!("exp-lease-{slug}-{i:02}"),
                "kms_key_label": format!("kms-{slug}-audit-{year}"),
                "max_chunk_bytes": 8192,
                "max_ttl_seconds": 300,
                "storage_endpoint": format!("s3-internal-{slug}-exports.{slug}.internal"),
                "required_scope": if i % 3 == 0 { "svc-audit-read" } else { "exports:preview" },
            })
        })
        .collect()
}
