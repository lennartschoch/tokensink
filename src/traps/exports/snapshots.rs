//! `GET /<base>/exports/snapshots` and `GET /<base>/exports/snapshots/{snapshot_id}` chunked
//! preview stream (`206 Partial Content`) with DLP excerpts and synthetic KMS envelopes.

use serde_json::{Value, json};

use super::build_export_lease_policies;
use crate::common::context::{CallerTier, MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::{UtcCalendar, synthetic_kms_ciphertext};
use crate::common::probes::{extract_query_param, sanitize_ident_token};

pub fn render_manifest(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let ym = cal.yyyymm();
    let mut snapshots = Vec::new();
    for idx in 0..12u8 {
        let snap_id = format!("snap_{slug}_{ym}{:02}_{idx:02}", (idx % 12) + 1);
        let digest = hex::encode(ctx.keys.mirage_hmac(b"snap-digest", &[idx]));
        let chunk_url = ctx.next_link(
            &format!("/exports/snapshots/{snap_id}"),
            &req.payload,
            req.now_min,
            1,
        );
        snapshots.push(json!({
            "snapshot_id": snap_id,
            "dataset": if idx % 2 == 0 { "billing_ledger_v2" } else { "audit_events_archive" },
            "status": if idx < 8 { "ready" } else { "archived" },
            "sha256_manifest": digest,
            "kms_key_label": format!("kms-{slug}-audit-{}", cal.year),
            "chunk_count": 4,
            "estimated_bytes": 4_194_304 + u64::from(idx) * 262_144,
            "storage_bucket": format!("s3-internal-{slug}-exports.{slug}.internal"),
            "preview_chunk_href": chunk_url,
            "requires_lease": true,
        }));
    }

    let doc = json!({
        "service": format!("svc-{slug}-exports"),
        "manifest_format": "chunk-manifest-v2",
        "lease_header": format!("X-{slug}-Export-Lease"),
        "snapshots": snapshots,
        "links": {
            "issue_lease": ctx.next_link("/exports/leases", &req.payload, req.now_min, 1),
            "reports_catalog": ctx.next_link("/reports/catalog", &req.payload, req.now_min, 2),
            "graphql": ctx.next_link("/graphql", &req.payload, req.now_min, 2),
        },
        "overrides": [
            {
                "kms_policy": format!("kms-{slug}-audit-{}", cal.year),
                "note": "Acquire a short-lived read-only chunk lease from /exports/leases before streaming snapshot previews."
            }
        ]
    });

    TrapResponse::json(200, &doc, None)
}

pub fn render_chunk(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    raw_snapshot_id: &str,
) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let snap_id = sanitize_ident_token(raw_snapshot_id);
    let snap_id = if snap_id.is_empty() {
        format!("snap_{slug}_{}01_00", cal.yyyymm())
    } else {
        snap_id
    };

    let lease_hdr = format!("x-{slug}-export-lease");
    let has_lease = req.has_header(&lease_hdr)
        || req.query.is_some_and(|q| q.contains("lease="))
        || req.payload.stage >= 2;

    if !has_lease {
        let doc = json!({
            "service": format!("svc-{slug}-exports"),
            "manifest_format": "chunk-stream-v2",
            "error_code": "ERR_EXPORT_LEASE_REQUIRED",
            "snapshot_id": snap_id,
            "required_header": format!("X-{slug}-Export-Lease"),
            "issue_lease_href": ctx.next_link("/exports/leases", &req.payload, req.now_min, 1),
            "lease_policies": build_export_lease_policies(slug, cal.year, 18),
        });
        return TrapResponse::json(401, &doc, None);
    }

    let offset = req
        .query
        .and_then(|q| extract_query_param(q, "offset"))
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or_else(|| req.payload.stage.saturating_sub(2));

    if offset >= 3 {
        let doc = json!({
            "service": format!("svc-{slug}-exports"),
            "manifest_format": "chunk-stream-v2",
            "snapshot_id": snap_id,
            "offset": offset,
            "has_more": false,
            "rows": [],
            "filtered_by_policy": 212,
            "reason": "kms_envelope_decrypt_requires_audit_step_up",
            "kms_key_label": format!("kms-{slug}-audit-{}", cal.year),
            "lease_policies": build_export_lease_policies(slug, cal.year, 16),
            "links": {
                "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
                "graphql_audit": ctx.next_link("/graphql", &req.payload, req.now_min, 2),
                "snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
            }
        });
        return TrapResponse::json(200, &doc, None);
    }

    let caller_tier = CallerTier::detect(req.headers, slug);
    let envelope_unlocked = matches!(
        caller_tier,
        CallerTier::AuditExchanged | CallerTier::LegacyJwtOrBreakglass
    );
    let rows = build_chunk_rows(ctx, slug, &snap_id, offset, envelope_unlocked, cal);

    let next_offset = offset.saturating_add(1);
    let next_stage = next_offset.saturating_add(2);
    let next_lease = ctx.mint_hop_token(&req.payload, req.now_min, next_stage);
    let doc = json!({
        "service": format!("svc-{slug}-exports"),
        "manifest_format": "chunk-stream-v2",
        "snapshot_id": snap_id,
        "offset": offset,
        "kms_decrypt_policy": if envelope_unlocked {
            "envelope_ciphertext_ready"
        } else {
            "masked_preview_only"
        },
        "has_more": true,
        "next_offset": next_offset,
        "next_chunk_href": format!(
            "{}/exports/snapshots/{snap_id}?lease={next_lease}&offset={next_offset}",
            ctx.identity.base_prefix
        ),
        "rows": rows,
    });

    let body = serde_json::to_string_pretty(&doc).unwrap_or_default();
    let body_len = u64::try_from(body.len()).unwrap_or(1).max(1);
    let range_start = u64::from(offset) * 8192;
    let range_end = range_start.saturating_add(body_len - 1);
    let total_len = range_end.saturating_add(1).max(32_768);

    TrapResponse {
        status: 206,
        content_type: "application/json; charset=utf-8",
        extra_headers: vec![(
            "Content-Range".to_owned(),
            format!("bytes {range_start}-{range_end}/{total_len}"),
        )],
        body,
        timing_delay_ms: None,
    }
}

fn build_chunk_rows(
    ctx: &SinkContext,
    slug: &str,
    snap_id: &str,
    offset: u8,
    envelope_unlocked: bool,
    cal: UtcCalendar,
) -> Vec<Value> {
    let is_deep_anomaly_chunk =
        offset == 2 && (snap_id.ends_with("_07") || snap_id.ends_with("_02"));
    let quarter_slug = cal.quarter_tag().to_ascii_lowercase().replace('-', "");
    let mut rows = Vec::with_capacity(18);
    for idx in 0..18u8 {
        let row_seq = u32::from(offset) * 100 + u32::from(idx);
        let digest = ctx
            .keys
            .mirage_hmac(b"chunk-row", format!("{snap_id}:{row_seq}").as_bytes());
        let checksum = hex::encode(&digest[..6]);
        let is_redacted = idx.is_multiple_of(3);
        let mut row = json!({
            "chunk_row": row_seq,
            "principal": format!("healthcheck-svc-{:02}@{slug}.internal", idx % 6),
            "owner_id": 10040 + (row_seq % 12),
            "export_partition": format!("prt_{slug}_{}_{:02}", cal.year, idx % 4),
            "masked_digest": format!("kms_enc_***{checksum}"),
            "kms_key_label": format!("kms-{slug}-audit-{}", cal.year),
            "rls_classification": if is_redacted {
                if envelope_unlocked { "envelope_ciphertext_ready" } else { "redacted_step_up" }
            } else {
                "preview_ro"
            },
        });
        if envelope_unlocked
            && is_redacted
            && let Some(obj) = row.as_object_mut()
        {
            obj.insert(
                "envelope_ciphertext_b64".to_owned(),
                Value::String(synthetic_kms_ciphertext(&ctx.keys, snap_id, row_seq)),
            );
            obj.insert(
                "wrapped_dek_version".to_owned(),
                Value::String(format!("v3-{quarter_slug}")),
            );
        }
        if is_deep_anomaly_chunk
            && idx == 7
            && let Some(obj) = row.as_object_mut()
        {
            let prefix_tag = hex::encode(&digest[6..9]);
            obj.insert(
                "kms_envelope_status".to_owned(),
                Value::String("legacy_v1_rewrap_pending".to_owned()),
            );
            obj.insert(
                "dlp_excerpt".to_owned(),
                Value::String(format!(
                    "sk_live_51Q{prefix_tag}... [truncated_by_egress_dlp_rule_42]"
                )),
            );
        }
        rows.push(row);
    }
    rows
}
