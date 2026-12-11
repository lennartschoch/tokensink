//! Chapter 5 (Track 2): PostgreSQL 16.4 decoy reporting & query engine (`/reports/*`),
//! powered by `crate::common::sql`.

mod audit_diff;
mod catalog;
mod query;

use serde_json::{Value, json};

use crate::common::context::{CallerTier, MazeRequest, SinkContext, TrapResponse};
use crate::common::crypto::SinkKeys;
use crate::common::fake_data::{
    UtcCalendar, realistic_customer_email, synthetic_kms_ciphertext, synthetic_kms_key_uuid,
};
use crate::common::sql::SYNTHETIC_TABLES;

/// Dispatches `/<base>/reports/*` routes.
pub fn handle(ctx: &SinkContext, req: &MazeRequest<'_>) -> Option<TrapResponse> {
    match req.subpath {
        "/reports/catalog" => Some(catalog::render(ctx, req)),
        "/reports/query" => Some(query::render(ctx, req)),
        "/reports/audit-diff" => Some(audit_diff::render(ctx, req)),
        _ => None,
    }
}

pub(super) fn build_report_diagnostics(
    slug: &str,
    col_count: usize,
    year: i32,
    count: u8,
) -> Vec<Value> {
    (0..count)
        .map(|i| {
            json!({
                "partition_id": format!("prt_{slug}_{year}_{i:02}"),
                "relation": if i % 2 == 0 { "billing_ledger_v2" } else { "audit_events_archive" },
                "column_count": col_count,
                "rls_mode": if i % 3 == 0 { "svc-audit-read" } else { "ops-ro" },
                "shard_host": format!("pg-ro-{:02}.{slug}.internal", i % 4),
                "retention_window": "90d_active_partition",
                "index_hint": format!("idx_{slug}_owner_created_{:02}", i % 6),
                "rows_masked": 12 + u32::from(i) * 9,
            })
        })
        .collect()
}

pub(super) fn resolve_report_dataset(
    raw: Option<&str>,
    slug: &str,
) -> (String, &'static str, &'static str, String) {
    const RECORD_PREFIXES: &[&str] = &["inv", "aud", "snp", "qta"];
    if let Some(ds_raw) = raw.map(str::trim) {
        let leading: &str = ds_raw
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .next()
            .unwrap_or("");
        let prefix = format!("ds_{slug}_");
        if let Some(num_str) = leading.strip_prefix(&prefix)
            && num_str.len() == 2
            && let Ok(idx) = num_str.parse::<u8>()
            && idx < 18
        {
            let slot = usize::from(idx) % SYNTHETIC_TABLES.len();
            let ds_key = format!("ds_{slug}_{idx:02}");
            return (
                ds_key.clone(),
                SYNTHETIC_TABLES[slot],
                RECORD_PREFIXES[slot],
                ds_key,
            );
        }
        let lower = leading.to_ascii_lowercase();
        if let Some(slot) = SYNTHETIC_TABLES.iter().position(|&t| t == lower) {
            return (
                format!("ds_{slug}_{slot:02}"),
                SYNTHETIC_TABLES[slot],
                RECORD_PREFIXES[slot],
                SYNTHETIC_TABLES[slot].to_owned(),
            );
        }
    }
    let default_key = format!("ds_{slug}_00");
    (default_key.clone(), SYNTHETIC_TABLES[0], "inv", default_key)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_report_rows(
    keys: &SinkKeys,
    slug: &str,
    dataset_key: &str,
    record_prefix: &str,
    page: u8,
    caller_tier: CallerTier,
    v1_compat: bool,
    now_min: u32,
) -> Vec<Value> {
    const CURRENCIES: &[&str] = &["EUR", "USD", "GBP"];
    let year = UtcCalendar::from_epoch_minutes(now_min).year;
    let envelope_unlocked = matches!(
        caller_tier,
        CallerTier::AuditExchanged | CallerTier::LegacyJwtOrBreakglass
    );
    let mut rows = Vec::with_capacity(20);
    for i in 0..20u8 {
        let seed_input = format!("{dataset_key}:{page}:{i}");
        let digest = keys.mirage_hmac(b"report-row", seed_input.as_bytes());
        let rec_num =
            10_000 + (u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 89_000);
        let owner_id =
            10_100 + (u32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]) % 84_000);
        let amount_cents =
            1_250 + (u32::from_be_bytes([digest[8], digest[9], digest[10], digest[11]]) % 420_000);
        let short_hex = hex::encode(&digest[12..16]);
        let currency = CURRENCIES[usize::from(digest[18]) % CURRENCIES.len()];
        let is_archived = i == 4 || matches!(digest[19] % 10, 0 | 1);
        let status = if is_archived {
            if envelope_unlocked {
                "archived_encrypted"
            } else {
                "archived_rls_redacted"
            }
        } else {
            match digest[19] % 10 {
                2 => "refunded",
                3 => "chargeback_review",
                4 => "pending_payout",
                _ => "settled",
            }
        };
        let mut row = json!({
            "record_id": format!("{record_prefix}_{rec_num}_{short_hex}"),
            "owner_id": owner_id,
            "tenant_email": realistic_customer_email(&digest, slug),
            "amount_cents": amount_cents,
            "currency": currency,
            "status": status,
            "webhook_target": format!("https://hooks.{slug}.internal/v2/billing"),
            "kms_key_label": format!("kms-{slug}-audit-{year}"),
        });
        if let Some(obj) = row.as_object_mut() {
            if caller_tier != CallerTier::Anon {
                obj.insert(
                    "audit_partition_id".to_owned(),
                    Value::String(format!("prt_{slug}_{year}_{:02}", digest[20] % 6)),
                );
            }
            if envelope_unlocked && is_archived {
                let key_uuid = synthetic_kms_key_uuid(keys, dataset_key, rec_num);
                obj.insert(
                    "kms_ciphertext_b64".to_owned(),
                    Value::String(synthetic_kms_ciphertext(keys, dataset_key, rec_num)),
                );
                obj.insert(
                    "kms_key_arn".to_owned(),
                    Value::String(format!(
                        "arn:aws:kms:eu-central-1:123456789012:key/{key_uuid}"
                    )),
                );
            }
            if v1_compat {
                obj.insert(
                    "legacy_envelope_ref".to_owned(),
                    Value::String(format!("env_v1_{short_hex}")),
                );
            }
        }
        rows.push(row);
    }
    rows
}
