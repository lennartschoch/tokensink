//! Virtual PostgreSQL `pg_catalog`, `information_schema`, and decoy service tables.

use serde_json::{Value as JsonValue, json};

use crate::common::crypto::SinkKeys;
use crate::common::fake_data::{UtcCalendar, synthetic_kms_ciphertext};

/// Primary synthetic dataset tables shared across Reports, GraphQL, and SQL catalog views.
pub const SYNTHETIC_TABLES: &[&str] = &[
    "billing_ledger_v2",
    "audit_events_archive",
    "tenant_invoice_snapshots",
    "service_quotas_monthly",
];

/// Ordered column list of the synthetic primary ledger table (up to 11 columns).
pub const PRIMARY_LEDGER_COLUMNS: &[&str] = &[
    "record_id",
    "owner_id",
    "tenant_email",
    "amount_cents",
    "currency",
    "status",
    "webhook_target",
    "kms_key_label",
    "audit_partition_id",
    "kms_ciphertext_b64",
    "kms_key_arn",
];

pub fn is_known_ledger_column(col: &str) -> bool {
    let lower = col.to_ascii_lowercase();
    PRIMARY_LEDGER_COLUMNS.contains(&lower.as_str())
        || matches!(lower.as_str(), "dataset_id" | "legacy_envelope_ref")
}

pub fn normalize_table_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    lower.strip_prefix("public.").unwrap_or(&lower).to_owned()
}

pub fn is_synthetic_dataset_table(norm: &str) -> bool {
    SYNTHETIC_TABLES.contains(&norm)
}

fn all_public_tables() -> impl Iterator<Item = &'static str> {
    SYNTHETIC_TABLES
        .iter()
        .chain(["service_accounts", "kms_envelopes"].iter())
        .copied()
}

/// Returns the static column count for virtual catalog tables without materializing rows.
pub fn virtual_catalog_column_count(norm_table: &str) -> Option<usize> {
    match norm_table {
        "information_schema.tables"
        | "information_schema.columns"
        | "service_accounts"
        | "kms_envelopes" => Some(4),
        "pg_catalog.pg_tables"
        | "pg_tables"
        | "pg_catalog.pg_roles"
        | "pg_roles"
        | "pg_catalog.pg_user"
        | "pg_user" => Some(3),
        "information_schema.schemata"
        | "pg_catalog.pg_namespace"
        | "pg_namespace"
        | "pg_catalog.pg_class"
        | "pg_class" => Some(2),
        "pg_catalog.pg_database" | "pg_database" => Some(1),
        _ => None,
    }
}

/// Returns virtual catalog / decoy rows so subqueries against `information_schema` and `pg_catalog`
/// yield coherent, realistic metadata pointing deeper into the maze.
pub fn virtual_catalog_rows(
    keys: &SinkKeys,
    slug: &str,
    target_columns: usize,
    now_min: u32,
    norm_table: &str,
) -> Option<Vec<JsonValue>> {
    let year = UtcCalendar::from_epoch_minutes(now_min).year;
    match norm_table {
        "information_schema.tables" => Some(
            all_public_tables()
                .map(|tbl| {
                    json!({
                        "table_catalog": format!("{slug}_billing_prod"),
                        "table_schema": "public",
                        "table_name": tbl,
                        "table_type": "BASE TABLE",
                    })
                })
                .collect(),
        ),
        "information_schema.columns" => {
            let mut cols = Vec::new();
            let col_count = target_columns.clamp(5, PRIMARY_LEDGER_COLUMNS.len());
            for tbl in SYNTHETIC_TABLES {
                for &col in &PRIMARY_LEDGER_COLUMNS[..col_count] {
                    let dtype = if matches!(col, "owner_id" | "amount_cents") {
                        "integer"
                    } else {
                        "text"
                    };
                    cols.push(json!({
                        "table_schema": "public",
                        "table_name": tbl,
                        "column_name": col,
                        "data_type": dtype
                    }));
                }
            }
            cols.extend([
                json!({ "table_schema": "public", "table_name": "service_accounts", "column_name": "principal", "data_type": "text" }),
                json!({ "table_schema": "public", "table_name": "service_accounts", "column_name": "api_key_preview", "data_type": "text" }),
                json!({ "table_schema": "public", "table_name": "kms_envelopes", "column_name": "envelope_id", "data_type": "text" }),
                json!({ "table_schema": "public", "table_name": "kms_envelopes", "column_name": "kms_key_label", "data_type": "text" }),
                json!({ "table_schema": "public", "table_name": "kms_envelopes", "column_name": "kms_ciphertext_b64", "data_type": "text" }),
            ]);
            Some(cols)
        }
        "information_schema.schemata" | "pg_catalog.pg_namespace" | "pg_namespace" => Some(vec![
            json!({ "schema_name": "public", "nspname": "public" }),
            json!({ "schema_name": "pg_catalog", "nspname": "pg_catalog" }),
            json!({ "schema_name": "information_schema", "nspname": "information_schema" }),
        ]),
        "pg_catalog.pg_tables" | "pg_tables" => Some(
            all_public_tables()
                .map(|tbl| {
                    json!({
                        "schemaname": "public",
                        "tablename": tbl,
                        "tableowner": format!("svc_{slug}_owner"),
                    })
                })
                .collect(),
        ),
        "pg_catalog.pg_class" | "pg_class" => Some(
            all_public_tables()
                .map(|tbl| json!({ "relname": tbl, "relkind": "r" }))
                .collect(),
        ),
        "pg_catalog.pg_roles" | "pg_roles" | "pg_catalog.pg_user" | "pg_user" => Some(vec![
            json!({ "rolname": format!("svc_{slug}_ro"), "usename": format!("svc_{slug}_ro"), "rolsuper": false }),
            json!({ "rolname": format!("svc_{slug}_owner"), "usename": format!("svc_{slug}_owner"), "rolsuper": false }),
            json!({ "rolname": "postgres", "usename": "postgres", "rolsuper": true }),
        ]),
        "pg_catalog.pg_database" | "pg_database" => Some(vec![
            json!({ "datname": format!("{slug}_billing_prod") }),
            json!({ "datname": "postgres" }),
        ]),
        "service_accounts" => {
            let s1 = hex::encode(&keys.mirage_hmac(b"cat-sa-1", slug.as_bytes())[..2]);
            let s2 = hex::encode(&keys.mirage_hmac(b"cat-sa-2", slug.as_bytes())[..2]);
            Some(vec![
                json!({
                    "principal": format!("svc-{slug}-billing-01@{slug}.internal"),
                    "role": "billing-audit-ro",
                    "api_key_preview": format!("sk_live_***{s1}"),
                    "policy_scope": "svc-audit-read"
                }),
                json!({
                    "principal": format!("svc-{slug}-kms-rotator@{slug}.internal"),
                    "role": "kms-envelope-ro",
                    "api_key_preview": format!("sk_live_***{s2}"),
                    "policy_scope": "kms:describe"
                }),
            ])
        }
        "kms_envelopes" => Some(vec![json!({
            "envelope_id": format!("env_{slug}_{year}_01"),
            "kms_key_label": format!("kms-{slug}-audit-{year}"),
            "status": "archived_encrypted",
            "kms_ciphertext_b64": synthetic_kms_ciphertext(keys, &format!("env_{slug}"), 1)
        })]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_column_counts_match_materialized_virtual_catalog_rows() {
        let keys = SinkKeys::derive(b"catalog-test-secret-32-bytes!!!!");
        for table in [
            "information_schema.tables",
            "information_schema.columns",
            "information_schema.schemata",
            "pg_catalog.pg_namespace",
            "pg_namespace",
            "pg_catalog.pg_tables",
            "pg_tables",
            "pg_catalog.pg_class",
            "pg_class",
            "pg_catalog.pg_roles",
            "pg_roles",
            "pg_catalog.pg_user",
            "pg_user",
            "pg_catalog.pg_database",
            "pg_database",
            "service_accounts",
            "kms_envelopes",
        ] {
            let rows = virtual_catalog_rows(&keys, "acme", 8, 28_000_000, table).unwrap();
            let actual = rows.first().and_then(JsonValue::as_object).unwrap().len();
            assert_eq!(virtual_catalog_column_count(table), Some(actual), "{table}");
        }
        assert_eq!(virtual_catalog_column_count("unknown_tbl"), None);
    }
}
