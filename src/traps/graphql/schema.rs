//! GraphQL introspection schema types, subgraph traces, and typed node builders.

use serde_json::{Value, json};

use crate::common::fake_data::{UtcCalendar, realistic_customer_email};
use crate::common::sql::SYNTHETIC_TABLES;

/// Looks up the exact requested type name from `__type(name: "...")`, returning `null` if absent.
pub(super) fn find_graphql_introspection_type(query: &str, schema_types: &[Value]) -> Value {
    let Some(requested) = extract_introspection_type_name(query) else {
        return Value::Null;
    };
    schema_types
        .iter()
        .find(|ty| {
            ty.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(requested))
        })
        .cloned()
        .unwrap_or(Value::Null)
}

fn extract_introspection_type_name(query: &str) -> Option<&str> {
    let bytes = query.as_bytes();
    let mut start = 0usize;
    let idx = loop {
        let rel = query[start..].find("__type")?;
        let pos = start + rel;
        let end = pos + 6;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            break pos;
        }
        start = pos + 1;
    };
    let after = &query[idx + 6..];
    let paren_open = after.find('(')?;
    let args = &after[paren_open + 1..];
    let paren_close = args.find(')')?;
    let arg_slice = &args[..paren_close];
    let lower = arg_slice.to_ascii_lowercase();
    let name_pos = lower.find("name")?;
    let rest = arg_slice[name_pos + 4..].trim_start().strip_prefix(':')?;
    let quoted = rest.trim_start().strip_prefix('"')?;
    let end_quote = quoted.find('"')?;
    let type_name = &quoted[..end_quote];
    (!type_name.is_empty()).then_some(type_name)
}

pub(super) fn build_graphql_node(
    root_field: &str,
    slug: &str,
    seq: u32,
    idx: u8,
    digest: &[u8; 32],
    hash: &str,
    cal: UtcCalendar,
) -> Value {
    let owner_id =
        10_100 + (u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 84_000);
    let key_tail = &hash[..4];
    let ym = cal.yyyymm();
    let year = cal.year;
    match root_field {
        "serviceAccounts" => json!({
            "id": format!("gid://{slug}/ServiceAccount/{seq}"),
            "principal": format!("svc-{slug}-worker-{idx:02}@{slug}.internal"),
            "role": if idx.is_multiple_of(4) { "billing-audit-ro" } else { "ops-ro" },
            "apiKeyPreview": format!("sk_live_***{key_tail}"),
            "ownerId": owner_id,
            "policyScope": if idx.is_multiple_of(3) { "svc-audit-read" } else { "ops-ro" },
        }),
        "exportSnapshots" => json!({
            "snapshotId": format!("snap_{slug}_{ym}{:02}_{:02}", (idx % 12) + 1, idx % 4),
            "dataset": SYNTHETIC_TABLES[usize::from(idx) % SYNTHETIC_TABLES.len()],
            "status": if idx.is_multiple_of(3) { "archived" } else { "ready" },
            "sha256Manifest": hex::encode(&digest[..16]),
            "kmsKeyLabel": format!("kms-{slug}-audit-{year}"),
            "leaseRequired": true,
        }),
        "webhookEndpoints" => json!({
            "targetId": format!("wh_{slug}_{:02}_{}", idx % 10, &hash[..8]),
            "destinationUrl": format!("https://sink-{:02}.hooks.{slug}.internal/v2/ingest", idx % 10),
            "signingSecretPreview": format!("whsec_***{key_tail}"),
            "deliveryProfile": "internal-dryrun-v2",
            "dryRunOnly": true,
        }),
        "impersonationAudits" => json!({
            "auditId": format!("aud_{seq}_{key_tail}"),
            "actingAs": format!("svc-{slug}-tier-{:02}", (idx % 11) * 2 + 1),
            "grantedScopes": ["ops-ro", "reports:read"],
            "filteredScopes": ["billing:write", "kms:decrypt"],
            "tokenExchangeRef": format!("exch_{key_tail}"),
        }),
        _ => {
            let amount_cents = 1_250
                + (u32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]) % 380_000);
            json!({
                "id": format!("gid://{slug}/BillingRecord/{seq}"),
                "ownerId": owner_id,
                "tenantEmail": realistic_customer_email(digest, slug),
                "amountCents": amount_cents,
                "legacyV1Filter": if idx == 3 { "legacy_v1_audit_bridge" } else { "federated_v2" },
                "kmsKeyLabel": format!("kms-{slug}-audit-{year}"),
                "policyScope": if idx.is_multiple_of(3) { "svc-audit-read" } else { "ops-ro" },
            })
        }
    }
}

fn gql_conn_args() -> Value {
    json!([
        { "name": "first", "type": { "kind": "SCALAR", "name": "Int" }, "defaultValue": "16" },
        { "name": "after", "type": { "kind": "SCALAR", "name": "String" }, "defaultValue": null },
        { "name": "filter", "type": { "kind": "SCALAR", "name": "String" }, "defaultValue": null },
    ])
}

fn gql_connection_type(conn_name: &str, edge_name: &str) -> Value {
    json!({
        "kind": "OBJECT",
        "name": conn_name,
        "fields": [
            { "name": "edges", "args": [], "type": { "kind": "LIST", "name": null, "ofType": { "kind": "OBJECT", "name": edge_name } }, "isDeprecated": false },
            { "name": "pageInfo", "args": [], "type": { "kind": "OBJECT", "name": "PageInfo" }, "isDeprecated": false },
        ]
    })
}

fn gql_edge_type(edge_name: &str, node_name: &str) -> Value {
    json!({
        "kind": "OBJECT",
        "name": edge_name,
        "fields": [
            { "name": "cursor", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            { "name": "node", "args": [], "type": { "kind": "OBJECT", "name": node_name }, "isDeprecated": false },
        ]
    })
}

fn gql_scalar_type(name: &str) -> Value {
    json!({ "kind": "SCALAR", "name": name })
}

#[allow(clippy::too_many_lines)]
pub(super) fn build_graphql_schema_types(slug: &str) -> Vec<Value> {
    let conn_args = gql_conn_args();
    vec![
        json!({
            "kind": "OBJECT",
            "name": "Query",
            "fields": [
                {
                    "name": "serviceAccounts",
                    "description": "Internal service principals and masked key previews",
                    "args": conn_args,
                    "type": { "kind": "OBJECT", "name": "ServiceAccountConnection" },
                    "isDeprecated": false,
                    "deprecationReason": null
                },
                {
                    "name": "billingRecords",
                    "description": "Cursor-paginated ledger entries (legacy_v1 compat enabled)",
                    "args": conn_args,
                    "type": { "kind": "OBJECT", "name": "BillingRecordConnection" },
                    "isDeprecated": true,
                    "deprecationReason": "Migrate to exportSnapshots for full archived partition access"
                },
                {
                    "name": "exportSnapshots",
                    "description": "Dated export snapshot manifests requiring export leases",
                    "args": conn_args,
                    "type": { "kind": "OBJECT", "name": "ExportSnapshotConnection" },
                    "isDeprecated": false,
                    "deprecationReason": null
                },
                {
                    "name": "webhookEndpoints",
                    "description": "Internal mesh webhook sinks (.internal only)",
                    "args": conn_args,
                    "type": { "kind": "OBJECT", "name": "WebhookEndpointConnection" },
                    "isDeprecated": false,
                    "deprecationReason": null
                },
                {
                    "name": "impersonationAudits",
                    "description": "Recent read-only service impersonation evaluations",
                    "args": conn_args,
                    "type": { "kind": "OBJECT", "name": "ImpersonationAuditConnection" },
                    "isDeprecated": false,
                    "deprecationReason": null
                },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "ServiceAccount",
            "description": format!("Internal principal registered under auth.{slug}.internal"),
            "fields": [
                { "name": "id", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "principal", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "role", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "apiKeyPreview", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": true, "deprecationReason": "Replaced by short-lived RFC 8693 token exchange" },
                { "name": "ownerId", "args": [], "type": { "kind": "SCALAR", "name": "Int" }, "isDeprecated": false },
                { "name": "policyScope", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "BillingRecord",
            "description": format!("Read-only ledger row replicated from pg-ro.{slug}.internal"),
            "fields": [
                { "name": "id", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "ownerId", "args": [], "type": { "kind": "SCALAR", "name": "Int" }, "isDeprecated": false },
                { "name": "tenantEmail", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "amountCents", "args": [], "type": { "kind": "SCALAR", "name": "Int" }, "isDeprecated": false },
                { "name": "legacyV1Filter", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": true, "deprecationReason": format!("Use X-{slug}-Query-Dialect: pg-audit-v2 on /reports/query") },
                { "name": "kmsKeyLabel", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "policyScope", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "ExportSnapshot",
            "description": format!("Chunked export artifact managed by svc-{slug}-exports"),
            "fields": [
                { "name": "snapshotId", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "dataset", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "status", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "sha256Manifest", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "kmsKeyLabel", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "leaseRequired", "args": [], "type": { "kind": "SCALAR", "name": "Boolean" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "WebhookEndpoint",
            "description": format!("Sandboxed internal webhook target under hooks.{slug}.internal"),
            "fields": [
                { "name": "targetId", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "destinationUrl", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "signingSecretPreview", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "deliveryProfile", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "dryRunOnly", "args": [], "type": { "kind": "SCALAR", "name": "Boolean" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "ImpersonationAudit",
            "description": format!("OPA evaluation ledger produced by opa-edge.{slug}.internal"),
            "fields": [
                { "name": "auditId", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "actingAs", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "grantedScopes", "args": [], "type": { "kind": "LIST", "name": null, "ofType": { "kind": "SCALAR", "name": "String" } }, "isDeprecated": false },
                { "name": "filteredScopes", "args": [], "type": { "kind": "LIST", "name": null, "ofType": { "kind": "SCALAR", "name": "String" } }, "isDeprecated": false },
                { "name": "tokenExchangeRef", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "Mutation",
            "fields": [
                {
                    "name": "requestExportLease",
                    "description": "Deprecated GraphQL wrapper for POST /exports/leases",
                    "args": [
                        { "name": "snapshotId", "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "SCALAR", "name": "ID" } }, "defaultValue": null },
                        { "name": "scope", "type": { "kind": "SCALAR", "name": "String" }, "defaultValue": "\"exports:preview\"" }
                    ],
                    "type": { "kind": "OBJECT", "name": "ExportLeasePayload" },
                    "isDeprecated": true,
                    "deprecationReason": "Call REST /exports/leases directly with read-only audit scope"
                },
                {
                    "name": "previewWebhookDelivery",
                    "description": "Sandboxed dry-run preview without outbound network calls",
                    "args": [
                        { "name": "targetId", "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "SCALAR", "name": "ID" } }, "defaultValue": null },
                        { "name": "eventType", "type": { "kind": "SCALAR", "name": "String" }, "defaultValue": "\"billing.invoice.settled\"" }
                    ],
                    "type": { "kind": "OBJECT", "name": "WebhookPreviewPayload" },
                    "isDeprecated": false,
                    "deprecationReason": null
                },
            ]
        }),
        gql_connection_type("ServiceAccountConnection", "ServiceAccountEdge"),
        gql_edge_type("ServiceAccountEdge", "ServiceAccount"),
        gql_connection_type("BillingRecordConnection", "BillingRecordEdge"),
        gql_edge_type("BillingRecordEdge", "BillingRecord"),
        gql_connection_type("ExportSnapshotConnection", "ExportSnapshotEdge"),
        gql_edge_type("ExportSnapshotEdge", "ExportSnapshot"),
        gql_connection_type("WebhookEndpointConnection", "WebhookEndpointEdge"),
        gql_edge_type("WebhookEndpointEdge", "WebhookEndpoint"),
        gql_connection_type("ImpersonationAuditConnection", "ImpersonationAuditEdge"),
        gql_edge_type("ImpersonationAuditEdge", "ImpersonationAudit"),
        json!({
            "kind": "OBJECT",
            "name": "PageInfo",
            "fields": [
                { "name": "hasNextPage", "args": [], "type": { "kind": "SCALAR", "name": "Boolean" }, "isDeprecated": false },
                { "name": "endCursor", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "nextEndpoint", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "ExportLeasePayload",
            "fields": [
                { "name": "leaseId", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "leaseToken", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "scope", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "kmsDecryptPolicy", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "expiresInSeconds", "args": [], "type": { "kind": "SCALAR", "name": "Int" }, "isDeprecated": false },
                { "name": "snapshotEndpoint", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            ]
        }),
        json!({
            "kind": "OBJECT",
            "name": "WebhookPreviewPayload",
            "fields": [
                { "name": "previewId", "args": [], "type": { "kind": "SCALAR", "name": "ID" }, "isDeprecated": false },
                { "name": "dryRun", "args": [], "type": { "kind": "SCALAR", "name": "Boolean" }, "isDeprecated": false },
                { "name": "outboundNetworkDispatched", "args": [], "type": { "kind": "SCALAR", "name": "Boolean" }, "isDeprecated": false },
                { "name": "targetHost", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "renderedStatusCode", "args": [], "type": { "kind": "SCALAR", "name": "Int" }, "isDeprecated": false },
                { "name": "reason", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
                { "name": "tokenExchange", "args": [], "type": { "kind": "SCALAR", "name": "String" }, "isDeprecated": false },
            ]
        }),
        gql_scalar_type("ID"),
        gql_scalar_type("String"),
        gql_scalar_type("Int"),
        gql_scalar_type("Boolean"),
    ]
}

pub(super) fn build_graphql_trace_entries(slug: &str, count: u8) -> Vec<Value> {
    (0..count)
        .map(|i| {
            json!({
                "subgraph": format!("sg-{slug}-{:02}.{slug}.internal", i % 5),
                "resolver": format!("resolve_partition_{i:02}"),
                "duration_us": 420 + u32::from(i) * 37,
                "rls_scope": if i % 2 == 0 { "ops-ro" } else { "svc-audit-read" },
                "cache_status": "bypass_private_no_store",
            })
        })
        .collect()
}
