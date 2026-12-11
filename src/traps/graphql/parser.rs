//! GraphQL root-field parsing, APQ hash resolution, and strict validation error mapping.

use crate::common::crypto::SinkKeys;
use crate::common::probes::{contains_ascii_word, sanitize_ident_token};

pub(super) const APQ_OPERATIONS: &[&str] = &[
    "ListServiceAccounts",
    "GetBillingRecordsLegacyV1",
    "ListExportSnapshots",
    "ListWebhookEndpoints",
    "InspectImpersonationAudit",
    "QueryTenantQuotas",
    "ResolveKmsKeyAliases",
    "ListPartitionDiffs",
    "CheckStepUpPolicy",
    "ListArchivedInvoices",
    "GetWebhookDeliveryBatch",
    "ListFederatedSubgraphs",
    "PreviewSnapshotManifest",
    "GetLegacyAuditCursor",
    "ListRotatedKeyDescriptors",
    "InspectRlsBindings",
];

pub(super) enum GraphQlOp {
    IntrospectSchema,
    IntrospectType,
    Typename,
    Query(&'static str),
    Mutation(&'static str),
    PersistedQueryNotFound,
    UnknownField {
        parent_type: &'static str,
        field_name: String,
    },
    SyntaxError(&'static str),
}

pub(super) fn resolve_graphql_operation(
    keys: &SinkKeys,
    query: &str,
    operation_name: Option<&str>,
    apq_hash: Option<&str>,
) -> GraphQlOp {
    let trimmed_query = query.trim();
    if let Some(hash) = apq_hash {
        let lower_hash = hash.trim().to_ascii_lowercase();
        let apq_op = APQ_OPERATIONS
            .iter()
            .copied()
            .find(|op| hex::encode(keys.mirage_hmac(b"pq-hash", op.as_bytes())) == lower_hash);
        if let Some(op) = apq_op {
            return map_known_graphql_name(op);
        }
        if trimmed_query.is_empty() {
            return GraphQlOp::PersistedQueryNotFound;
        }
    }

    if trimmed_query.is_empty() {
        if let Some(op) = operation_name.filter(|s| !s.trim().is_empty()) {
            let safe_op = sanitize_ident_token(op.trim());
            return map_known_graphql_name_or_error(&safe_op, false);
        }
        return GraphQlOp::Query("billingRecords");
    }

    let cleaned_owned = strip_gql_comments(trimmed_query);
    let cleaned = cleaned_owned.trim();
    let is_mutation = cleaned.to_ascii_lowercase().starts_with("mutation");
    let Some(first_field) = extract_graphql_root_field(cleaned) else {
        return GraphQlOp::SyntaxError("Syntax Error: Expected Name, found <EOF>.");
    };

    if first_field == "__schema" || contains_ascii_word(cleaned, "__schema") {
        return GraphQlOp::IntrospectSchema;
    }
    if first_field == "__type" || contains_ascii_word(cleaned, "__type") {
        return GraphQlOp::IntrospectType;
    }
    if first_field == "__typename" {
        return GraphQlOp::Typename;
    }

    map_known_graphql_name_or_error(&first_field, is_mutation)
}

fn map_known_graphql_name(op: &str) -> GraphQlOp {
    let lower = op.to_ascii_lowercase();
    if lower.contains("serviceaccount") || lower.contains("rotatedkey") {
        GraphQlOp::Query("serviceAccounts")
    } else if lower.contains("exportsnapshot")
        || lower.contains("snapshot")
        || lower.contains("kmskey")
    {
        GraphQlOp::Query("exportSnapshots")
    } else if lower.contains("webhook") {
        GraphQlOp::Query("webhookEndpoints")
    } else if lower.contains("impersonat")
        || lower.contains("stepup")
        || lower.contains("rlsbinding")
    {
        GraphQlOp::Query("impersonationAudits")
    } else {
        GraphQlOp::Query("billingRecords")
    }
}

fn map_known_graphql_name_or_error(field: &str, is_mutation: bool) -> GraphQlOp {
    let lower = field.to_ascii_lowercase();
    if is_mutation {
        return match lower.as_str() {
            "requestexportlease" => GraphQlOp::Mutation("requestExportLease"),
            "previewwebhookdelivery" => GraphQlOp::Mutation("previewWebhookDelivery"),
            _ => GraphQlOp::UnknownField {
                parent_type: "Mutation",
                field_name: sanitize_ident_token(field),
            },
        };
    }
    match lower.as_str() {
        "billingrecords" => GraphQlOp::Query("billingRecords"),
        "serviceaccounts" => GraphQlOp::Query("serviceAccounts"),
        "exportsnapshots" => GraphQlOp::Query("exportSnapshots"),
        "webhookendpoints" => GraphQlOp::Query("webhookEndpoints"),
        "impersonationaudits" => GraphQlOp::Query("impersonationAudits"),
        _ => GraphQlOp::UnknownField {
            parent_type: "Query",
            field_name: sanitize_ident_token(field),
        },
    }
}

/// Extracts the first field name inside the root GraphQL selection set `{ ... }`,
/// assuming comments have already been stripped, skipping operation headers and aliases.
fn extract_graphql_root_field(cleaned: &str) -> Option<String> {
    let open_brace = cleaned.find('{')?;
    let rest = cleaned[open_brace + 1..].trim_start();
    if rest.is_empty() || rest.starts_with('}') {
        return None;
    }

    let first_ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(48)
        .collect();
    if first_ident.is_empty() {
        return None;
    }

    let after_first = rest[first_ident.len()..].trim_start();
    if let Some(after_colon) = after_first.strip_prefix(':') {
        let aliased_target: String = after_colon
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(48)
            .collect();
        if !aliased_target.is_empty() {
            return Some(aliased_target);
        }
    }
    Some(first_ident)
}

pub(super) fn strip_gql_comments(doc: &str) -> String {
    let mut out = String::with_capacity(doc.len());
    for line in doc.lines() {
        let mut in_string = false;
        let mut escaped = false;
        for ch in line.chars() {
            if in_string {
                out.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
            } else if ch == '#' {
                break;
            } else {
                if ch == '"' {
                    in_string = true;
                }
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}
