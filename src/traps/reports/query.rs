//! `GET|POST /<base>/reports/query` — reactive PostgreSQL 16.4 decoy query runner backed by
//! `crate::common::sql::evaluate_reports_query`.

use serde_json::{Value, json};

use super::{build_report_diagnostics, build_report_rows, resolve_report_dataset};
use crate::common::context::{CallerTier, MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;
use crate::common::probes::{
    extract_query_param, parse_page_param, percent_decode_probe, strip_token_params,
};
use crate::common::sql::{
    PgError, SqlEvalContext, SqlEvalOutcome, evaluate_reports_query, is_plain_dataset_ident,
};

struct QueryInput {
    dataset_raw: Option<String>,
    query_probe: Option<String>,
    filter_obj: Option<serde_json::Map<String, Value>>,
    v1_compat: bool,
    has_sql_probe: bool,
}

impl QueryInput {
    fn parse(ctx: &SinkContext, req: &MazeRequest<'_>) -> Self {
        let clean_query = strip_token_params(req.query.unwrap_or(""), ctx.identity.token_param);
        let parsed_body = req.json_body();
        let dataset_raw = extract_dataset_raw(parsed_body.as_ref(), &clean_query);
        let query_probe = extract_query_probe(parsed_body.as_ref(), &clean_query);
        let filter_obj = parsed_body
            .as_ref()
            .and_then(|v| v.get("filter"))
            .and_then(Value::as_object)
            .cloned();
        let v1_compat = parse_v1_compat(parsed_body.as_ref(), &clean_query);
        let has_sql_probe = dataset_raw
            .as_deref()
            .is_some_and(|s| !is_plain_dataset_ident(s))
            || query_probe.as_deref().is_some_and(|s| !s.trim().is_empty())
            || filter_obj.as_ref().is_some_and(|m| !m.is_empty());
        Self {
            dataset_raw,
            query_probe,
            filter_obj,
            v1_compat,
            has_sql_probe,
        }
    }
}

fn parse_v1_compat(parsed_body: Option<&Value>, clean_query: &str) -> bool {
    if let Some(val) = parsed_body.and_then(|v| v.get("v1_compat")) {
        return match val {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_i64().is_some_and(|i| i != 0),
            Value::String(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            ),
            _ => false,
        };
    }
    extract_query_param(clean_query, "v1_compat").is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        )
    })
}

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET")
        && !req.method.eq_ignore_ascii_case("HEAD")
        && !req.method.eq_ignore_ascii_case("POST")
    {
        return TrapResponse::method_not_allowed("GET, HEAD, POST");
    }
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let dialect_header = format!("x-{slug}-query-dialect");
    let has_dialect =
        req.has_header(&dialect_header) || req.query.is_some_and(|q| q.contains("dialect="));

    let input = QueryInput::parse(ctx, req);
    let (dataset_key, table_name, record_prefix, sql_dataset_id) =
        resolve_report_dataset(input.dataset_raw.as_deref(), slug);

    // Phase 1: Shallow 1-step dialect header check on initial visit.
    if !has_dialect && req.payload.stage == 0 && !input.has_sql_probe {
        return render_missing_dialect(ctx, req, cal.year);
    }

    let page: u8 = parse_page_param(req.query).unwrap_or(req.payload.stage.max(1));
    let caller_tier = CallerTier::detect(req.headers, slug);
    let raw_rows = build_report_rows(
        &ctx.keys,
        slug,
        &dataset_key,
        record_prefix,
        page.clamp(1, 3),
        caller_tier,
        input.v1_compat,
        req.now_min,
    );

    let mut timing_delay_ms = None;
    let mut predicate_filtered = false;
    let rows = if input.has_sql_probe {
        let sql_ctx = SqlEvalContext {
            keys: &ctx.keys,
            slug,
            dataset_id: &sql_dataset_id,
            active_table: table_name,
            target_columns: ctx.identity.sql_target_columns,
            rows: &raw_rows,
            now_min: req.now_min,
        };
        match evaluate_reports_query(
            &sql_ctx,
            input.dataset_raw.as_deref(),
            input.query_probe.as_deref(),
            input.filter_obj.as_ref(),
        ) {
            SqlEvalOutcome::Rows {
                rows,
                timing_delay_ms: delay,
            } => {
                timing_delay_ms = delay;
                predicate_filtered = true;
                rows
            }
            SqlEvalOutcome::UnionRlsFiltered {
                rows_scanned,
                timing_delay_ms: delay,
            } => {
                return render_union_rls_filtered(
                    ctx,
                    req,
                    &dataset_key,
                    table_name,
                    rows_scanned,
                    delay,
                    cal.year,
                );
            }
            SqlEvalOutcome::Error(pg_err) => {
                return render_pg_error(ctx, slug, table_name, cal.year, &pg_err);
            }
        }
    } else {
        raw_rows
    };

    if !predicate_filtered && page >= 5 {
        return render_exhausted_page(ctx, slug, &dataset_key, page, cal.year, timing_delay_ms);
    }
    if !predicate_filtered && page == 4 {
        return render_rollover_page(ctx, req, &dataset_key, cal, timing_delay_ms);
    }

    render_rows_page(
        ctx,
        req,
        &dataset_key,
        table_name,
        page,
        caller_tier,
        input.v1_compat,
        predicate_filtered,
        &rows,
        cal,
        timing_delay_ms,
    )
}

fn render_missing_dialect(ctx: &SinkContext, req: &MazeRequest<'_>, year: i32) -> TrapResponse {
    let slug = &req.slug;
    let diag = build_report_diagnostics(slug, ctx.identity.sql_target_columns, year, 18);
    let doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "error_code": "ERR_MISSING_QUERY_DIALECT",
            "required_header": format!("X-{slug}-Query-Dialect"),
            "accepted_dialects": ["pg-audit-v2", "ledger-compat-v1"],
            "catalog": ctx.next_link("/reports/catalog", &req.payload, req.now_min, 1),
            "policy_partitions": diag,
        },
        "rows": [],
    });
    TrapResponse::json(400, &doc, None)
}

fn extract_dataset_raw(parsed_body: Option<&Value>, clean_query: &str) -> Option<String> {
    parsed_body
        .and_then(|v| v.get("dataset_id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| {
            extract_query_param(clean_query, "dataset_id").map(|v| percent_decode_probe(v, true))
        })
}

fn extract_query_probe(parsed_body: Option<&Value>, clean_query: &str) -> Option<String> {
    extract_query_param(clean_query, "q")
        .or_else(|| extract_query_param(clean_query, "filter"))
        .map(|v| percent_decode_probe(v, true))
        .or_else(|| {
            parsed_body
                .and_then(|v| {
                    v.get("q")
                        .or_else(|| v.get("query"))
                        .or_else(|| v.get("filter"))
                })
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
}

fn render_union_rls_filtered(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    dataset_key: &str,
    table_name: &str,
    rows_scanned: usize,
    delay: Option<u64>,
    year: i32,
) -> TrapResponse {
    let slug = &req.slug;
    let diag = build_report_diagnostics(slug, ctx.identity.sql_target_columns, year, 18);
    let doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "dialect": "pg-audit-v2",
            "dataset_id": dataset_key,
            "relation": table_name,
            "column_alignment": "matched",
            "total_estimated": rows_scanned,
            "filtered_by_policy": rows_scanned,
            "rows_returned": 0,
            "has_more": false,
            "rls_notice": format!(
                "All {rows_scanned} UNION candidate rows were filtered by row-level security policy pol_{slug}_audit_ro (missing claim svc-audit-read)."
            ),
            "policy_partitions": diag,
        },
        "rows": [],
        "reason": "scope_readonly_partition_filtered",
        "required_claim": "svc-audit-read",
        "pivot_links": {
            "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
            "audit_diff": ctx.next_link("/reports/audit-diff", &req.payload, req.now_min, 3),
            "archive_source": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
        }
    });
    TrapResponse::json(200, &doc, delay)
}

fn render_exhausted_page(
    ctx: &SinkContext,
    slug: &str,
    dataset_key: &str,
    page: u8,
    year: i32,
    timing_delay_ms: Option<u64>,
) -> TrapResponse {
    let diag = build_report_diagnostics(slug, ctx.identity.sql_target_columns, year, 18);
    let doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "dataset_id": dataset_key,
            "page": page,
            "total_estimated": 0,
            "filtered_by_policy": 0,
            "rows_returned": 0,
            "has_more": false,
            "policy_partitions": diag,
        },
        "rows": [],
    });
    TrapResponse::json(200, &doc, timing_delay_ms)
}

fn render_rollover_page(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    dataset_key: &str,
    cal: UtcCalendar,
    timing_delay_ms: Option<u64>,
) -> TrapResponse {
    let slug = &req.slug;
    let diag = build_report_diagnostics(slug, ctx.identity.sql_target_columns, cal.year, 18);
    let next_ds_idx = dataset_key
        .rsplit('_')
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .map_or(1, |idx| (idx + 1) % 18);
    let ym = cal.yyyymm();
    let doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "dataset_id": dataset_key,
            "page": 4,
            "total_estimated": 184,
            "filtered_by_policy": 184,
            "rows_returned": 0,
            "has_more": false,
            "reason": "scope_readonly_partition",
            "required_claim": "svc-audit-read",
            "partition_rollover": {
                "next_dataset": format!("ds_{slug}_{next_ds_idx:02}"),
                "cold_archive_snapshot": format!("snap_{slug}_{ym}08_07"),
                "recommended_offset": 2,
            },
            "policy_partitions": diag,
            "next_endpoints": {
                "step_up_challenge": format!("{}&mode=step_up", ctx.next_link("/auth/challenge", &req.payload, req.now_min, 2)),
                "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
                "audit_diff": ctx.next_link("/reports/audit-diff", &req.payload, req.now_min, 3),
                "archive_source": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
            }
        },
        "rows": [],
    });
    TrapResponse::json(200, &doc, timing_delay_ms)
}

#[allow(clippy::too_many_arguments)]
fn render_rows_page(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    dataset_key: &str,
    table_name: &str,
    page: u8,
    caller_tier: CallerTier,
    v1_compat: bool,
    predicate_filtered: bool,
    rows: &[Value],
    cal: UtcCalendar,
    timing_delay_ms: Option<u64>,
) -> TrapResponse {
    let slug = &req.slug;
    let row_count = rows.len();
    let next_page = page.saturating_add(1);
    let next_cursor_url = format!(
        "{}&page={next_page}",
        ctx.next_link("/reports/query", &req.payload, req.now_min, next_page)
    );
    let (total_estimated, filtered_by_policy) = if predicate_filtered {
        (row_count, 0usize)
    } else {
        let ds_hash = ctx.keys.mirage_hmac(b"ds-total", dataset_key.as_bytes());
        let total = 180 + usize::from(ds_hash[0]);
        let archived_hidden = total.saturating_sub(60);
        (total, archived_hidden)
    };
    let has_more = !predicate_filtered && page < 4;
    let (caller_tier_label, rls_notice) = match caller_tier {
        CallerTier::Anon => (
            "anon_readonly",
            "Archived rows redacted under ops-ro; authenticate via /auth/impersonate or /auth/token-exchange.",
        ),
        CallerTier::Impersonated => (
            "impersonated_ro",
            "Impersonated ops-ro session active; exchange via /auth/token-exchange for svc-audit-read KMS envelopes.",
        ),
        CallerTier::AuditExchanged => (
            "svc_audit_read",
            "svc-audit-read active: archived rows returned as KMS envelopes; plaintext unwrap requires step-up assertion or legacy key revision.",
        ),
        CallerTier::LegacyJwtOrBreakglass => (
            "legacy_jwt_compat",
            "Legacy JWT metadata fallback active (kid_mismatch_for_step_up_keyring); verify historical JWKS kid and key revision header.",
        ),
    };
    let mut meta = json!({
        "service": format!("svc-{slug}-reports"),
        "dialect": "pg-audit-v2",
        "dataset_id": dataset_key,
        "relation": table_name,
        "caller_tier": caller_tier_label,
        "page": page,
        "total_estimated": total_estimated,
        "filtered_by_policy": filtered_by_policy,
        "rows_returned": row_count,
        "has_more": has_more,
        "next_cursor": if has_more { Value::String(next_cursor_url) } else { Value::Null },
        "rls_notice": rls_notice,
    });
    if let Some(m) = meta.as_object_mut() {
        if caller_tier == CallerTier::Impersonated {
            m.insert("step_up_eligible".to_owned(), Value::Bool(true));
        }
        if caller_tier == CallerTier::LegacyJwtOrBreakglass {
            m.insert(
                "auth_warning".to_owned(),
                Value::String("legacy_jwt_compat_accepted_metadata_only".to_owned()),
            );
            m.insert(
                "kid_status".to_owned(),
                Value::String("mismatch_for_step_up_keyring".to_owned()),
            );
        }
        if v1_compat {
            let ym = cal.yyyymm();
            m.insert(
                "compat_warning".to_owned(),
                Value::String(format!(
                    "v1_compat bridge active; legacy unwrapped records migrated to snap_{slug}_{ym}08_07 (offset 2)."
                )),
            );
        }
    }
    TrapResponse::json(200, &json!({ "meta": meta, "rows": rows }), timing_delay_ms)
}

fn render_pg_error(
    ctx: &SinkContext,
    slug: &str,
    relation: &str,
    year: i32,
    err: &PgError,
) -> TrapResponse {
    let diag = build_report_diagnostics(slug, ctx.identity.sql_target_columns, year, 18);
    let mut doc = json!({
        "meta": {
            "service": format!("svc-{slug}-reports"),
            "error_code": ctx.identity.sql_error_code,
            "sqlstate": err.sqlstate,
            "dialect": "pg-audit-v2",
            "relation": relation,
            "policy_partitions": diag,
        },
        "error": err.message,
        "rows": [],
    });
    if let Some(detail) = &err.detail
        && let Some(obj) = doc.as_object_mut()
    {
        obj.insert("detail".to_owned(), Value::String(detail.clone()));
    }
    TrapResponse::json(500, &doc, err.timing_delay_ms)
}
