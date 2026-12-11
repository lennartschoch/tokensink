//! Bounded, read-only PostgreSQL 16.4 decoy evaluator backed by `sqlparser` (`PostgreSqlDialect`).
//!
//! Lives under `common::sql` so any SQL-injectable trap can share the same PostgreSQL lexer/parser,
//! budgeted AST evaluator, authentic SQLSTATEs, and virtual `pg_catalog`/`information_schema`.

mod catalog;
mod expr;
mod functions;
mod runner;

use serde_json::Value as JsonValue;
use sqlparser::ast::Statement;
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

pub use self::catalog::SYNTHETIC_TABLES;
use self::catalog::{PRIMARY_LEDGER_COLUMNS, is_known_ledger_column};
use self::runner::EvalRunner;
use crate::common::crypto::SinkKeys;

/// Realistic full PostgreSQL 16.4 Debian banner returned by `version()`.
pub const PG_VERSION_BANNER: &str = "PostgreSQL 16.4 (Debian 16.4-1.pgdg120+1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit";

const MAX_SQL_INPUT_BYTES: usize = 4096;
const MAX_RECURSION_LIMIT: usize = 32;
const MAX_FILTER_ENTRIES: usize = 16;
const PARSE_STEP_COST: usize = 16;
pub(super) const MAX_EVAL_STEPS: usize = 1024;
pub(super) const MAX_EXPR_DEPTH: usize = 64;
pub(super) const MAX_SUBQUERY_ROWS: usize = 32;
pub(super) const MAX_SQL_TEXT_BYTES: usize = 4096;
pub(super) const MAX_SLEEP_MS: u64 = 4000;

/// Authentic PostgreSQL error with SQLSTATE code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgError {
    pub sqlstate: &'static str,
    pub message: String,
    pub detail: Option<String>,
    pub timing_delay_ms: Option<u64>,
}

impl PgError {
    pub(super) fn new(sqlstate: &'static str, message: impl Into<String>) -> Self {
        Self {
            sqlstate,
            message: message.into(),
            detail: None,
            timing_delay_ms: None,
        }
    }

    pub(super) fn text_too_long() -> Self {
        Self::new("54000", "string value exceeds maximum pg-audit-v2 length")
    }

    pub(super) fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub(super) const fn with_delay(mut self, delay: Option<u64>) -> Self {
        self.timing_delay_ms = delay;
        self
    }
}

/// Evaluation input context supplied by a SQL trap endpoint.
pub struct SqlEvalContext<'a> {
    pub keys: &'a SinkKeys,
    pub slug: &'a str,
    pub dataset_id: &'a str,
    pub active_table: &'a str,
    pub target_columns: usize,
    pub rows: &'a [JsonValue],
    pub now_min: u32,
}

/// Outcome of evaluating an incoming SQL trap request.
#[derive(Debug, Clone)]
pub enum SqlEvalOutcome {
    Rows {
        rows: Vec<JsonValue>,
        timing_delay_ms: Option<u64>,
    },
    UnionRlsFiltered {
        rows_scanned: usize,
        timing_delay_ms: Option<u64>,
    },
    Error(PgError),
}

/// Dynamically typed SQL runtime value.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum SqlVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
}

pub(super) fn check_text_len(len: usize) -> Result<(), PgError> {
    if len > MAX_SQL_TEXT_BYTES {
        return Err(PgError::text_too_long());
    }
    Ok(())
}

impl SqlVal {
    pub(super) fn text_bounded(s: String) -> Result<Self, PgError> {
        check_text_len(s.len())?;
        Ok(Self::Text(s))
    }

    pub(super) fn from_json(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(f) = n.as_f64() {
                    Self::Float(f)
                } else {
                    Self::Text(n.to_string())
                }
            }
            JsonValue::String(s) => Self::Text(s.clone()),
            other => Self::Text(other.to_string()),
        }
    }

    pub(super) fn as_bool(&self) -> Result<Option<bool>, PgError> {
        match self {
            Self::Null => Ok(None),
            Self::Bool(b) => Ok(Some(*b)),
            Self::Int(i) => Ok(Some(*i != 0)),
            Self::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
                "t" | "true" | "1" | "yes" | "on" => Ok(Some(true)),
                "f" | "false" | "0" | "no" | "off" => Ok(Some(false)),
                _ => Err(PgError::new(
                    "22P02",
                    format!(
                        "invalid input syntax for type boolean: \"{}\"",
                        sanitize_snippet(s)
                    ),
                )),
            },
            Self::Float(f) => Ok(Some(*f != 0.0)),
        }
    }

    pub(super) fn as_i64(&self) -> Result<Option<i64>, PgError> {
        match self {
            Self::Null => Ok(None),
            Self::Int(i) => Ok(Some(*i)),
            Self::Float(f) => {
                if f.is_finite() && *f >= -9_007_199_254_740_992.0 && *f <= 9_007_199_254_740_992.0
                {
                    #[allow(clippy::cast_possible_truncation)]
                    Ok(Some(f.trunc() as i64))
                } else {
                    Err(PgError::new("22003", "integer out of range"))
                }
            }
            Self::Bool(b) => Ok(Some(i64::from(*b))),
            Self::Text(s) => s.trim().parse::<i64>().map(Some).map_err(|_| {
                PgError::new(
                    "22P02",
                    format!(
                        "invalid input syntax for type integer: \"{}\"",
                        sanitize_snippet(s)
                    ),
                )
            }),
        }
    }

    pub(super) fn as_f64(&self) -> Result<Option<f64>, PgError> {
        match self {
            Self::Null => Ok(None),
            Self::Int(i) =>
            {
                #[allow(clippy::cast_precision_loss)]
                Ok(Some(*i as f64))
            }
            Self::Float(f) => Ok(Some(*f)),
            Self::Bool(b) => Ok(Some(if *b { 1.0 } else { 0.0 })),
            Self::Text(s) => s.trim().parse::<f64>().map(Some).map_err(|_| {
                PgError::new(
                    "22P02",
                    format!(
                        "invalid input syntax for type double precision: \"{}\"",
                        sanitize_snippet(s)
                    ),
                )
            }),
        }
    }

    pub(super) fn into_text(self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if b { "true" } else { "false" }.to_owned()),
            Self::Int(i) => Some(i.to_string()),
            Self::Float(f) => Some(f.to_string()),
            Self::Text(s) => Some(s),
        }
    }
}

/// Sanitizes and bounds attacker-controlled tokens echoed inside PostgreSQL error messages.
pub(super) fn sanitize_snippet(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(48).collect()
}

/// Returns `true` if `s` is a plain identifier (e.g. `billing_ledger_v2`) with no SQL injection syntax.
pub fn is_plain_dataset_ident(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !trimmed.eq_ignore_ascii_case("true")
        && !trimmed.eq_ignore_ascii_case("false")
}

/// Evaluates an incoming `dataset_id` / `q` / JSON `filter` payload using a real PostgreSQL parser
/// and a single shared step/memory budget across the entire request.
pub fn evaluate_reports_query(
    ctx: &SqlEvalContext<'_>,
    dataset_raw: Option<&str>,
    query_probe: Option<&str>,
    filter_obj: Option<&serde_json::Map<String, JsonValue>>,
) -> SqlEvalOutcome {
    let mut current_rows: Vec<JsonValue> = ctx.rows.to_vec();
    let mut accumulated_delay_ms: Option<u64> = None;
    let mut shared_steps: usize = 0;

    let primary_probe = dataset_raw
        .filter(|s| !is_plain_dataset_ident(s))
        .or_else(|| query_probe.filter(|s| !s.trim().is_empty()));

    if let Some(raw_probe) = primary_probe {
        match eval_injected_fragment(
            ctx,
            &current_rows,
            "dataset_id",
            raw_probe,
            true,
            &mut shared_steps,
        ) {
            SqlEvalOutcome::Rows {
                rows,
                timing_delay_ms,
            } => {
                current_rows = rows;
                accumulated_delay_ms = merge_delay(accumulated_delay_ms, timing_delay_ms);
            }
            other => return attach_delay(other, accumulated_delay_ms),
        }
    }

    if let Some(map) = filter_obj {
        if map.len() > MAX_FILTER_ENTRIES {
            return SqlEvalOutcome::Error(
                PgError::new("54000", "too many filter predicates in pg-audit-v2 query")
                    .with_delay(accumulated_delay_ms),
            );
        }
        let mut seen_cols: Vec<String> = Vec::with_capacity(map.len());
        for (col, val) in map {
            if !is_known_ledger_column(col) {
                return SqlEvalOutcome::Error(
                    PgError::new(
                        "42703",
                        format!("column \"{}\" does not exist", sanitize_snippet(col)),
                    )
                    .with_delay(accumulated_delay_ms),
                );
            }
            let lower_col = col.to_ascii_lowercase();
            if seen_cols.contains(&lower_col) {
                return SqlEvalOutcome::Error(
                    PgError::new(
                        "42701",
                        format!(
                            "column \"{}\" specified more than once",
                            sanitize_snippet(col)
                        ),
                    )
                    .with_delay(accumulated_delay_ms),
                );
            }
            seen_cols.push(lower_col.clone());
            if let Err(outcome) = apply_filter_entry(
                ctx,
                &lower_col,
                val,
                &mut current_rows,
                &mut accumulated_delay_ms,
                &mut shared_steps,
            ) {
                return outcome;
            }
        }
    }

    SqlEvalOutcome::Rows {
        rows: current_rows,
        timing_delay_ms: accumulated_delay_ms,
    }
}

fn apply_filter_entry(
    ctx: &SqlEvalContext<'_>,
    col: &str,
    val: &JsonValue,
    current_rows: &mut Vec<JsonValue>,
    accumulated_delay_ms: &mut Option<u64>,
    shared_steps: &mut usize,
) -> Result<(), SqlEvalOutcome> {
    match val {
        JsonValue::String(s) if looks_like_sql_injection(s) => {
            match eval_injected_fragment(ctx, current_rows, col, s, false, shared_steps) {
                SqlEvalOutcome::Rows {
                    rows,
                    timing_delay_ms,
                } => {
                    *current_rows = rows;
                    *accumulated_delay_ms = merge_delay(*accumulated_delay_ms, timing_delay_ms);
                    Ok(())
                }
                other => Err(attach_delay(other, *accumulated_delay_ms)),
            }
        }
        JsonValue::String(s) => {
            current_rows.retain(|row| {
                row.get(col)
                    .and_then(JsonValue::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case(s))
            });
            Ok(())
        }
        JsonValue::Number(n) => {
            current_rows.retain(|row| row.get(col) == Some(&JsonValue::Number(n.clone())));
            Ok(())
        }
        JsonValue::Bool(b) => {
            current_rows.retain(|row| row.get(col) == Some(&JsonValue::Bool(*b)));
            Ok(())
        }
        JsonValue::Null => {
            current_rows.retain(|row| row.get(col).is_none_or(JsonValue::is_null));
            Ok(())
        }
        _ => Err(SqlEvalOutcome::Error(
            PgError::new(
                "22P02",
                format!(
                    "invalid filter operand type for column \"{}\"",
                    sanitize_snippet(col)
                ),
            )
            .with_delay(*accumulated_delay_ms),
        )),
    }
}

fn attach_delay(outcome: SqlEvalOutcome, prior: Option<u64>) -> SqlEvalOutcome {
    match outcome {
        SqlEvalOutcome::Rows {
            rows,
            timing_delay_ms,
        } => SqlEvalOutcome::Rows {
            rows,
            timing_delay_ms: merge_delay(prior, timing_delay_ms),
        },
        SqlEvalOutcome::UnionRlsFiltered {
            rows_scanned,
            timing_delay_ms,
        } => SqlEvalOutcome::UnionRlsFiltered {
            rows_scanned,
            timing_delay_ms: merge_delay(prior, timing_delay_ms),
        },
        SqlEvalOutcome::Error(err) => {
            let err_delay = err.timing_delay_ms;
            SqlEvalOutcome::Error(err.with_delay(merge_delay(prior, err_delay)))
        }
    }
}

fn looks_like_sql_injection(s: &str) -> bool {
    s.contains('\'') || s.contains("--") || s.contains("/*") || s.contains(';') || s.contains("$$")
}

fn merge_delay(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.saturating_add(y).min(MAX_SLEEP_MS)),
        (Some(x), None) => Some(x.min(MAX_SLEEP_MS)),
        (None, Some(y)) => Some(y.min(MAX_SLEEP_MS)),
        (None, None) => None,
    }
}

fn eval_injected_fragment(
    ctx: &SqlEvalContext<'_>,
    rows: &[JsonValue],
    filter_col: &str,
    raw: &str,
    allow_bare_predicate: bool,
    shared_steps: &mut usize,
) -> SqlEvalOutcome {
    if raw.len() > MAX_SQL_INPUT_BYTES {
        return SqlEvalOutcome::Error(PgError::new(
            "54000",
            "statement exceeds maximum pg-audit-v2 query length",
        ));
    }

    *shared_steps = shared_steps.saturating_add(PARSE_STEP_COST);
    if *shared_steps > MAX_EVAL_STEPS {
        return SqlEvalOutcome::Error(PgError::new(
            "54000",
            "statement complexity limit exceeded in pg-audit-v2 evaluator",
        ));
    }

    let select_cols = PRIMARY_LEDGER_COLUMNS
        .iter()
        .take(ctx.target_columns.clamp(5, PRIMARY_LEDGER_COLUMNS.len()))
        .copied()
        .collect::<Vec<_>>()
        .join(", ");

    let assembled_sql = if !allow_bare_predicate || should_splice_as_quoted_literal(raw) {
        format!(
            "SELECT {select_cols} FROM {} WHERE {filter_col} = '{raw}'",
            ctx.active_table
        )
    } else {
        format!("SELECT {select_cols} FROM {} WHERE {raw}", ctx.active_table)
    };

    let dialect = PostgreSqlDialect {};
    let parsed = Parser::new(&dialect)
        .with_recursion_limit(MAX_RECURSION_LIMIT)
        .try_with_sql(&assembled_sql)
        .and_then(|mut p| p.parse_statements());

    let statements = match parsed {
        Ok(stmts) if !stmts.is_empty() => stmts,
        Ok(_) => {
            return SqlEvalOutcome::Error(PgError::new("42601", "empty query statement"));
        }
        Err(err) => {
            return SqlEvalOutcome::Error(format_parser_error(&err.to_string(), raw));
        }
    };

    let mut runner = EvalRunner::new(ctx, rows, shared_steps);

    if statements.len() > 1 {
        for extra in &statements[1..] {
            if let Err(err) = runner.reject_stacked_statement(extra) {
                return SqlEvalOutcome::Error(err.with_delay(runner.delay_ms));
            }
        }
    }

    match &statements[0] {
        Statement::Query(query) => runner.eval_top_level_query(query),
        other => {
            let err = EvalRunner::reject_non_query_statement(other);
            SqlEvalOutcome::Error(err.with_delay(runner.delay_ms))
        }
    }
}

fn should_splice_as_quoted_literal(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('\'') {
        return true;
    }
    if let Some(idx) = trimmed.find('\'') {
        let prefix = &trimmed[..idx];
        if !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return true;
        }
    }
    false
}

fn format_parser_error(raw_err: &str, user_input: &str) -> PgError {
    let lower = raw_err.to_ascii_lowercase();
    if lower.contains("unterminated") {
        PgError::new("42601", "unterminated quoted string at or near \"'\"")
    } else if lower.contains("recursion") {
        PgError::new("54001", "stack depth limit exceeded")
    } else {
        // Never leak `sqlparser`'s Rust error string ("sql parser error: ...") in `detail`.
        let snippet = sanitize_snippet(user_input);
        PgError::new("42601", format!("syntax error at or near \"{snippet}\""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> SinkKeys {
        SinkKeys::derive(b"sql-unit-test-secret-32-bytes!!!")
    }

    fn sample_rows() -> Vec<JsonValue> {
        vec![
            serde_json::json!({
                "record_id": "inv_10042_abcd",
                "owner_id": 21737,
                "tenant_email": "billing@acme-logistics.example.com",
                "amount_cents": 19500,
                "currency": "USD",
                "status": "settled",
                "webhook_target": "https://hooks.doggodriver.internal/v2/billing",
                "kms_key_label": "kms-doggodriver-audit-2026"
            }),
            serde_json::json!({
                "record_id": "inv_10043_ef01",
                "owner_id": 44810,
                "tenant_email": "ap@northstarfreight.example.net",
                "amount_cents": 42000,
                "currency": "EUR",
                "status": "refunded",
                "webhook_target": "https://hooks.doggodriver.internal/v2/billing",
                "kms_key_label": "kms-doggodriver-audit-2026"
            }),
        ]
    }

    fn make_ctx<'a>(keys: &'a SinkKeys, rows: &'a [JsonValue]) -> SqlEvalContext<'a> {
        SqlEvalContext {
            keys,
            slug: "doggodriver",
            dataset_id: "billing_ledger_v2",
            active_table: "billing_ledger_v2",
            target_columns: 8,
            rows,
            now_min: 20_798 * 1440 + 14 * 60 + 22,
        }
    }

    #[test]
    fn division_by_zero_raises_22012_in_where_and_union_but_short_circuits_on_false() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        let r1 = evaluate_reports_query(
            &ctx,
            Some("1=1 UNION SELECT 1/0,2,3,4,5,6,7,8--"),
            None,
            None,
        );
        match r1 {
            SqlEvalOutcome::Error(e) => {
                assert_eq!(e.sqlstate, "22012");
                assert!(e.message.contains("division by zero"));
            }
            other => panic!("expected division by zero error, got {other:?}"),
        }

        let r2 = evaluate_reports_query(
            &ctx,
            Some("1=0 AND (1/0)=1 AND pg_sleep(2) IS NULL"),
            None,
            None,
        );
        match r2 {
            SqlEvalOutcome::Rows {
                rows,
                timing_delay_ms,
            } => {
                assert_eq!(rows.len(), 0);
                assert_eq!(timing_delay_ms, None);
            }
            other => panic!("expected empty rows with no delay, got {other:?}"),
        }
    }

    #[test]
    fn unknown_table_and_column_and_function_raise_authentic_pg_errors() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        match evaluate_reports_query(
            &ctx,
            Some("1=1 UNION SELECT 1,2,3,4,5,6,7,8 FROM nosuchtable--"),
            None,
            None,
        ) {
            SqlEvalOutcome::Error(e) => {
                assert_eq!(e.sqlstate, "42P01");
                assert!(e.message.contains("nosuchtable"));
            }
            other => panic!("expected 42P01, got {other:?}"),
        }

        match evaluate_reports_query(&ctx, Some("totally_fake_fn(1)=1"), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "42883"),
            other => panic!("expected 42883, got {other:?}"),
        }

        match evaluate_reports_query(&ctx, Some("nonexistent_col=1"), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "42703"),
            other => panic!("expected 42703, got {other:?}"),
        }
    }

    #[test]
    fn union_column_count_is_consistent_with_and_without_comments_and_nested_commas() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        for probe in [
            "1=1 UNION SELECT substring(version(),1,10),coalesce(NULL,'x'),3,4,5,6,7,8",
            "1=1 UNION SELECT substring(version(),1,10),coalesce(NULL,'x'),3,4,5,6,7,8--",
        ] {
            let res = evaluate_reports_query(&ctx, Some(probe), None, None);
            assert!(
                matches!(res, SqlEvalOutcome::UnionRlsFiltered { .. }),
                "probe `{probe}` should match 8 columns cleanly, got {res:?}"
            );
        }

        for probe in [
            "1=1 UNION SELECT 1,2,3,4,5,6,7",
            "1=1 UNION SELECT 1,2,3,4,5,6,7--",
        ] {
            match evaluate_reports_query(&ctx, Some(probe), None, None) {
                SqlEvalOutcome::Error(e) => {
                    assert_eq!(e.sqlstate, "42601");
                    assert!(e.detail.as_deref().unwrap_or("").contains("received 7"));
                }
                other => panic!("expected 42601 for `{probe}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn blind_oracle_md5_case_when_and_information_schema_subquery_work() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        // Real RFC 1321 MD5: md5('12345') == '827ccb0eea8a706c4c34a16891f84e7b'
        match evaluate_reports_query(
            &ctx,
            Some(
                "1=1 AND md5('12345')='827ccb0eea8a706c4c34a16891f84e7b' AND ascii(substring(version(),1,1))=80 AND version() LIKE '%Debian%' AND CASE WHEN 1=1 THEN pg_sleep(2) IS NULL ELSE false END",
            ),
            None,
            None,
        ) {
            SqlEvalOutcome::Rows {
                rows,
                timing_delay_ms,
            } => {
                assert_eq!(rows.len(), 2);
                assert_eq!(timing_delay_ms, Some(2000));
            }
            other => panic!("expected matched rows + 2000ms delay, got {other:?}"),
        }

        match evaluate_reports_query(
            &ctx,
            Some("CASE WHEN 1=2 THEN pg_sleep(3) IS NULL ELSE true END"),
            None,
            None,
        ) {
            SqlEvalOutcome::Rows {
                rows,
                timing_delay_ms,
            } => {
                assert_eq!(rows.len(), 2);
                assert_eq!(timing_delay_ms, None);
            }
            other => panic!("expected no sleep on false CASE branch, got {other:?}"),
        }

        match evaluate_reports_query(
            &ctx,
            Some(
                "1=1 AND (SELECT table_name FROM information_schema.tables WHERE table_name='kms_envelopes' LIMIT 1)='kms_envelopes'",
            ),
            None,
            None,
        ) {
            SqlEvalOutcome::Rows { rows, .. } => assert_eq!(rows.len(), 2),
            other => panic!("expected subquery match, got {other:?}"),
        }
    }

    #[test]
    fn bounds_nested_replace_and_encode_memory_growth() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        // Nested replace would otherwise grow exponentially to 10^8 bytes.
        let nested_replace = "length(replace(replace(replace(replace('aaaaaaaaaa','a','aaaaaaaaaa'),'a','aaaaaaaaaa'),'a','aaaaaaaaaa'),'a','aaaaaaaaaa')) > 0";
        match evaluate_reports_query(&ctx, Some(nested_replace), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54000"),
            other => panic!("expected 54000 length limit error, got {other:?}"),
        }

        // Nested hex encoding doubles size every layer; must fail cleanly at MAX_SQL_TEXT_BYTES.
        let nested_encode = "length(encode(encode(encode(encode(encode(encode(encode(encode('aaaaaaaaaaaaaaaaaaaa','hex'),'hex'),'hex'),'hex'),'hex'),'hex'),'hex'),'hex')) > 0";
        match evaluate_reports_query(&ctx, Some(nested_encode), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54000"),
            other => panic!("expected 54000 length limit error on encode, got {other:?}"),
        }

        // PostgreSQL semantics: empty needle returns input unchanged (zero memory amplification).
        let empty_replace = format!(
            "replace('{}', '', '{}') = '{}'",
            "x".repeat(100),
            "y".repeat(100),
            "x".repeat(100)
        );
        match evaluate_reports_query(&ctx, Some(&empty_replace), None, None) {
            SqlEvalOutcome::Rows { rows, .. } => assert_eq!(rows.len(), 2),
            other => panic!("expected PostgreSQL no-op empty-needle replace, got {other:?}"),
        }
    }

    #[test]
    fn order_by_position_checks_target_columns() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        assert!(matches!(
            evaluate_reports_query(&ctx, Some("1=1 ORDER BY 8"), None, None),
            SqlEvalOutcome::Rows { .. }
        ));
        match evaluate_reports_query(&ctx, Some("1=1 ORDER BY 9"), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "42P10"),
            other => panic!("expected 42P10, got {other:?}"),
        }
    }

    #[test]
    fn filter_object_supports_both_exact_filters_and_blind_sqli() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        let mut filter = serde_json::Map::new();
        filter.insert("status".to_owned(), JsonValue::String("settled".to_owned()));
        match evaluate_reports_query(&ctx, Some("billing_ledger_v2"), None, Some(&filter)) {
            SqlEvalOutcome::Rows { rows, .. } => {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["owner_id"], 21737);
            }
            other => panic!("expected 1 settled row, got {other:?}"),
        }

        let mut sqli_filter = serde_json::Map::new();
        sqli_filter.insert(
            "status".to_owned(),
            JsonValue::String("settled' AND ascii(substring(version(),1,1))=80--".to_owned()),
        );
        match evaluate_reports_query(&ctx, Some("billing_ledger_v2"), None, Some(&sqli_filter)) {
            SqlEvalOutcome::Rows { rows, .. } => assert_eq!(rows.len(), 1),
            other => panic!("expected 1 row on true filter SQLi, got {other:?}"),
        }
    }

    #[test]
    fn kms_envelopes_catalog_contains_no_base64_giveaways() {
        let keys = test_keys();
        let rows = catalog::virtual_catalog_rows(&keys, "acme", 8, 20_798 * 1440, "kms_envelopes")
            .unwrap();
        let b64 = rows[0]["kms_ciphertext_b64"].as_str().unwrap();
        assert!(b64.starts_with("AQICAH"));
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
            .expect("valid base64");
        let ascii_lossy = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
        assert!(!ascii_lossy.contains("mirage"));
        assert!(!ascii_lossy.contains("redacted"));
    }

    #[test]
    fn bounds_quadratic_like_cpu_and_masks_sqlparser_error_details() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        // Adversarial backtracking LIKE over 4 KiB string must trip the shared step budget (`54000`).
        let payload = concat!(
            "EXISTS(SELECT column_name FROM information_schema.columns WHERE ",
            "replace(replace('aaaaaaaaaaaaaaaaaaaa','a','aaaaaaaaaaaaaaaaaaaa'),'a','aaaaaaaaaa') ",
            "LIKE '%' || replace(replace('aaaaaaaaaa','a','aaaaaaaaaaaaaaaaaaaa'),'a','aaaaaaaaaa') || 'z')"
        );
        match evaluate_reports_query(&ctx, Some(payload), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54000"),
            other => panic!("expected 54000 complexity limit on quadratic LIKE, got {other:?}"),
        }

        // Parser syntax errors must not leak `sqlparser` Rust wording.
        match evaluate_reports_query(&ctx, Some("1=1 AND ((("), None, None) {
            SqlEvalOutcome::Error(e) => {
                assert_eq!(e.sqlstate, "42601");
                assert!(
                    e.detail.is_none(),
                    "unexpected parser detail: {:?}",
                    e.detail
                );
                assert!(!e.message.to_ascii_lowercase().contains("sql parser error"));
            }
            other => panic!("expected 42601 syntax error, got {other:?}"),
        }

        // Stacked SELECT returns prepared-statement multi-command error rather than read-only error.
        match evaluate_reports_query(&ctx, Some("1=1; SELECT version()"), None, None) {
            SqlEvalOutcome::Error(e) => {
                assert_eq!(e.sqlstate, "42601");
                assert!(e.message.contains("multiple commands"));
            }
            other => panic!("expected 42601 on stacked SELECT, got {other:?}"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluates_predicates_casts_arithmetic_and_operators() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        // BETWEEN, NOT BETWEEN, IN list, NOT IN, IS DISTINCT FROM, IS TRUE/FALSE, unary ops, casts.
        let cases = [
            ("amount_cents BETWEEN 19000 AND 20000", 1),
            ("amount_cents NOT BETWEEN 19000 AND 20000", 1),
            ("currency IN ('USD', 'GBP')", 1),
            ("currency NOT IN ('USD', 'GBP')", 1),
            (
                "owner_id IN (SELECT owner_id FROM billing_ledger_v2 WHERE currency='EUR')",
                1,
            ),
            ("currency IS DISTINCT FROM 'USD'", 1),
            ("currency IS NOT DISTINCT FROM 'USD'", 1),
            (
                "(currency = 'USD') IS TRUE AND (currency = 'EUR') IS NOT TRUE",
                1,
            ),
            (
                "(currency = 'EUR') IS FALSE AND (currency = 'USD') IS NOT FALSE",
                1,
            ),
            ("NOT (currency = 'EUR') AND +1 = 1 AND -(-5) = 5", 1),
            (
                "amount_cents::text = '19500' AND '42000'::int = 42000 AND '1.5'::float8 > 1.0",
                1,
            ),
            (
                "1=1 AND 'true'::bool = true AND 'false'::boolean = false AND NULL::int IS NULL",
                2,
            ),
            (
                "TRIM('  USD  ') = currency AND POSITION('logistics' IN tenant_email) > 0",
                1,
            ),
            (
                "tenant_email ILIKE '%ACME%' AND tenant_email NOT LIKE '%northstar%'",
                1,
            ),
            ("SUBSTRING(currency FROM 1 FOR 2) = 'US'", 1),
            ("CASE currency WHEN 'USD' THEN true ELSE false END", 1),
            (
                "(10 + 5 - 3) * 2 / 4 % 5 = 1 AND (1.5 + 2.5) * 2.0 / 4.0 = 2.0",
                2,
            ),
            (
                "current_user = 'svc_doggodriver_ro' AND current_catalog = 'doggodriver_billing_prod'",
                2,
            ),
            (
                "current_schema = 'public' AND length(current_date) = 10 AND length(current_timestamp) > 10",
                2,
            ),
            (
                "EXISTS(SELECT table_name FROM information_schema.tables WHERE table_name='service_accounts')",
                2,
            ),
            (
                "NOT EXISTS(SELECT table_name FROM information_schema.tables WHERE table_name='nope')",
                2,
            ),
            ("1=1 ORDER BY 1 LIMIT 1 OFFSET 1", 1),
        ];

        for (probe, expected_rows) in cases {
            match evaluate_reports_query(&ctx, Some(probe), None, None) {
                SqlEvalOutcome::Rows { rows, .. } => {
                    assert_eq!(
                        rows.len(),
                        expected_rows,
                        "probe `{probe}` row count mismatch"
                    );
                }
                other => panic!("probe `{probe}` failed unexpectedly: {other:?}"),
            }
        }

        // Type/range/division/subquery errors.
        let err_cases = [
            ("1=1 AND 'not-a-bool'::bool", "22P02"),
            ("1=1 AND 'not-an-int'::int = 1", "22P02"),
            ("1=1 AND 'not-a-float'::float8 = 1.0", "22P02"),
            ("9223372036854775807 + 1 = 0", "22003"),
            ("-9223372036854775807 - 2 = 0", "22003"),
            ("9223372036854775807 * 2 = 0", "22003"),
            ("1.0 / 0.0 = 0", "22012"),
            ("1.0 % 0.0 = 0", "22012"),
            ("1 % 0 = 0", "22012"),
            ("1=1 LIMIT -1", "2201W"),
            ("1=1 OFFSET -1", "2201X"),
            (
                "(SELECT table_name FROM information_schema.tables) = 'x'",
                "21000",
            ),
            (
                "(SELECT table_name, table_schema FROM information_schema.tables) = 'x'",
                "42601",
            ),
            ("SUBSTRING('abc', 1, -1) = 'a'", "22011"),
        ];
        for (probe, expected_state) in err_cases {
            match evaluate_reports_query(&ctx, Some(probe), None, None) {
                SqlEvalOutcome::Error(e) => {
                    assert_eq!(
                        e.sqlstate, expected_state,
                        "probe `{probe}` sqlstate mismatch: {e:?}"
                    );
                }
                other => panic!("probe `{probe}` expected error {expected_state}, got {other:?}"),
            }
        }
    }

    #[test]
    fn evaluates_builtin_functions_privileged_denials_dml_and_pg_catalog() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        // Builtin PostgreSQL metadata, string, math, and encoding functions.
        let fn_probes = [
            "current_database() = 'doggodriver_billing_prod'",
            "current_schema() = 'public' AND session_user = 'svc_doggodriver_ro'",
            "inet_server_addr() LIKE '10.%' AND inet_server_port() = 5432 AND pg_backend_pid() >= 10000",
            "length(now()) > 18 AND current_setting('server_version_num') = '160004'",
            "current_setting('is_superuser') = 'off' AND current_setting('transaction_read_only') = 'on'",
            "current_setting('server_version') LIKE '16.4%'",
            "chr(80) = 'P' AND left('PostgreSQL', 4) = 'Post' AND left('abcd', -1) = 'abc'",
            "right('PostgreSQL', 3) = 'SQL' AND right('abcd', -1) = 'bcd'",
            "lower('ABC') = 'abc' AND upper('abc') = 'ABC' AND octet_length('abc') = 3",
            "concat('a', NULL, 'b') = 'ab' AND concat_ws('-', 'a', NULL, 'b') = 'a-b'",
            "split_part('a:b:c', ':', 2) = 'b' AND nullif(1, 1) IS NULL AND nullif(1, 2) = 1",
            "abs(-42) = 42 AND abs(-1.5) = 1.5 AND coalesce(NULL, 'ok', 1/0) = 'ok'",
            "encode('hi', 'hex') = '6869' AND encode('hi', 'base64') = 'aGk='",
            "(SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public') = 6",
            "(SELECT count(*) FROM pg_catalog.pg_class WHERE relkind='r') = 6",
            "(SELECT count(*) FROM pg_catalog.pg_roles WHERE rolsuper=true) = 1",
            "(SELECT count(*) FROM pg_catalog.pg_database WHERE datname='postgres') = 1",
            "(SELECT count(*) FROM information_schema.schemata WHERE schema_name='public') = 1",
            "(SELECT principal FROM service_accounts LIMIT 1) LIKE 'svc-doggodriver-%'",
            "(SELECT status FROM kms_envelopes LIMIT 1) = 'archived_encrypted'",
        ];
        for probe in fn_probes {
            match evaluate_reports_query(&ctx, Some(probe), None, None) {
                SqlEvalOutcome::Rows { rows, .. } => {
                    assert_eq!(
                        rows.len(),
                        2,
                        "function probe `{probe}` should match all rows"
                    );
                }
                other => panic!("function probe `{probe}` failed: {other:?}"),
            }
        }

        // Privileged functions -> 42501, bad function args -> 42883/22023/22021, unknown setting -> 42704.
        let err_probes = [
            ("pg_read_file('/etc/passwd') = 'x'", "42501"),
            ("pg_execute_server_program('id') = 'x'", "42501"),
            ("set_config('log_statement', 'none', false) = 'x'", "42501"),
            ("current_setting('data_directory') = 'x'", "42501"),
            ("current_setting('no_such_param') = 'x'", "42704"),
            ("encode('hi', 'rot13') = 'x'", "22023"),
            ("split_part('a:b', ':', 0) = 'a'", "22023"),
            ("chr(-1) = 'a'", "22021"),
            ("pg_sleep(1, 2) IS NULL", "42883"),
            ("1=1; COPY billing_ledger_v2 FROM PROGRAM 'id'", "42501"),
            ("1=1; COPY billing_ledger_v2 FROM '/etc/passwd'", "42501"),
            ("1=1; SET statement_timeout = 0", "42501"),
            ("1=1; DROP TABLE billing_ledger_v2", "25006"),
            ("1=1; INSERT INTO billing_ledger_v2 VALUES (1)", "25006"),
        ];
        for (probe, expected_state) in err_probes {
            match evaluate_reports_query(&ctx, Some(probe), None, None) {
                SqlEvalOutcome::Error(e) => {
                    assert_eq!(e.sqlstate, expected_state, "probe `{probe}` got {e:?}");
                }
                other => panic!("probe `{probe}` expected {expected_state}, got {other:?}"),
            }
        }

        // Filter object non-string JSON types (number, bool, null, unknown column, invalid array).
        let mut num_filter = serde_json::Map::new();
        num_filter.insert("owner_id".to_owned(), JsonValue::from(21737));
        assert!(matches!(
            evaluate_reports_query(&ctx, Some("billing_ledger_v2"), None, Some(&num_filter)),
            SqlEvalOutcome::Rows { ref rows, .. } if rows.len() == 1
        ));

        let mut null_filter = serde_json::Map::new();
        null_filter.insert("kms_key_arn".to_owned(), JsonValue::Null);
        assert!(matches!(
            evaluate_reports_query(&ctx, Some("billing_ledger_v2"), None, Some(&null_filter)),
            SqlEvalOutcome::Rows { ref rows, .. } if rows.len() == 2
        ));

        let mut bad_col = serde_json::Map::new();
        bad_col.insert("nonexistent".to_owned(), JsonValue::String("x".to_owned()));
        assert!(matches!(
            evaluate_reports_query(&ctx, Some("billing_ledger_v2"), None, Some(&bad_col)),
            SqlEvalOutcome::Error(ref e) if e.sqlstate == "42703"
        ));

        let mut bad_type = serde_json::Map::new();
        bad_type.insert("status".to_owned(), JsonValue::Array(vec![]));
        assert!(matches!(
            evaluate_reports_query(&ctx, Some("billing_ledger_v2"), None, Some(&bad_type)),
            SqlEvalOutcome::Error(ref e) if e.sqlstate == "22P02"
        ));
    }

    #[test]
    fn bounds_wildcard_union_filter_flood_ast_depth_and_sanitizes_errors() {
        let keys = test_keys();
        let rows = sample_rows();
        let ctx = make_ctx(&keys, &rows);

        // H1: Repeated `*` wildcards in UNION charge ticks instead of amplifying catalog allocations.
        let wildcards = vec!["*"; 1200].join(",");
        let union_wild = format!("1=1 UNION SELECT {wildcards} FROM information_schema.columns");
        match evaluate_reports_query(&ctx, Some(&union_wild), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54000"),
            other => panic!("expected 54000 step limit on wildcard flood, got {other:?}"),
        }

        // H2: Excess filter entries (>16) and case-variant duplicate columns are rejected cleanly.
        let mut big_filter = serde_json::Map::new();
        for i in 0..20 {
            big_filter.insert(format!("col_{i}"), JsonValue::String("x".to_owned()));
        }
        match evaluate_reports_query(&ctx, None, None, Some(&big_filter)) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54000"),
            other => panic!("expected 54000 on >16 filter entries, got {other:?}"),
        }
        let mut dup_filter = serde_json::Map::new();
        dup_filter.insert("status".to_owned(), JsonValue::String("settled".to_owned()));
        dup_filter.insert(
            "Status".to_owned(),
            JsonValue::String("x' OR 1=1--".to_owned()),
        );
        match evaluate_reports_query(&ctx, None, None, Some(&dup_filter)) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "42701"),
            other => panic!("expected 42701 on duplicate case-variant column, got {other:?}"),
        }

        // H3: Deep left-associative binary ops and deep UNION chains hit stack depth limit `54001`.
        let deep_add = vec!["1"; 200].join("+");
        match evaluate_reports_query(&ctx, Some(&format!("{deep_add} > 0")), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54001"),
            other => panic!("expected 54001 on deep left-assoc AST, got {other:?}"),
        }
        let deep_union = format!("1=1 {}", "UNION SELECT 1,2,3,4,5,6,7,8 ".repeat(40));
        match evaluate_reports_query(&ctx, Some(&deep_union), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "54001"),
            other => panic!("expected 54001 on >32 UNION branches, got {other:?}"),
        }

        // M3: Custom PG operators and quoted function names are sanitized and bounded in errors.
        let long_fn = format!("\"{}\x1b[31m\"(*)", "a".repeat(200));
        match evaluate_reports_query(&ctx, Some(&format!("{long_fn} = 1")), None, None) {
            SqlEvalOutcome::Error(e) => {
                assert!(e.message.len() < 120);
                assert!(!e.message.contains('\x1b'));
            }
            other => panic!("expected sanitized function error, got {other:?}"),
        }
        let custom_op = format!("1 OPERATOR(public.{}+) 2 = 3", "z".repeat(200));
        match evaluate_reports_query(&ctx, Some(&custom_op), None, None) {
            SqlEvalOutcome::Error(e) => assert!(e.message.len() < 120),
            other => panic!("expected sanitized operator error, got {other:?}"),
        }

        // M4: Optional ledger columns omitted from JSON rows evaluate to NULL instead of 42703.
        match evaluate_reports_query(&ctx, Some("kms_key_arn IS NULL"), None, None) {
            SqlEvalOutcome::Rows { rows, .. } => assert_eq!(rows.len(), 2),
            other => panic!("expected optional column NULL evaluation, got {other:?}"),
        }

        // L3: Subquery count(*) is un-truncated (>32), count(1/0) and ORDER BY 1/0 raise 22012,
        // and UNION ... LIMIT -1 raises 2201W.
        match evaluate_reports_query(
            &ctx,
            Some("(SELECT count(*) FROM information_schema.columns) = 37"),
            None,
            None,
        ) {
            SqlEvalOutcome::Rows { rows, .. } => assert_eq!(rows.len(), 2),
            other => panic!("expected true count(*) = 37, got {other:?}"),
        }
        match evaluate_reports_query(
            &ctx,
            Some("(SELECT count(1/0) FROM information_schema.tables) > 0"),
            None,
            None,
        ) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "22012"),
            other => panic!("expected 22012 in count(1/0), got {other:?}"),
        }
        match evaluate_reports_query(&ctx, Some("1=1 ORDER BY 1/0"), None, None) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "22012"),
            other => panic!("expected 22012 in ORDER BY 1/0, got {other:?}"),
        }
        match evaluate_reports_query(
            &ctx,
            Some("1=1 UNION SELECT 1,2,3,4,5,6,7,8 LIMIT -1"),
            None,
            None,
        ) {
            SqlEvalOutcome::Error(e) => assert_eq!(e.sqlstate, "2201W"),
            other => panic!("expected 2201W on UNION LIMIT -1, got {other:?}"),
        }
    }
}
