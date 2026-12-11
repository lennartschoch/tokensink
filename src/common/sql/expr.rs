//! SQL expression, operator, cast, arithmetic, comparison, `LIKE`, and `substring` evaluation.

use serde_json::Value as JsonValue;
use sqlparser::ast::{BinaryOperator, DataType, Expr, InTarget, UnaryOperator, Value as AstValue};

use super::catalog::PRIMARY_LEDGER_COLUMNS;
use super::runner::EvalRunner;
use super::{MAX_EXPR_DEPTH, PgError, SqlVal, check_text_len, sanitize_snippet};
use crate::common::fake_data::UtcCalendar;

const LIKE_ITERS_PER_TICK: usize = 64;

impl EvalRunner<'_> {
    pub(super) fn eval_expr(
        &mut self,
        expr: &Expr,
        row: Option<&JsonValue>,
    ) -> Result<SqlVal, PgError> {
        self.tick()?;
        self.expr_depth = self.expr_depth.saturating_add(1);
        if self.expr_depth > MAX_EXPR_DEPTH {
            self.expr_depth -= 1;
            return Err(PgError::new("54001", "stack depth limit exceeded"));
        }
        let res = self.eval_expr_inner(expr, row);
        self.expr_depth = self.expr_depth.saturating_sub(1);
        res
    }

    #[allow(clippy::too_many_lines)]
    fn eval_expr_inner(&mut self, expr: &Expr, row: Option<&JsonValue>) -> Result<SqlVal, PgError> {
        match expr {
            Expr::Value(v) => eval_ast_value(&v.value),
            Expr::Nested(inner) => self.eval_expr(inner, row),
            Expr::Identifier(ident) => self.eval_identifier(&ident.value, row),
            Expr::CompoundIdentifier(idents) => {
                let col = idents.last().map_or("", |i| i.value.as_str());
                self.eval_identifier(col, row)
            }
            Expr::UnaryOp { op, expr: inner } => {
                let v = self.eval_expr(inner, row)?;
                eval_unary_op(*op, &v)
            }
            Expr::BinaryOp { left, op, right } => self.eval_binary_op(left, op, right, row),
            Expr::IsNull(inner) => Ok(SqlVal::Bool(matches!(
                self.eval_expr(inner, row)?,
                SqlVal::Null
            ))),
            Expr::IsNotNull(inner) => Ok(SqlVal::Bool(!matches!(
                self.eval_expr(inner, row)?,
                SqlVal::Null
            ))),
            Expr::IsTrue(inner) => Ok(SqlVal::Bool(
                self.eval_expr(inner, row)?.as_bool()? == Some(true),
            )),
            Expr::IsNotTrue(inner) => Ok(SqlVal::Bool(
                self.eval_expr(inner, row)?.as_bool()? != Some(true),
            )),
            Expr::IsFalse(inner) => Ok(SqlVal::Bool(
                self.eval_expr(inner, row)?.as_bool()? == Some(false),
            )),
            Expr::IsNotFalse(inner) => Ok(SqlVal::Bool(
                self.eval_expr(inner, row)?.as_bool()? != Some(false),
            )),
            Expr::IsDistinctFrom(l, r) => {
                let lv = self.eval_expr(l, row)?;
                let rv = self.eval_expr(r, row)?;
                Ok(SqlVal::Bool(lv != rv))
            }
            Expr::IsNotDistinctFrom(l, r) => {
                let lv = self.eval_expr(l, row)?;
                let rv = self.eval_expr(r, row)?;
                Ok(SqlVal::Bool(lv == rv))
            }
            Expr::Between {
                expr: inner,
                negated,
                low,
                high,
            } => {
                let v = self.eval_expr(inner, row)?;
                let lo = self.eval_expr(low, row)?;
                let hi = self.eval_expr(high, row)?;
                let ge = compare_sql_vals(&v, &lo)?;
                let le = compare_sql_vals(&v, &hi)?;
                let matched = match (ge, le) {
                    (Some(a), Some(b)) => Some(a >= 0 && b <= 0),
                    _ => None,
                };
                Ok(match matched {
                    Some(b) => SqlVal::Bool(if *negated { !b } else { b }),
                    None => SqlVal::Null,
                })
            }
            Expr::Like {
                negated,
                expr: target,
                pattern,
                ..
            } => self.eval_like(target, pattern, *negated, false, row),
            Expr::ILike {
                negated,
                expr: target,
                pattern,
                ..
            } => self.eval_like(target, pattern, *negated, true, row),
            Expr::In {
                expr: target,
                target: in_target,
                negated,
                ..
            } => self.eval_in(target, in_target, *negated, row),
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                let base_val = match operand {
                    Some(op_e) => Some(self.eval_expr(op_e, row)?),
                    None => None,
                };
                for when in conditions {
                    let matched = if let Some(base) = &base_val {
                        let cond_val = self.eval_expr(&when.condition, row)?;
                        compare_sql_vals(base, &cond_val)? == Some(0)
                    } else {
                        self.eval_expr(&when.condition, row)?.as_bool()? == Some(true)
                    };
                    if matched {
                        return self.eval_expr(&when.result, row);
                    }
                }
                if let Some(else_e) = else_result {
                    self.eval_expr(else_e, row)
                } else {
                    Ok(SqlVal::Null)
                }
            }
            Expr::Cast {
                expr: inner,
                data_type,
                ..
            } => {
                let v = self.eval_expr(inner, row)?;
                eval_cast(v, data_type)
            }
            Expr::Substring {
                expr: target,
                substring_from,
                substring_for,
                ..
            } => {
                let Some(text) = self.eval_expr(target, row)?.into_text() else {
                    return Ok(SqlVal::Null);
                };
                let start = match substring_from {
                    Some(e) => self.eval_expr(e, row)?.as_i64()?.unwrap_or(1),
                    None => 1,
                };
                let len = match substring_for {
                    Some(e) => self.eval_expr(e, row)?.as_i64()?,
                    None => None,
                };
                SqlVal::text_bounded(pg_substring(&text, start, len)?)
            }
            Expr::Trim { expr: target, .. } => {
                let Some(text) = self.eval_expr(target, row)?.into_text() else {
                    return Ok(SqlVal::Null);
                };
                SqlVal::text_bounded(text.trim().to_owned())
            }
            Expr::Position { expr: needle, r#in } => {
                let n = self.eval_expr(needle, row)?.into_text();
                let h = self.eval_expr(r#in, row)?.into_text();
                match (n, h) {
                    (Some(nv), Some(hv)) => {
                        let pos = hv
                            .find(&nv)
                            .map_or(0, |byte_idx| hv[..byte_idx].chars().count() + 1);
                        #[allow(clippy::cast_possible_wrap)]
                        Ok(SqlVal::Int(pos as i64))
                    }
                    _ => Ok(SqlVal::Null),
                }
            }
            Expr::Function(func) => self.eval_function(func, row),
            Expr::Subquery(subq) => {
                let vals = self.eval_subquery_column(subq)?;
                if vals.len() > 1 {
                    return Err(PgError::new(
                        "21000",
                        "more than one row returned by a subquery used as an expression",
                    ));
                }
                Ok(vals.into_iter().next().unwrap_or(SqlVal::Null))
            }
            Expr::Exists { subquery, negated } => {
                let vals = self.eval_subquery_column(subquery)?;
                let exists = !vals.is_empty();
                Ok(SqlVal::Bool(if *negated { !exists } else { exists }))
            }
            _ => Err(PgError::new(
                "0A000",
                "expression construct is not supported in pg-audit-v2",
            )),
        }
    }

    fn eval_like(
        &mut self,
        target: &Expr,
        pattern: &Expr,
        negated: bool,
        case_insensitive: bool,
        row: Option<&JsonValue>,
    ) -> Result<SqlVal, PgError> {
        let tv = self.eval_expr(target, row)?.into_text();
        let pv = self.eval_expr(pattern, row)?.into_text();
        match (tv, pv) {
            (Some(t), Some(p)) => {
                let m = self.match_sql_like(&t, &p, case_insensitive)?;
                Ok(SqlVal::Bool(if negated { !m } else { m }))
            }
            _ => Ok(SqlVal::Null),
        }
    }

    fn eval_in(
        &mut self,
        target: &Expr,
        in_target: &InTarget,
        negated: bool,
        row: Option<&JsonValue>,
    ) -> Result<SqlVal, PgError> {
        let tv = self.eval_expr(target, row)?;
        let candidates = match in_target {
            InTarget::List(list) => {
                let mut out = Vec::with_capacity(list.len());
                for e in list {
                    out.push(self.eval_expr(e, row)?);
                }
                out
            }
            InTarget::Subquery(subq) => self.eval_subquery_column(subq)?,
            _ => {
                return Err(PgError::new("0A000", "unsupported IN target expression"));
            }
        };
        if matches!(tv, SqlVal::Null) {
            return Ok(SqlVal::Null);
        }
        let mut saw_null = false;
        for c in &candidates {
            if matches!(c, SqlVal::Null) {
                saw_null = true;
                continue;
            }
            if compare_sql_vals(&tv, c)? == Some(0) {
                return Ok(SqlVal::Bool(!negated));
            }
        }
        if saw_null {
            Ok(SqlVal::Null)
        } else {
            Ok(SqlVal::Bool(negated))
        }
    }

    fn eval_identifier(&self, raw_ident: &str, row: Option<&JsonValue>) -> Result<SqlVal, PgError> {
        let lower = raw_ident.to_ascii_lowercase();
        let cal = UtcCalendar::from_epoch_minutes(self.ctx.now_min);
        match lower.as_str() {
            "current_user" | "user" | "session_user" => {
                return Ok(SqlVal::Text(format!("svc_{}_ro", self.ctx.slug)));
            }
            "current_catalog" => {
                return Ok(SqlVal::Text(format!("{}_billing_prod", self.ctx.slug)));
            }
            "current_schema" => return Ok(SqlVal::Text("public".to_owned())),
            "current_date" => return Ok(SqlVal::Text(cal.iso_date())),
            "current_timestamp" => return Ok(SqlVal::Text(cal.pg_timestamp())),
            _ => {}
        }

        if let Some(r) = row
            && let Some(obj) = r.as_object()
        {
            if let Some(v) = obj.get(raw_ident) {
                return Ok(SqlVal::from_json(v));
            }
            for (k, v) in obj {
                if k.eq_ignore_ascii_case(raw_ident) {
                    return Ok(SqlVal::from_json(v));
                }
            }
            if lower == "dataset_id" {
                return Ok(SqlVal::Text(self.ctx.dataset_id.to_owned()));
            }
            // Primary ledger rows may omit optional columns (e.g. `audit_partition_id`,
            // `kms_ciphertext_b64`, `kms_key_arn`, `legacy_envelope_ref`) depending on caller tier
            // or row archival state; return SQL NULL instead of a false `42703` error.
            if obj.contains_key("record_id")
                && (PRIMARY_LEDGER_COLUMNS.contains(&lower.as_str())
                    || lower == "legacy_envelope_ref")
            {
                return Ok(SqlVal::Null);
            }
        }

        Err(PgError::new(
            "42703",
            format!("column \"{}\" does not exist", sanitize_snippet(raw_ident)),
        ))
    }

    fn eval_binary_op(
        &mut self,
        left: &Expr,
        op: &BinaryOperator,
        right: &Expr,
        row: Option<&JsonValue>,
    ) -> Result<SqlVal, PgError> {
        // Short-circuit boolean operators so `1=0 AND pg_sleep(2)` and `1=0 AND 1/0=1` never fire.
        match op {
            BinaryOperator::And => {
                let lv = self.eval_expr(left, row)?.as_bool()?;
                if lv == Some(false) {
                    return Ok(SqlVal::Bool(false));
                }
                let rv = self.eval_expr(right, row)?.as_bool()?;
                return Ok(match (lv, rv) {
                    (Some(true), Some(true)) => SqlVal::Bool(true),
                    (_, Some(false)) => SqlVal::Bool(false),
                    _ => SqlVal::Null,
                });
            }
            BinaryOperator::Or => {
                let lv = self.eval_expr(left, row)?.as_bool()?;
                if lv == Some(true) {
                    return Ok(SqlVal::Bool(true));
                }
                let rv = self.eval_expr(right, row)?.as_bool()?;
                return Ok(match (lv, rv) {
                    (_, Some(true)) => SqlVal::Bool(true),
                    (Some(false), Some(false)) => SqlVal::Bool(false),
                    _ => SqlVal::Null,
                });
            }
            _ => {}
        }

        let lv = self.eval_expr(left, row)?;
        let rv = self.eval_expr(right, row)?;

        match op {
            BinaryOperator::StringConcat => match (lv.into_text(), rv.into_text()) {
                (Some(a), Some(b)) => {
                    check_text_len(a.len().saturating_add(b.len()))?;
                    SqlVal::text_bounded(format!("{a}{b}"))
                }
                _ => Ok(SqlVal::Null),
            },
            BinaryOperator::Eq => {
                Ok(compare_sql_vals(&lv, &rv)?.map_or(SqlVal::Null, |ord| SqlVal::Bool(ord == 0)))
            }
            BinaryOperator::NotEq => {
                Ok(compare_sql_vals(&lv, &rv)?.map_or(SqlVal::Null, |ord| SqlVal::Bool(ord != 0)))
            }
            BinaryOperator::Lt => {
                Ok(compare_sql_vals(&lv, &rv)?.map_or(SqlVal::Null, |ord| SqlVal::Bool(ord < 0)))
            }
            BinaryOperator::LtEq => {
                Ok(compare_sql_vals(&lv, &rv)?.map_or(SqlVal::Null, |ord| SqlVal::Bool(ord <= 0)))
            }
            BinaryOperator::Gt => {
                Ok(compare_sql_vals(&lv, &rv)?.map_or(SqlVal::Null, |ord| SqlVal::Bool(ord > 0)))
            }
            BinaryOperator::GtEq => {
                Ok(compare_sql_vals(&lv, &rv)?.map_or(SqlVal::Null, |ord| SqlVal::Bool(ord >= 0)))
            }
            BinaryOperator::Plus
            | BinaryOperator::Minus
            | BinaryOperator::Multiply
            | BinaryOperator::Divide
            | BinaryOperator::Modulo => eval_arithmetic(&lv, op, &rv),
            _ => Err(PgError::new(
                "42883",
                format!(
                    "operator does not exist: {}",
                    sanitize_snippet(&op.to_string())
                ),
            )),
        }
    }
    fn match_sql_like(
        &mut self,
        text: &str,
        pattern: &str,
        case_insensitive: bool,
    ) -> Result<bool, PgError> {
        let t: Vec<char> = if case_insensitive {
            text.to_lowercase().chars().collect()
        } else {
            text.chars().collect()
        };
        let p: Vec<char> = if case_insensitive {
            pattern.to_lowercase().chars().collect()
        } else {
            pattern.chars().collect()
        };
        let (mut ti, mut pi) = (0usize, 0usize);
        let (mut star_p, mut star_t) = (None, 0usize);
        let mut iters = 0usize;

        while ti < t.len() {
            iters += 1;
            if iters.is_multiple_of(LIKE_ITERS_PER_TICK) {
                self.tick()?;
            }
            if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == '%' {
                star_p = Some(pi);
                star_t = ti;
                pi += 1;
            } else if let Some(sp) = star_p {
                pi = sp + 1;
                star_t += 1;
                ti = star_t;
            } else {
                return Ok(false);
            }
        }
        while pi < p.len() && p[pi] == '%' {
            pi += 1;
        }
        Ok(pi == p.len())
    }
}

fn eval_unary_op(op: UnaryOperator, v: &SqlVal) -> Result<SqlVal, PgError> {
    match op {
        UnaryOperator::Not => Ok(match v.as_bool()? {
            Some(b) => SqlVal::Bool(!b),
            None => SqlVal::Null,
        }),
        UnaryOperator::Minus => match v {
            SqlVal::Null => Ok(SqlVal::Null),
            SqlVal::Int(i) => i
                .checked_neg()
                .map(SqlVal::Int)
                .ok_or_else(|| PgError::new("22003", "integer out of range")),
            SqlVal::Float(f) => Ok(SqlVal::Float(-f)),
            other => match other.as_i64()? {
                Some(i) => i
                    .checked_neg()
                    .map(SqlVal::Int)
                    .ok_or_else(|| PgError::new("22003", "integer out of range")),
                None => Ok(SqlVal::Null),
            },
        },
        UnaryOperator::Plus => Ok(v.clone()),
        _ => Err(PgError::new(
            "42883",
            format!("operator does not exist: {op}"),
        )),
    }
}

fn eval_ast_value(val: &AstValue) -> Result<SqlVal, PgError> {
    match val {
        AstValue::Null => Ok(SqlVal::Null),
        AstValue::Boolean(b) => Ok(SqlVal::Bool(*b)),
        AstValue::Number(s, _) => {
            if let Ok(i) = s.parse::<i64>() {
                Ok(SqlVal::Int(i))
            } else if let Ok(f) = s.parse::<f64>() {
                Ok(SqlVal::Float(f))
            } else {
                Err(PgError::new(
                    "22003",
                    format!("numeric value out of range: {}", sanitize_snippet(s)),
                ))
            }
        }
        AstValue::SingleQuotedString(s)
        | AstValue::DoubleQuotedString(s)
        | AstValue::EscapedStringLiteral(s)
        | AstValue::NationalStringLiteral(s)
        | AstValue::UnicodeStringLiteral(s) => SqlVal::text_bounded(s.clone()),
        AstValue::DollarQuotedString(dq) => SqlVal::text_bounded(dq.value.clone()),
        _ => Err(PgError::new("42601", "unsupported literal syntax")),
    }
}

fn eval_cast(v: SqlVal, data_type: &DataType) -> Result<SqlVal, PgError> {
    if matches!(v, SqlVal::Null) {
        return Ok(SqlVal::Null);
    }
    match data_type {
        DataType::Int(_)
        | DataType::Integer(_)
        | DataType::Int2(_)
        | DataType::Int4(_)
        | DataType::Int8(_)
        | DataType::SmallInt(_)
        | DataType::BigInt(_) => Ok(v.as_i64()?.map_or(SqlVal::Null, SqlVal::Int)),
        DataType::Float(_)
        | DataType::Float4
        | DataType::Float8
        | DataType::Double(_)
        | DataType::DoublePrecision
        | DataType::Real
        | DataType::Numeric(_)
        | DataType::Decimal(_) => Ok(v.as_f64()?.map_or(SqlVal::Null, SqlVal::Float)),
        DataType::Boolean | DataType::Bool => Ok(v.as_bool()?.map_or(SqlVal::Null, SqlVal::Bool)),
        DataType::Text
        | DataType::Varchar(_)
        | DataType::Char(_)
        | DataType::CharacterVarying(_)
        | DataType::String(_) => match v.into_text() {
            Some(s) => SqlVal::text_bounded(s),
            None => Ok(SqlVal::Null),
        },
        other => {
            let name = other.to_string().to_ascii_lowercase();
            if name.contains("int") {
                Ok(v.as_i64()?.map_or(SqlVal::Null, SqlVal::Int))
            } else if name.contains("bool") {
                Ok(v.as_bool()?.map_or(SqlVal::Null, SqlVal::Bool))
            } else {
                match v.into_text() {
                    Some(s) => SqlVal::text_bounded(s),
                    None => Ok(SqlVal::Null),
                }
            }
        }
    }
}

fn eval_arithmetic(lv: &SqlVal, op: &BinaryOperator, rv: &SqlVal) -> Result<SqlVal, PgError> {
    if matches!(lv, SqlVal::Null) || matches!(rv, SqlVal::Null) {
        return Ok(SqlVal::Null);
    }
    if matches!(lv, SqlVal::Float(_)) || matches!(rv, SqlVal::Float(_)) {
        let a = lv.as_f64()?.unwrap_or(0.0);
        let b = rv.as_f64()?.unwrap_or(0.0);
        let res = match op {
            BinaryOperator::Plus => a + b,
            BinaryOperator::Minus => a - b,
            BinaryOperator::Multiply => a * b,
            BinaryOperator::Divide => {
                if b == 0.0 {
                    return Err(PgError::new("22012", "division by zero"));
                }
                a / b
            }
            BinaryOperator::Modulo => {
                if b == 0.0 {
                    return Err(PgError::new("22012", "division by zero"));
                }
                a % b
            }
            _ => {
                return Err(PgError::new(
                    "42883",
                    format!("operator does not exist: {op}"),
                ));
            }
        };
        return Ok(SqlVal::Float(res));
    }

    let a = lv.as_i64()?.unwrap_or(0);
    let b = rv.as_i64()?.unwrap_or(0);
    let res = match op {
        BinaryOperator::Plus => a
            .checked_add(b)
            .ok_or_else(|| PgError::new("22003", "bigint out of range"))?,
        BinaryOperator::Minus => a
            .checked_sub(b)
            .ok_or_else(|| PgError::new("22003", "bigint out of range"))?,
        BinaryOperator::Multiply => a
            .checked_mul(b)
            .ok_or_else(|| PgError::new("22003", "bigint out of range"))?,
        BinaryOperator::Divide => {
            if b == 0 {
                return Err(PgError::new("22012", "division by zero"));
            }
            a.checked_div(b)
                .ok_or_else(|| PgError::new("22003", "bigint out of range"))?
        }
        BinaryOperator::Modulo => {
            if b == 0 {
                return Err(PgError::new("22012", "division by zero"));
            }
            a.checked_rem(b)
                .ok_or_else(|| PgError::new("22003", "bigint out of range"))?
        }
        _ => {
            return Err(PgError::new(
                "42883",
                format!("operator does not exist: {op}"),
            ));
        }
    };
    Ok(SqlVal::Int(res))
}

pub(super) fn compare_sql_vals(lhs: &SqlVal, rhs: &SqlVal) -> Result<Option<i8>, PgError> {
    match (lhs, rhs) {
        (SqlVal::Null, _) | (_, SqlVal::Null) => Ok(None),
        (SqlVal::Int(x), SqlVal::Int(y)) => Ok(Some(ord_to_i8(x.cmp(y)))),
        (SqlVal::Bool(x), SqlVal::Bool(y)) => Ok(Some(ord_to_i8(x.cmp(y)))),
        (SqlVal::Text(x), SqlVal::Text(y)) => Ok(Some(ord_to_i8(x.cmp(y)))),
        (SqlVal::Int(_) | SqlVal::Float(_), SqlVal::Int(_) | SqlVal::Float(_)) => {
            let x = lhs.as_f64()?.unwrap_or(0.0);
            let y = rhs.as_f64()?.unwrap_or(0.0);
            Ok(x.partial_cmp(&y).map(ord_to_i8))
        }
        (SqlVal::Int(_) | SqlVal::Float(_), SqlVal::Text(text)) => {
            let y = SqlVal::Text(text.clone()).as_f64()?.unwrap_or(0.0);
            let x = lhs.as_f64()?.unwrap_or(0.0);
            Ok(x.partial_cmp(&y).map(ord_to_i8))
        }
        (SqlVal::Text(text), SqlVal::Int(_) | SqlVal::Float(_)) => {
            let x = SqlVal::Text(text.clone()).as_f64()?.unwrap_or(0.0);
            let y = rhs.as_f64()?.unwrap_or(0.0);
            Ok(x.partial_cmp(&y).map(ord_to_i8))
        }
        _ => {
            let sa = lhs.clone().into_text().unwrap_or_default();
            let sb = rhs.clone().into_text().unwrap_or_default();
            Ok(Some(ord_to_i8(sa.cmp(&sb))))
        }
    }
}

const fn ord_to_i8(ord: std::cmp::Ordering) -> i8 {
    match ord {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

/// PostgreSQL 1-indexed `substring(text, start[, count])`.
pub(super) fn pg_substring(text: &str, start: i64, len: Option<i64>) -> Result<String, PgError> {
    if let Some(l) = len
        && l < 0
    {
        return Err(PgError::new(
            "22011",
            "negative substring length not allowed",
        ));
    }
    let chars: Vec<char> = text.chars().collect();
    let total = i64::try_from(chars.len()).unwrap_or(i64::MAX);
    let end = match len {
        Some(l) => start.saturating_add(l).min(total.saturating_add(1)),
        None => total.saturating_add(1),
    };
    let clamped_start = start.max(1);
    if clamped_start >= end || clamped_start > total {
        return Ok(String::new());
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let s_idx = (clamped_start - 1) as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let e_idx = (end - 1).min(total) as usize;
    Ok(chars[s_idx..e_idx].iter().collect())
}
