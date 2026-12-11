//! Bounded AST query execution (`SELECT`, `UNION`, `ORDER BY`, `LIMIT/OFFSET`, subqueries).

use serde_json::Value as JsonValue;
use sqlparser::ast::{
    Expr, FunctionArg, FunctionArgExpr, FunctionArguments, LimitClause, ObjectName, Query, Select,
    SelectItem, SetExpr, SetOperator, Statement, TableFactor, Value as AstValue,
};

use super::catalog::{
    is_synthetic_dataset_table, normalize_table_name, virtual_catalog_column_count,
    virtual_catalog_rows,
};
use super::{
    MAX_EVAL_STEPS, MAX_SLEEP_MS, MAX_SUBQUERY_ROWS, PgError, SqlEvalContext, SqlEvalOutcome,
    SqlVal, sanitize_snippet,
};

const MAX_SET_BRANCHES: usize = 32;

/// Stateful per-request AST evaluator with strict shared step budget and virtual catalog.
pub(super) struct EvalRunner<'a> {
    pub(super) ctx: &'a SqlEvalContext<'a>,
    active_rows: &'a [JsonValue],
    steps: &'a mut usize,
    pub(super) expr_depth: usize,
    pub(super) delay_ms: Option<u64>,
}

impl<'a> EvalRunner<'a> {
    pub(super) const fn new(
        ctx: &'a SqlEvalContext<'a>,
        active_rows: &'a [JsonValue],
        steps: &'a mut usize,
    ) -> Self {
        Self {
            ctx,
            active_rows,
            steps,
            expr_depth: 0,
            delay_ms: None,
        }
    }

    pub(super) fn tick(&mut self) -> Result<(), PgError> {
        *self.steps = self.steps.saturating_add(1);
        if *self.steps > MAX_EVAL_STEPS {
            return Err(PgError::new(
                "54000",
                "statement complexity limit exceeded in pg-audit-v2 evaluator",
            ));
        }
        Ok(())
    }

    pub(super) fn record_sleep(&mut self, seconds: f64) -> Result<(), PgError> {
        if !seconds.is_finite() {
            return Err(PgError::new("22003", "sleep interval out of range"));
        }
        if seconds > 0.0 {
            let clamped_secs = seconds.min(4.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ms = (clamped_secs * 1000.0).round() as u64;
            let current = self.delay_ms.unwrap_or(0);
            self.delay_ms = Some(current.max(ms).min(MAX_SLEEP_MS));
        }
        Ok(())
    }

    pub(super) fn reject_stacked_statement(&mut self, stmt: &Statement) -> Result<(), PgError> {
        self.tick()?;
        if matches!(stmt, Statement::Query(_)) {
            return Err(PgError::new(
                "42601",
                "cannot insert multiple commands into a prepared statement",
            ));
        }
        Err(Self::reject_non_query_statement(stmt))
    }

    pub(super) fn reject_non_query_statement(stmt: &Statement) -> PgError {
        let repr = stmt.to_string();
        let upper = repr.to_ascii_uppercase();
        if upper.starts_with("COPY") && upper.contains("PROGRAM") {
            return PgError::new(
                "42501",
                "must be superuser or have privileges of the pg_execute_server_program role to COPY to or from an external program",
            );
        }
        if upper.starts_with("COPY") {
            return PgError::new(
                "42501",
                "must be superuser or have privileges of the pg_read_server_files role to COPY from a file",
            );
        }
        if upper.starts_with("SET ") {
            return PgError::new(
                "42501",
                "permission denied to set session parameter in read-only audit pool",
            );
        }
        let verb = upper.split_whitespace().next().unwrap_or("STATEMENT");
        PgError::new(
            "25006",
            format!("cannot execute {verb} in a read-only transaction"),
        )
    }

    pub(super) fn eval_top_level_query(&mut self, query: &Query) -> SqlEvalOutcome {
        if query.with.is_some() {
            return SqlEvalOutcome::Error(PgError::new(
                "0A000",
                "WITH / CTE clauses are not enabled on pg-audit-v2 replica",
            ));
        }

        let order_exprs = query.order_by.as_ref().and_then(|order_by| {
            if let sqlparser::ast::OrderByKind::Expressions(exprs) = &order_by.kind {
                Some(exprs.as_slice())
            } else {
                None
            }
        });

        if let Some(exprs) = order_exprs {
            for ob in exprs {
                if let Expr::Value(v) = &ob.expr
                    && let AstValue::Number(num_str, _) = &v.value
                    && let Ok(pos) = num_str.parse::<usize>()
                    && (pos == 0 || pos > self.ctx.target_columns)
                {
                    return SqlEvalOutcome::Error(
                        PgError::new(
                            "42P10",
                            format!("ORDER BY position {pos} is not in select list"),
                        )
                        .with_delay(self.delay_ms),
                    );
                }
            }
        }

        match query.body.as_ref() {
            SetExpr::Select(select) => match self.eval_primary_select(select) {
                Ok(mut rows) => {
                    if let Some(exprs) = order_exprs {
                        let sample_row = rows.first().or_else(|| self.active_rows.first());
                        for ob in exprs {
                            let is_pos_int = matches!(
                                &ob.expr,
                                Expr::Value(v) if matches!(&v.value, AstValue::Number(s, _) if s.parse::<usize>().is_ok())
                            );
                            if !is_pos_int && let Err(err) = self.eval_expr(&ob.expr, sample_row) {
                                return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
                            }
                        }
                    }
                    if let Err(err) = self.apply_limit_offset(query, &mut rows) {
                        return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
                    }
                    SqlEvalOutcome::Rows {
                        rows,
                        timing_delay_ms: self.delay_ms,
                    }
                }
                Err(err) => SqlEvalOutcome::Error(err.with_delay(self.delay_ms)),
            },
            SetExpr::SetOperation { .. } => {
                let outcome = self.eval_set_operation(query.body.as_ref());
                if matches!(outcome, SqlEvalOutcome::UnionRlsFiltered { .. }) {
                    if let Some(exprs) = order_exprs {
                        let sample_row = self.active_rows.first();
                        for ob in exprs {
                            let is_pos_int = matches!(
                                &ob.expr,
                                Expr::Value(v) if matches!(&v.value, AstValue::Number(s, _) if s.parse::<usize>().is_ok())
                            );
                            if !is_pos_int && let Err(err) = self.eval_expr(&ob.expr, sample_row) {
                                return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
                            }
                        }
                    }
                    let mut dummy_rows = Vec::new();
                    if let Err(err) = self.apply_limit_offset(query, &mut dummy_rows) {
                        return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
                    }
                    if let SqlEvalOutcome::UnionRlsFiltered { rows_scanned, .. } = outcome {
                        return SqlEvalOutcome::UnionRlsFiltered {
                            rows_scanned,
                            timing_delay_ms: self.delay_ms,
                        };
                    }
                }
                outcome
            }
            SetExpr::Query(inner) => self.eval_top_level_query(inner),
            _ => SqlEvalOutcome::Error(
                PgError::new("0A000", "unsupported query set expression").with_delay(self.delay_ms),
            ),
        }
    }

    fn apply_limit_offset(
        &mut self,
        query: &Query,
        rows: &mut Vec<JsonValue>,
    ) -> Result<(), PgError> {
        let Some(limit_clause) = &query.limit_clause else {
            return Ok(());
        };
        let (limit_expr, offset_expr) = match limit_clause {
            LimitClause::LimitOffset { limit, offset, .. } => {
                (limit.as_ref(), offset.as_ref().map(|o| &o.value))
            }
            LimitClause::OffsetCommaLimit { offset, limit } => (Some(limit), Some(offset)),
        };

        if let Some(off_e) = offset_expr {
            let off_val = self.eval_expr(off_e, None)?;
            if let Some(off_i) = off_val.as_i64()? {
                if off_i < 0 {
                    return Err(PgError::new("2201X", "OFFSET must not be negative"));
                }
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let drop_n = (off_i as usize).min(rows.len());
                rows.drain(..drop_n);
            }
        }
        if let Some(lim_e) = limit_expr {
            let lim_val = self.eval_expr(lim_e, None)?;
            if let Some(lim_i) = lim_val.as_i64()? {
                if lim_i < 0 {
                    return Err(PgError::new("2201W", "LIMIT must not be negative"));
                }
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                rows.truncate(lim_i as usize);
            }
        }
        Ok(())
    }

    fn eval_primary_select(&mut self, select: &Select) -> Result<Vec<JsonValue>, PgError> {
        self.tick()?;
        let table_rows = self.resolve_from_rows(select)?;
        let Some(selection) = &select.selection else {
            return Ok(table_rows);
        };

        let mut kept = Vec::new();
        for row in &table_rows {
            let val = self.eval_expr(selection, Some(row))?;
            if val.as_bool()? == Some(true) {
                kept.push(row.clone());
            }
        }
        Ok(kept)
    }

    fn eval_set_operation(&mut self, expr: &SetExpr) -> SqlEvalOutcome {
        let mut branches = Vec::new();
        if let Err(err) = collect_set_branches(expr, &mut branches) {
            return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
        }
        if branches.is_empty() {
            return SqlEvalOutcome::Error(PgError::new("42601", "empty set operation"));
        }

        let target = self.ctx.target_columns;
        let mut total_rows_scanned = 0usize;

        for (idx, branch) in branches.iter().enumerate() {
            if let Err(err) = self.tick() {
                return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
            }
            let branch_rows = match self.resolve_from_rows(branch) {
                Ok(r) => r,
                Err(err) => return SqlEvalOutcome::Error(err.with_delay(self.delay_ms)),
            };

            let col_count = match self.count_select_projections(branch) {
                Ok(c) => c,
                Err(err) => return SqlEvalOutcome::Error(err.with_delay(self.delay_ms)),
            };

            if col_count != target {
                return SqlEvalOutcome::Error(
                    PgError::new(
                        "42601",
                        "each UNION query must have the same number of columns",
                    )
                    .with_detail(format!(
                        "expected {target} columns, received {col_count} in UNION branch {}",
                        idx + 1
                    ))
                    .with_delay(self.delay_ms),
                );
            }

            let eval_targets: Vec<Option<&JsonValue>> = if branch.from.is_empty() {
                vec![None]
            } else {
                branch_rows.iter().take(4).map(Some).collect()
            };

            for maybe_row in eval_targets {
                let row_passes = if let Some(where_expr) = &branch.selection {
                    match self.eval_expr(where_expr, maybe_row) {
                        Ok(v) => match v.as_bool() {
                            Ok(Some(true)) => true,
                            Ok(_) => false,
                            Err(err) => {
                                return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
                            }
                        },
                        Err(err) => return SqlEvalOutcome::Error(err.with_delay(self.delay_ms)),
                    }
                } else {
                    true
                };

                if !row_passes {
                    continue;
                }
                total_rows_scanned += 1;

                if idx > 0 {
                    for item in &branch.projection {
                        match item {
                            SelectItem::UnnamedExpr(e)
                            | SelectItem::ExprWithAlias { expr: e, .. }
                            | SelectItem::ExprWithAliases { expr: e, .. } => {
                                if let Err(err) = self.eval_expr(e, maybe_row) {
                                    return SqlEvalOutcome::Error(err.with_delay(self.delay_ms));
                                }
                            }
                            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => {}
                        }
                    }
                }
            }
        }

        SqlEvalOutcome::UnionRlsFiltered {
            rows_scanned: total_rows_scanned.max(1),
            timing_delay_ms: self.delay_ms,
        }
    }

    fn count_select_projections(&mut self, select: &Select) -> Result<usize, PgError> {
        let mut count = 0usize;
        let mut cached_table_cols: Option<usize> = None;
        for item in &select.projection {
            self.tick()?;
            match item {
                SelectItem::UnnamedExpr(_)
                | SelectItem::ExprWithAlias { .. }
                | SelectItem::ExprWithAliases { .. } => {
                    count += 1;
                }
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => {
                    if select.from.is_empty() {
                        return Err(PgError::new(
                            "42601",
                            "SELECT * with no tables specified is not valid",
                        ));
                    }
                    let cols = if let Some(c) = cached_table_cols {
                        c
                    } else {
                        let table_name = extract_primary_table_name(select)?;
                        let c = self.table_column_count(&table_name)?;
                        cached_table_cols = Some(c);
                        c
                    };
                    count = count.saturating_add(cols);
                }
            }
        }
        Ok(count)
    }

    fn table_column_count(&self, table_name: &str) -> Result<usize, PgError> {
        let norm = normalize_table_name(table_name);
        if norm == self.ctx.active_table || is_synthetic_dataset_table(&norm) {
            Ok(self.ctx.target_columns)
        } else if let Some(cols) = virtual_catalog_column_count(&norm) {
            Ok(cols)
        } else {
            Err(PgError::new(
                "42P01",
                format!(
                    "relation \"{}\" does not exist",
                    sanitize_snippet(table_name)
                ),
            ))
        }
    }

    fn resolve_from_rows(&self, select: &Select) -> Result<Vec<JsonValue>, PgError> {
        if select.from.is_empty() {
            return Ok(vec![JsonValue::Object(serde_json::Map::new())]);
        }
        if select.from.len() > 1 || !select.from[0].joins.is_empty() {
            return Err(PgError::new(
                "0A000",
                "cross-relation joins are restricted by pg-audit-v2 read-only policy",
            ));
        }

        let table_name = extract_primary_table_name(select)?;
        let norm = normalize_table_name(&table_name);
        if norm == self.ctx.active_table || is_synthetic_dataset_table(&norm) {
            Ok(self.active_rows.to_vec())
        } else if let Some(rows) = virtual_catalog_rows(
            self.ctx.keys,
            self.ctx.slug,
            self.ctx.target_columns,
            self.ctx.now_min,
            &norm,
        ) {
            Ok(rows)
        } else {
            Err(PgError::new(
                "42P01",
                format!(
                    "relation \"{}\" does not exist",
                    sanitize_snippet(&table_name)
                ),
            ))
        }
    }

    pub(super) fn eval_subquery_column(&mut self, subq: &Query) -> Result<Vec<SqlVal>, PgError> {
        self.tick()?;
        let SetExpr::Select(select) = subq.body.as_ref() else {
            return Err(PgError::new(
                "0A000",
                "only SELECT subqueries are supported in pg-audit-v2",
            ));
        };
        if select.projection.len() != 1 {
            return Err(PgError::new(
                "42601",
                "subquery must return only one column",
            ));
        }

        let mut rows = self.eval_primary_select(select)?;

        let item = &select.projection[0];
        let (SelectItem::UnnamedExpr(expr)
        | SelectItem::ExprWithAlias { expr, .. }
        | SelectItem::ExprWithAliases { expr, .. }) = item
        else {
            return Err(PgError::new(
                "42601",
                "subquery must return only one column",
            ));
        };

        if let Expr::Function(f) = expr
            && object_name_lower(&f.name).eq_ignore_ascii_case("count")
        {
            let count_val = self.eval_subquery_count(&f.args, &rows)?;
            let mut single = vec![JsonValue::from(count_val)];
            self.apply_limit_offset(subq, &mut single)?;
            return Ok(single.into_iter().map(|v| SqlVal::from_json(&v)).collect());
        }

        self.apply_limit_offset(subq, &mut rows)?;
        rows.truncate(MAX_SUBQUERY_ROWS);

        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(self.eval_expr(expr, Some(r))?);
        }
        Ok(out)
    }

    fn eval_subquery_count(
        &mut self,
        args: &FunctionArguments,
        rows: &[JsonValue],
    ) -> Result<i64, PgError> {
        match args {
            FunctionArguments::List(list) if list.args.len() == 1 => match &list.args[0] {
                FunctionArg::Unnamed(FunctionArgExpr::Wildcard) =>
                {
                    #[allow(clippy::cast_possible_wrap)]
                    Ok(rows.len() as i64)
                }
                FunctionArg::Unnamed(FunctionArgExpr::Expr(arg_expr))
                | FunctionArg::Named {
                    arg: FunctionArgExpr::Expr(arg_expr),
                    ..
                } => {
                    let mut non_null = 0i64;
                    for r in rows {
                        let v = self.eval_expr(arg_expr, Some(r))?;
                        if !matches!(v, SqlVal::Null) {
                            non_null = non_null.saturating_add(1);
                        }
                    }
                    Ok(non_null)
                }
                _ => Err(PgError::new(
                    "42601",
                    "unsupported argument form in function count()",
                )),
            },
            _ => Err(PgError::new(
                "42883",
                "function count() requires 1 argument",
            )),
        }
    }
}

fn collect_set_branches<'a>(expr: &'a SetExpr, out: &mut Vec<&'a Select>) -> Result<(), PgError> {
    let mut stack: Vec<&'a SetExpr> = vec![expr];
    while let Some(cur) = stack.pop() {
        match cur {
            SetExpr::Select(s) => {
                if out.len() >= MAX_SET_BRANCHES {
                    return Err(PgError::new("54001", "stack depth limit exceeded"));
                }
                out.push(s);
            }
            SetExpr::Query(q) => {
                if stack.len() >= MAX_SET_BRANCHES * 2 {
                    return Err(PgError::new("54001", "stack depth limit exceeded"));
                }
                stack.push(q.body.as_ref());
            }
            SetExpr::SetOperation {
                left, op, right, ..
            } => {
                if !matches!(
                    op,
                    SetOperator::Union | SetOperator::Intersect | SetOperator::Except
                ) {
                    return Err(PgError::new("0A000", "unsupported set operator"));
                }
                if stack.len() >= MAX_SET_BRANCHES * 2 {
                    return Err(PgError::new("54001", "stack depth limit exceeded"));
                }
                stack.push(right);
                stack.push(left);
            }
            _ => return Err(PgError::new("0A000", "unsupported set operation branch")),
        }
    }
    Ok(())
}

fn extract_primary_table_name(select: &Select) -> Result<String, PgError> {
    let Some(first) = select.from.first() else {
        return Err(PgError::new("42601", "missing FROM-clause entry"));
    };
    match &first.relation {
        TableFactor::Table { name, .. } => Ok(object_name_lower(name)),
        _ => Err(PgError::new(
            "0A000",
            "derived table factors are not supported in pg-audit-v2",
        )),
    }
}

pub(super) fn object_name_lower(name: &ObjectName) -> String {
    name.0
        .iter()
        .map(|p| p.to_string().trim_matches('"').to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".")
}
