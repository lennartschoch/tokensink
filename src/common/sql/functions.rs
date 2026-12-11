//! Built-in PostgreSQL function evaluation for [`EvalRunner`].

use base64::Engine;
use serde_json::Value as JsonValue;
use sqlparser::ast::{Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments};

use super::expr::{compare_sql_vals, pg_substring};
use super::runner::{EvalRunner, object_name_lower};
use super::{
    MAX_SQL_TEXT_BYTES, PG_VERSION_BANNER, PgError, SqlVal, check_text_len, sanitize_snippet,
};
use crate::common::fake_data::UtcCalendar;

impl EvalRunner<'_> {
    #[allow(clippy::too_many_lines)]
    pub(super) fn eval_function(
        &mut self,
        func: &Function,
        row: Option<&JsonValue>,
    ) -> Result<SqlVal, PgError> {
        let name = object_name_lower(&func.name);
        let short_name = name.rsplit('.').next().unwrap_or(&name);

        let arg_exprs = extract_function_args(&func.args, short_name)?;
        if arg_exprs.is_none() {
            // `count(*)` wildcard shorthand.
            return Ok(SqlVal::Int(1));
        }
        let arg_exprs = arg_exprs.unwrap_or_default();

        // Privileged / dangerous Postgres functions -> authentic 42501 permission denied.
        if is_privileged_pg_function(short_name) {
            return Err(PgError::new(
                "42501",
                format!("permission denied for function {short_name}"),
            ));
        }

        // COALESCE short-circuits lazily just like PostgreSQL.
        if short_name == "coalesce" {
            for e in arg_exprs {
                let v = self.eval_expr(e, row)?;
                if !matches!(v, SqlVal::Null) {
                    return Ok(v);
                }
            }
            return Ok(SqlVal::Null);
        }

        let mut args = Vec::with_capacity(arg_exprs.len());
        for e in arg_exprs {
            args.push(self.eval_expr(e, row)?);
        }

        match short_name {
            "version" => Ok(SqlVal::Text(PG_VERSION_BANNER.to_owned())),
            "current_database" | "current_catalog" => {
                Ok(SqlVal::Text(format!("{}_billing_prod", self.ctx.slug)))
            }
            "current_schema" => Ok(SqlVal::Text("public".to_owned())),
            "current_user" | "session_user" | "user" => {
                Ok(SqlVal::Text(format!("svc_{}_ro", self.ctx.slug)))
            }
            "current_date" => Ok(SqlVal::Text(
                UtcCalendar::from_epoch_minutes(self.ctx.now_min).iso_date(),
            )),
            "current_timestamp" => Ok(SqlVal::Text(
                UtcCalendar::from_epoch_minutes(self.ctx.now_min).pg_timestamp(),
            )),
            "inet_server_addr" => {
                let d = self
                    .ctx
                    .keys
                    .mirage_hmac(b"pg-server-addr", self.ctx.slug.as_bytes());
                Ok(SqlVal::Text(format!(
                    "10.{}.{}.{}/32",
                    16 + (d[0] % 64),
                    1 + (d[1] % 250),
                    2 + (d[2] % 250)
                )))
            }
            "inet_server_port" => Ok(SqlVal::Int(5432)),
            "pg_backend_pid" => {
                let d = self
                    .ctx
                    .keys
                    .mirage_hmac(b"pg-pid", self.ctx.slug.as_bytes());
                let pid = 10_000 + (i64::from(u16::from_be_bytes([d[0], d[1]])) % 20_000);
                Ok(SqlVal::Int(pid))
            }
            "now" => {
                let cal = UtcCalendar::from_epoch_minutes(self.ctx.now_min);
                Ok(SqlVal::Text(format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:08.419201+00",
                    cal.year, cal.month, cal.day, cal.hour, cal.minute
                )))
            }
            "pg_sleep" => {
                let [val] = args.as_slice() else {
                    return Err(PgError::new(
                        "42883",
                        "function pg_sleep() takes exactly 1 double precision argument",
                    ));
                };
                if let Some(secs) = val.as_f64()? {
                    self.record_sleep(secs)?;
                }
                Ok(SqlVal::Null)
            }
            "current_setting" => eval_current_setting(&args),
            "ascii" => {
                let [val] = args.as_slice() else {
                    return Err(PgError::new(
                        "42883",
                        "function ascii() requires 1 argument",
                    ));
                };
                let Some(s) = val.clone().into_text() else {
                    return Ok(SqlVal::Null);
                };
                let code = s.chars().next().map_or(0, |c| i64::from(u32::from(c)));
                Ok(SqlVal::Int(code))
            }
            "chr" => {
                let [val] = args.as_slice() else {
                    return Err(PgError::new("42883", "function chr() requires 1 argument"));
                };
                let Some(n) = val.as_i64()? else {
                    return Ok(SqlVal::Null);
                };
                let ch = u32::try_from(n)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or_else(|| {
                        PgError::new("22021", "requested character too large for encoding")
                    })?;
                Ok(SqlVal::Text(ch.to_string()))
            }
            "substring" | "substr" => {
                if args.len() < 2 || args.len() > 3 {
                    return Err(PgError::new(
                        "42883",
                        format!("function {short_name}() requires 2 or 3 arguments"),
                    ));
                }
                let Some(text) = args[0].clone().into_text() else {
                    return Ok(SqlVal::Null);
                };
                let Some(start) = args[1].as_i64()? else {
                    return Ok(SqlVal::Null);
                };
                let len = if args.len() == 3 {
                    args[2].as_i64()?
                } else {
                    None
                };
                SqlVal::text_bounded(pg_substring(&text, start, len)?)
            }
            "left" => eval_left_right(&args, true),
            "right" => eval_left_right(&args, false),
            "length" | "char_length" | "character_length" | "octet_length" => {
                let [val] = args.as_slice() else {
                    return Err(PgError::new(
                        "42883",
                        format!("function {short_name}() requires 1 argument"),
                    ));
                };
                let Some(s) = val.clone().into_text() else {
                    return Ok(SqlVal::Null);
                };
                let len = if short_name == "octet_length" {
                    s.len()
                } else {
                    s.chars().count()
                };
                #[allow(clippy::cast_possible_wrap)]
                Ok(SqlVal::Int(len as i64))
            }
            "lower" => match args.first().and_then(|v| v.clone().into_text()) {
                Some(s) => SqlVal::text_bounded(s.to_lowercase()),
                None => Ok(SqlVal::Null),
            },
            "upper" => match args.first().and_then(|v| v.clone().into_text()) {
                Some(s) => SqlVal::text_bounded(s.to_uppercase()),
                None => Ok(SqlVal::Null),
            },
            "concat" => eval_concat(args),
            "concat_ws" => eval_concat_ws(args),
            "replace" => self.eval_replace(&args),
            "split_part" => eval_split_part(&args),
            "nullif" => {
                let [a, b] = args.as_slice() else {
                    return Err(PgError::new(
                        "42883",
                        "function nullif() requires 2 arguments",
                    ));
                };
                if compare_sql_vals(a, b)? == Some(0) {
                    Ok(SqlVal::Null)
                } else {
                    Ok(a.clone())
                }
            }
            "abs" => {
                let [v] = args.as_slice() else {
                    return Err(PgError::new("42883", "function abs() requires 1 argument"));
                };
                match v {
                    SqlVal::Null => Ok(SqlVal::Null),
                    SqlVal::Int(i) => Ok(SqlVal::Int(i.saturating_abs())),
                    SqlVal::Float(f) => Ok(SqlVal::Float(f.abs())),
                    other => Ok(SqlVal::Int(other.as_i64()?.unwrap_or(0).saturating_abs())),
                }
            }
            "encode" => eval_encode(&args),
            "md5" => {
                let [val] = args.as_slice() else {
                    return Err(PgError::new("42883", "function md5() requires 1 argument"));
                };
                let Some(s) = val.clone().into_text() else {
                    return Ok(SqlVal::Null);
                };
                Ok(SqlVal::Text(hex::encode(md5_digest(s.as_bytes()))))
            }
            "count" => Ok(SqlVal::Int(1)),
            _ => Err(PgError::new(
                "42883",
                format!("function {}() does not exist", sanitize_snippet(&name)),
            )),
        }
    }
}

fn is_privileged_pg_function(short_name: &str) -> bool {
    matches!(
        short_name,
        "pg_read_file"
            | "pg_read_binary_file"
            | "pg_ls_dir"
            | "pg_stat_file"
            | "pg_execute_server_program"
            | "lo_import"
            | "lo_export"
            | "lo_get"
            | "set_config"
            | "pg_terminate_backend"
            | "pg_cancel_backend"
            | "dblink"
            | "dblink_exec"
            | "query_to_xml"
    )
}

fn extract_function_args<'a>(
    args: &'a FunctionArguments,
    short_name: &str,
) -> Result<Option<Vec<&'a Expr>>, PgError> {
    match args {
        FunctionArguments::None => Ok(Some(Vec::new())),
        FunctionArguments::Subquery(_) => Err(PgError::new(
            "42601",
            "unexpected subquery in function arguments",
        )),
        FunctionArguments::List(list) => {
            let mut out = Vec::with_capacity(list.args.len());
            for a in &list.args {
                match a {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(e))
                    | FunctionArg::Named {
                        arg: FunctionArgExpr::Expr(e),
                        ..
                    } => out.push(e),
                    FunctionArg::Unnamed(FunctionArgExpr::Wildcard) => {
                        if short_name == "count" {
                            return Ok(None);
                        }
                        return Err(PgError::new(
                            "42601",
                            format!(
                                "wildcard '*' not allowed in function {}()",
                                sanitize_snippet(short_name)
                            ),
                        ));
                    }
                    _ => {
                        return Err(PgError::new(
                            "42601",
                            format!(
                                "unsupported argument form in function {}()",
                                sanitize_snippet(short_name)
                            ),
                        ));
                    }
                }
            }
            Ok(Some(out))
        }
    }
}

fn eval_concat(args: Vec<SqlVal>) -> Result<SqlVal, PgError> {
    let mut out = String::new();
    for a in args {
        if let Some(s) = a.into_text() {
            check_text_len(out.len().saturating_add(s.len()))?;
            out.push_str(&s);
        }
    }
    Ok(SqlVal::Text(out))
}

fn eval_concat_ws(args: Vec<SqlVal>) -> Result<SqlVal, PgError> {
    let Some(sep) = args.first().and_then(|v| v.clone().into_text()) else {
        return Ok(SqlVal::Null);
    };
    let mut out = String::new();
    let mut first = true;
    for a in args.into_iter().skip(1) {
        if let Some(s) = a.into_text() {
            let add_len = if first {
                s.len()
            } else {
                sep.len().saturating_add(s.len())
            };
            check_text_len(out.len().saturating_add(add_len))?;
            if !first {
                out.push_str(&sep);
            }
            out.push_str(&s);
            first = false;
        }
    }
    Ok(SqlVal::Text(out))
}

impl EvalRunner<'_> {
    fn eval_replace(&mut self, args: &[SqlVal]) -> Result<SqlVal, PgError> {
        let [s_v, from_v, to_v] = args else {
            return Err(PgError::new(
                "42883",
                "function replace() requires 3 arguments",
            ));
        };
        let (Some(s), Some(from), Some(to)) = (
            s_v.clone().into_text(),
            from_v.clone().into_text(),
            to_v.clone().into_text(),
        ) else {
            return Ok(SqlVal::Null);
        };
        self.bounded_replace(&s, &from, &to).map(SqlVal::Text)
    }

    /// Replaces occurrences of `from` with `to` using PostgreSQL semantics (empty `from` returns
    /// `s` unchanged) while strictly enforcing `MAX_SQL_TEXT_BYTES` and charging `tick()`.
    fn bounded_replace(&mut self, s: &str, from: &str, to: &str) -> Result<String, PgError> {
        if from.is_empty() {
            return Ok(s.to_owned());
        }

        let mut out = String::with_capacity(s.len().min(MAX_SQL_TEXT_BYTES));
        let mut rest = s;
        let mut matches = 0usize;
        while let Some(pos) = rest.find(from) {
            matches += 1;
            if matches.is_multiple_of(64) {
                self.tick()?;
            }
            check_text_len(out.len().saturating_add(pos).saturating_add(to.len()))?;
            out.push_str(&rest[..pos]);
            out.push_str(to);
            rest = &rest[pos + from.len()..];
        }
        check_text_len(out.len().saturating_add(rest.len()))?;
        out.push_str(rest);
        Ok(out)
    }
}

fn eval_split_part(args: &[SqlVal]) -> Result<SqlVal, PgError> {
    let [s_v, d_v, idx_v] = args else {
        return Err(PgError::new(
            "42883",
            "function split_part() requires 3 arguments",
        ));
    };
    match (
        s_v.clone().into_text(),
        d_v.clone().into_text(),
        idx_v.as_i64()?,
    ) {
        (Some(s), Some(d), Some(idx)) => {
            if idx <= 0 {
                return Err(PgError::new(
                    "22023",
                    "field position must be greater than zero",
                ));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let part = s.split(&d).nth((idx - 1) as usize).unwrap_or("");
            SqlVal::text_bounded(part.to_owned())
        }
        _ => Ok(SqlVal::Null),
    }
}

fn eval_encode(args: &[SqlVal]) -> Result<SqlVal, PgError> {
    let [data_v, fmt_v] = args else {
        return Err(PgError::new(
            "42883",
            "function encode() requires 2 arguments",
        ));
    };
    match (data_v.clone().into_text(), fmt_v.clone().into_text()) {
        (Some(data), Some(fmt)) => match fmt.to_ascii_lowercase().as_str() {
            "hex" => {
                check_text_len(data.len().saturating_mul(2))?;
                Ok(SqlVal::Text(hex::encode(data.as_bytes())))
            }
            "base64" => {
                check_text_len(data.len().div_ceil(3).saturating_mul(4))?;
                Ok(SqlVal::Text(
                    base64::engine::general_purpose::STANDARD.encode(data.as_bytes()),
                ))
            }
            _ => Err(PgError::new(
                "22023",
                format!("unrecognized encoding: \"{}\"", sanitize_snippet(&fmt)),
            )),
        },
        _ => Ok(SqlVal::Null),
    }
}

fn eval_current_setting(args: &[SqlVal]) -> Result<SqlVal, PgError> {
    let Some(param) = args.first().and_then(|v| v.clone().into_text()) else {
        return Err(PgError::new(
            "42883",
            "function current_setting() requires a parameter name",
        ));
    };
    match param.to_ascii_lowercase().as_str() {
        "server_version" => Ok(SqlVal::Text("16.4 (Debian 16.4-1.pgdg120+1)".to_owned())),
        "server_version_num" => Ok(SqlVal::Text("160004".to_owned())),
        "is_superuser" => Ok(SqlVal::Text("off".to_owned())),
        "transaction_read_only" => Ok(SqlVal::Text("on".to_owned())),
        "data_directory" => Err(PgError::new(
            "42501",
            "must be superuser or a member of pg_read_all_settings to examine \"data_directory\"",
        )),
        _ => Err(PgError::new(
            "42704",
            format!(
                "unrecognized configuration parameter \"{}\"",
                sanitize_snippet(&param)
            ),
        )),
    }
}

fn eval_left_right(args: &[SqlVal], is_left: bool) -> Result<SqlVal, PgError> {
    let fn_name = if is_left { "left" } else { "right" };
    let [s_val, n_val] = args else {
        return Err(PgError::new(
            "42883",
            format!("function {fn_name}() requires 2 arguments"),
        ));
    };
    let (Some(s), Some(n)) = (s_val.clone().into_text(), n_val.as_i64()?) else {
        return Ok(SqlVal::Null);
    };
    let chars: Vec<char> = s.chars().collect();
    let out: String = if is_left {
        let take_n = if n >= 0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            (n as usize).min(chars.len())
        } else {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            chars.len().saturating_sub(n.unsigned_abs() as usize)
        };
        chars[..take_n].iter().collect()
    } else {
        let start = if n >= 0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            chars.len().saturating_sub(n as usize)
        } else {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            (n.unsigned_abs() as usize).min(chars.len())
        };
        chars[start..].iter().collect()
    };
    SqlVal::text_bounded(out)
}

/// Pure-Rust RFC 1321 MD5 implementation (used strictly for authentic PostgreSQL `md5()` probes,
/// never for security/cryptography).
#[allow(clippy::many_single_char_names, clippy::unreadable_literal)]
fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(
            hex::encode(md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hex::encode(md5_digest(b"1")),
            "c4ca4238a0b923820dcc509a6f75849b"
        );
        assert_eq!(
            hex::encode(md5_digest(b"test")),
            "098f6bcd4621d373cade4e832627b4f6"
        );
        assert_eq!(
            hex::encode(md5_digest(b"12345")),
            "827ccb0eea8a706c4c34a16891f84e7b"
        );
    }
}
