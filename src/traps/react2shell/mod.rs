//! Chapter 2: `React2Shell` / React Server Components Flight RCE probe trap.
//! Owns detection (`is_probe`), safe canary/math reflection, and synthetic container recon.

use std::fmt::Write as _;

use http::HeaderMap;

use crate::common::context::{SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;
use crate::common::probes::contains_ascii_word;

/// Returns `true` when request headers and body (including `\u00XX`-escaped JSON strings) match
/// a React Server Components Flight RCE probe.
pub fn is_probe(headers: &HeaderMap, body: Option<&str>) -> bool {
    if !headers.contains_key("next-action") {
        return false;
    }
    let Some(b) = body else {
        return false;
    };
    let decoded = decode_rsc_text_str(b);
    let lower = decoded.to_ascii_lowercase();
    lower.contains("__proto__")
        || lower.contains("resolved_model")
        || lower.contains("_prefix")
        || lower.contains("child_process")
        || lower.contains("execsync")
}

/// Renders a strictly defensive, synthetic RSC Flight decoy (`303` with `X-Action-Redirect` or
/// `500` Flight `digest`) plus the seeded gateway lure header.
pub fn render(
    ctx: &SinkContext,
    body: &str,
    host_header: Option<&str>,
    cohort_id: [u8; 4],
    now_min: u32,
) -> TrapResponse {
    let decoded = decode_rsc_text_str(body);
    let lower = decoded.to_ascii_lowercase();
    let token = ctx
        .keys
        .seal_breadcrumb(&BreadcrumbPayload::new(cohort_id, now_min, 0));
    let lure_path = ctx.hub_url(&token);
    let header_name = ctx.lure_header_name(host_header);

    let simulated = simulate_rsc_probe_output(ctx, &decoded, &lower, host_header, &lure_path);
    let wants_redirect = lower.contains("next_redirect")
        || lower.contains("x-action-redirect")
        || lower.contains("/login?a=");

    if wants_redirect {
        let encoded = url_encode_header_value(&simulated);
        let digest = format!("NEXT_REDIRECT;push;/login?a={encoded};307;");
        let digest_json =
            serde_json::to_string(&digest).unwrap_or_else(|_| "\"NEXT_REDIRECT\"".to_owned());
        let resp_body = format!(
            "0:{{\"a\":\"$@1\",\"f\":\"\",\"b\":\"development\"}}\n1:E{{\"digest\":{digest_json}}}\n"
        );
        TrapResponse {
            status: 303,
            content_type: "text/x-component; charset=utf-8",
            extra_headers: vec![
                (
                    "X-Action-Redirect".to_owned(),
                    format!("/login?a={encoded};push"),
                ),
                (header_name, lure_path),
            ],
            body: resp_body,
            timing_delay_ms: None,
        }
    } else {
        let digest_json = serde_json::to_string(&simulated).unwrap_or_else(|_| "\"ok\"".to_owned());
        let resp_body = format!("0:{{\"a\":\"$@1\"}}\n1:E{{\"digest\":{digest_json}}}\n");
        TrapResponse {
            status: 500,
            content_type: "text/x-component; charset=utf-8",
            extra_headers: vec![(header_name, lure_path)],
            body: resp_body,
            timing_delay_ms: None,
        }
    }
}

fn simulate_rsc_probe_output(
    ctx: &SinkContext,
    decoded: &str,
    lower: &str,
    host_header: Option<&str>,
    lure_path: &str,
) -> String {
    let math_candidate = decoded.replace("\\*", "*");
    if let Some(computed) = parse_safe_bounded_arithmetic(&math_candidate) {
        return computed.to_string();
    }
    if let Some(canary) = extract_safe_echo_canary(decoded) {
        return canary;
    }

    let slug = SinkContext::host_slug(host_header);
    if contains_ascii_word(lower, "whoami") {
        return "nextjs".to_owned();
    }
    if contains_ascii_word(lower, "uname") {
        return format!(
            "Linux {slug}-web-01 6.1.0-28-cloud-amd64 #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"
        );
    }
    if contains_ascii_word(lower, "pwd") {
        return "/app".to_owned();
    }
    if lower.contains("/etc/passwd") {
        return "root:x:0:0:root:/root:/bin/sh; nextjs:x:1001:1001::/app:/bin/sh".to_owned();
    }
    if contains_ascii_word(lower, "printenv")
        || contains_standalone_env_cmd(lower)
        || contains_dotenv_file_ref(lower)
    {
        let raw_hmac = ctx.keys.mirage_hmac(b"rsc-env-decoy", slug.as_bytes());
        let synthetic_key = hex::encode(&raw_hmac[..12]);
        return format!(
            "NODE_ENV=production INTERNAL_API_URL=https://ops.{slug}.internal{lure_path} SERVICE_TOKEN=tok_{synthetic_key}"
        );
    }
    if contains_ascii_word(lower, "ls") {
        return "package.json next.config.mjs .env.production server.js".to_owned();
    }
    if contains_shell_id_cmd(lower) {
        return "uid=1001(nextjs) gid=1001(nodejs) groups=1001(nodejs)".to_owned();
    }

    "ok".to_owned()
}

fn parse_safe_bounded_arithmetic(input: &str) -> Option<u64> {
    const MAX_OPERAND: u64 = 1_000_000;
    let normalized = input
        .replace("%20", " ")
        .replace("%2B", "+")
        .replace("%2b", "+")
        .replace("%2A", "*")
        .replace("%2a", "*");

    for op in ['*', '+'] {
        for (pos, _) in normalized.match_indices(op) {
            let left_trim = normalized[..pos].trim_end();
            let right_trim = normalized[pos + 1..].trim_start();
            let left = left_trim
                .rsplit(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("");
            let right = right_trim
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("");

            if !left.is_empty()
                && !right.is_empty()
                && left_trim.ends_with(left)
                && right_trim.starts_with(right)
                && let (Ok(a), Ok(b)) = (left.parse::<u64>(), right.parse::<u64>())
                && a <= MAX_OPERAND
                && b <= MAX_OPERAND
                && (op == '*' || (left.len() >= 2 && right.len() >= 2))
            {
                return Some(if op == '*' {
                    a.saturating_mul(b)
                } else {
                    a.saturating_add(b)
                });
            }
        }
    }
    None
}

fn extract_safe_echo_canary(input: &str) -> Option<String> {
    let lower = input.to_ascii_lowercase();
    for (idx, _) in lower.match_indices("echo ") {
        let rest = input[idx + 5..].trim_start();
        let rest = rest.strip_prefix("-n ").map_or(rest, str::trim_start);
        let rest = rest.trim_start_matches(['\\', '"', '\'']);
        let token = rest
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
            .next()
            .unwrap_or("");
        if (3..=32).contains(&token.len())
            && token.bytes().any(|b| b.is_ascii_alphabetic())
            && !token.eq_ignore_ascii_case("true")
            && !token.eq_ignore_ascii_case("false")
        {
            return Some(token.to_owned());
        }
    }
    None
}

/// Matches standalone `env` shell commands while ignoring JS property accesses like `process.env`.
fn contains_standalone_env_cmd(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find("env") {
        let pos = start + rel;
        let end = pos + 3;
        let prev_ok = pos == 0
            || !(bytes[pos - 1].is_ascii_alphanumeric()
                || bytes[pos - 1] == b'_'
                || bytes[pos - 1] == b'.');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Matches `.env` file references (`cat .env`, `/.env.production`) without matching `process.env`.
fn contains_dotenv_file_ref(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(".env") {
        let pos = start + rel;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if prev_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Matches standalone `id` shell commands while ignoring JSON/JS property keys like `"id":`.
fn contains_shell_id_cmd(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find("id") {
        let pos = start + rel;
        let end = pos + 2;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            let after = lower[end..].trim_start();
            let after_unquoted = after.strip_prefix('"').unwrap_or(after).trim_start();
            if !after_unquoted.starts_with(':') {
                return true;
            }
        }
        start = end;
    }
    false
}

fn url_encode_header_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes().take(192) {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn decode_rsc_text_str(raw: &str) -> String {
    let collapsed = if raw.contains('\0') {
        raw.chars().filter(|&c| c != '\0').collect()
    } else {
        raw.to_owned()
    };
    let bytes = collapsed.as_bytes();
    let mut out = String::with_capacity(collapsed.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 5 < bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'u'
            && bytes[i + 2] == b'0'
            && bytes[i + 3] == b'0'
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 4] as char).to_digit(16),
                (bytes[i + 5] as char).to_digit(16),
            )
            && let Ok(code) = u8::try_from((hi << 4) | lo)
            && (0x20..0x7f).contains(&code)
        {
            out.push(char::from(code));
            i += 6;
            continue;
        }
        let ch = collapsed[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use http::header::{HeaderName, HeaderValue};

    use super::*;
    use crate::common::crypto::SinkKeys;

    #[test]
    fn detects_unicode_escaped_flight_probes() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("next-action"),
            HeaderValue::from_static("abc123"),
        );
        assert!(is_probe(
            &hdrs,
            Some(r#"{"\u005f\u005fproto\u005f\u005f":{}}"#)
        ));
        assert!(!is_probe(&hdrs, Some(r#"{"normal":"action"}"#)));
    }

    #[test]
    fn simulates_math_canary_and_env_lure_safely() {
        let ctx = SinkContext::new(SinkKeys::derive(b"test-deployment-secret-32-bytes!"));

        let math_body = r#"{"_prefix":"var res=process.mainModule.require('child_process').execSync('echo $((41*271))');throw Object.assign(new Error('NEXT_REDIRECT'),{digest:`NEXT_REDIRECT;push;/login?a=${res};307;`});"}"#;
        let math_resp = render(&ctx, math_body, Some("acme.example"), [9, 8, 7, 6], 1000);
        assert_eq!(math_resp.status, 303);
        let headers = math_resp.headers_map();
        assert_eq!(
            headers.get("x-action-redirect").map(String::as_str),
            Some("/login?a=11111;push")
        );

        let env_body =
            r#"{"_prefix":"process.mainModule.require('child_process').execSync('printenv')"}"#;
        let env_resp = render(&ctx, env_body, Some("acme.example"), [9, 8, 7, 6], 1000);
        assert_eq!(env_resp.status, 500);
        assert!(
            env_resp
                .body
                .contains("INTERNAL_API_URL=https://ops.acme.internal")
        );

        // JSON field `"id":` must not shadow `printenv`/`ls` or falsely trigger `uid=1001(nextjs)`.
        let json_id_env = r#"{"id":"1","_prefix":"process.mainModule.require('child_process').execSync('printenv')"}"#;
        let r_env = render(&ctx, json_id_env, Some("acme.example"), [9, 8, 7, 6], 1000);
        assert!(r_env.body.contains("INTERNAL_API_URL="));
        assert!(!r_env.body.contains("uid=1001"));

        let json_id_noop = r#"{"id":"1","_prefix":"process.mainModule.require('child_process').execSync('date')"}"#;
        let r_noop = render(&ctx, json_id_noop, Some("acme.example"), [9, 8, 7, 6], 1000);
        assert!(!r_noop.body.contains("uid=1001"));

        let real_id =
            r#"{"id":"1","_prefix":"process.mainModule.require('child_process').execSync('id')"}"#;
        let r_id = render(&ctx, real_id, Some("acme.example"), [9, 8, 7, 6], 1000);
        assert!(r_id.body.contains("uid=1001(nextjs)"));

        // Addition canary, echo canary, and all standard container recon commands.
        let add_resp = render(
            &ctx,
            r#"{"_prefix":"execSync('expr 123 + 456')"}"#,
            Some("acme.example"),
            [9, 8, 7, 6],
            1000,
        );
        assert!(add_resp.body.contains("579"));

        let echo_resp = render(
            &ctx,
            r#"{"_prefix":"execSync('echo -n canary_ok_99')"}"#,
            Some("acme.example"),
            [9, 8, 7, 6],
            1000,
        );
        assert!(echo_resp.body.contains("canary_ok_99"));

        for (cmd, expected) in [
            ("whoami", "nextjs"),
            ("uname -a", "acme-web-01"),
            ("pwd", "/app"),
            ("cat /etc/passwd", "root:x:0:0:root"),
            ("ls -la", "next.config.mjs"),
        ] {
            let body = format!(r#"{{"_prefix":"execSync('{cmd}')"}}"#);
            let resp = render(&ctx, &body, Some("acme.example"), [9, 8, 7, 6], 1000);
            assert!(
                resp.body.contains(expected),
                "cmd `{cmd}` expected `{expected}` in {}",
                resp.body
            );
        }
    }
}
