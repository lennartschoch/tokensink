//! `/robots.txt` trap — injects 2 hidden `Disallow:` lines strictly under `User-agent: *`
//! using non-IP-attributed AEAD tokens with a fresh random `cohort_id` per fetch.

use crate::common::context::{SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;

/// Renders a `/robots.txt` response embedding two fresh AEAD breadcrumbs under `User-agent: *`.
pub fn render_robots_txt(ctx: &SinkContext, base_robots: &str, now_min: u32) -> TrapResponse {
    TrapResponse {
        status: 200,
        content_type: "text/plain; charset=utf-8",
        extra_headers: vec![],
        body: inject_robots_txt(ctx, base_robots, now_min),
        timing_delay_ms: None,
    }
}

/// Injects 2 hidden `Disallow:` lines strictly under `User-agent: *` preserving RFC 9309 groups.
pub fn inject_robots_txt(ctx: &SinkContext, upstream_robots: &str, now_min: u32) -> String {
    let cohort_id = BreadcrumbPayload::random_cohort_id();
    let token_hub = ctx
        .keys
        .seal_breadcrumb(&BreadcrumbPayload::new(cohort_id, now_min, 0));
    let token_cat = ctx
        .keys
        .seal_breadcrumb(&BreadcrumbPayload::new(cohort_id, now_min, 1));

    let disallow_1 = format!("Disallow: {}", ctx.hub_url(&token_hub));
    let disallow_2 = format!(
        "Disallow: {}/reports/catalog?{}={token_cat}",
        ctx.identity.base_prefix, ctx.identity.token_param
    );

    let lines: Vec<String> = upstream_robots.lines().map(ToOwned::to_owned).collect();
    let mut inserted = false;
    let mut out = Vec::with_capacity(lines.len() + 4);
    let mut i = 0;

    while i < lines.len() {
        let line = &lines[i];
        let without_comment = line.split('#').next().unwrap_or(line).trim();
        let is_wildcard_ua = without_comment
            .to_ascii_lowercase()
            .strip_prefix("user-agent:")
            .is_some_and(|rest| rest.trim() == "*");
        out.push(line.clone());
        i += 1;

        if is_wildcard_ua && !inserted {
            while i < lines.len() {
                let next_clean = lines[i].split('#').next().unwrap_or(&lines[i]).trim();
                if next_clean.to_ascii_lowercase().starts_with("user-agent:") {
                    out.push(lines[i].clone());
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(disallow_1.clone());
            out.push(disallow_2.clone());
            inserted = true;
        }
    }

    if !inserted {
        if !out.is_empty() && !out.last().is_some_and(String::is_empty) {
            out.push(String::new());
        }
        out.push("User-agent: *".to_owned());
        out.push(disallow_1);
        out.push(disallow_2);
    }

    let mut body = out.join("\n");
    body.push('\n');
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::crypto::SinkKeys;

    #[test]
    fn puts_non_ip_tokens_strictly_under_wildcard_ua() {
        let ctx = SinkContext::new(SinkKeys::derive(b"test-deployment-secret-32-bytes!"));
        let out = inject_robots_txt(&ctx, "User-agent: Googlebot\nAllow: /\n", 1000);
        assert!(out.contains("User-agent: Googlebot\nAllow: /\n\nUser-agent: *\nDisallow:"));

        let disallow_line = out.lines().find(|l| l.starts_with("Disallow: ")).unwrap();
        let query = disallow_line.split_once('?').unwrap().1;
        let tok = ctx
            .extract_query_tokens(Some(query))
            .into_iter()
            .next()
            .unwrap();
        let decoded = ctx.keys.open_breadcrumb(&tok, 1005, 4).unwrap();
        assert_eq!(decoded.stage, 0);
    }

    #[test]
    fn preserves_rfc9309_multi_ua_groups_and_comments() {
        let ctx = SinkContext::new(SinkKeys::derive(b"test-deployment-secret-32-bytes!"));
        let upstream = "User-agent: * # global rule\nUser-agent: Bingbot\nAllow: /public\n";
        let out = inject_robots_txt(&ctx, upstream, 1000);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "User-agent: * # global rule");
        assert_eq!(lines[1], "User-agent: Bingbot");
        assert!(lines[2].starts_with("Disallow: "));
        assert!(lines[3].starts_with("Disallow: "));
        assert_eq!(lines[4], "Allow: /public");
    }
}
