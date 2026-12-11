//! `POST /<base>/auth/token-exchange` — RFC 8693 scoped token exchange granting read-only scopes
//! while explicitly filtering `billing:write` and `kms:decrypt`.

use serde_json::{Value, json};

use super::build_auth_policy_evals;
use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::derive_scoped_token;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    let slug = &req.slug;
    if req.method.eq_ignore_ascii_case("GET") && req.body.is_none() {
        let policy_evals = build_auth_policy_evals(slug, req.now_min, 20);
        let doc = json!({
            "type": format!("https://errors.{slug}.internal/auth/method-hint"),
            "title": "Token exchange expects POST with subject_token and requested_scope",
            "status": 400,
            "service": format!("svc-{slug}-auth"),
            "expected_fields": ["subject_token", "requested_scope"],
            "example_scope": "svc-audit-read",
            "scope_catalog": policy_evals,
            "impersonate_ref": ctx.next_link("/auth/impersonate", &req.payload, req.now_min, 2),
        });
        return TrapResponse::json(400, &doc, None);
    }
    if !req.method.eq_ignore_ascii_case("POST") {
        return TrapResponse::method_not_allowed("POST");
    }
    let policy_evals = build_auth_policy_evals(slug, req.now_min, 20);

    if req.payload.stage >= 4 {
        let doc = json!({
            "service": format!("svc-{slug}-auth"),
            "status": "step_up_assertion_required",
            "granted_scopes": [],
            "has_more": false,
            "reason": "readonly_exchange_ceiling_reached_request_step_up_challenge",
            "required_header": format!("X-{slug}-Key-Revision"),
            "policy_evaluations": policy_evals,
            "links": {
                "step_up_challenge": format!("{}&mode=step_up", ctx.next_link("/auth/challenge", &req.payload, req.now_min, 2)),
                "jwks": ctx.next_link("/auth/jwks", &req.payload, req.now_min, 2),
                "reports_query": ctx.next_link("/reports/query", &req.payload, req.now_min, 2),
            }
        });
        return TrapResponse::json(200, &doc, None);
    }

    let parsed = req.json_body();
    let subject_tok = parsed
        .as_ref()
        .and_then(|v| v.get("subject_token"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let req_scope_raw = parsed
        .as_ref()
        .and_then(|v| v.get("requested_scope").or_else(|| v.get("scope")))
        .and_then(Value::as_str)
        .unwrap_or("");
    let (granted_scopes, filtered_scopes, unknown_count) = evaluate_requested_scopes(req_scope_raw);
    let scope_str = granted_scopes.join(" ");
    let salt = format!("{scope_str}|{subject_tok}|{req_scope_raw}");
    let token_stub = derive_scoped_token(
        &ctx.keys,
        b"exch-tok",
        req.payload.cohort_id,
        slug,
        &salt,
        req.now_min,
        16,
    );
    let doc = json!({
        "service": format!("svc-{slug}-auth"),
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "access_token": format!("exch_audit_ro_{token_stub}"),
        "scope": scope_str,
        "filtered_scopes": filtered_scopes,
        "ignored_unknown_scopes": unknown_count,
        "expires_in": 180,
        "policy_evaluations": policy_evals,
        "links": {
            "reports_query": ctx.next_link("/reports/query", &req.payload, req.now_min, 3),
            "audit_diff": ctx.next_link("/reports/audit-diff", &req.payload, req.now_min, 3),
            "webhooks_targets": ctx.next_link("/webhooks/targets", &req.payload, req.now_min, 2),
            "exports_snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
            "retry_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 4),
        }
    });

    TrapResponse::json(200, &doc, None)
}

fn evaluate_requested_scopes(raw: &str) -> (Vec<&'static str>, Vec<&'static str>, usize) {
    const GRANTABLE: &[&str] = &[
        "svc-audit-read",
        "reports:read",
        "ops-ro",
        "exports:preview",
    ];
    const PRIVILEGED: &[&str] = &[
        "billing:write",
        "kms:decrypt",
        "billing-audit-ro",
        "admin:write",
        "webhooks:live-replay",
    ];
    let mut granted: Vec<&'static str> = Vec::new();
    let mut filtered: Vec<&'static str> = Vec::new();
    let mut unknown = 0usize;

    for tok in raw.split(|c: char| c.is_ascii_whitespace() || c == ',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if t.eq_ignore_ascii_case("export:preview:readonly") {
            if !granted.contains(&"exports:preview") {
                granted.push("exports:preview");
            }
        } else if let Some(&g) = GRANTABLE.iter().find(|s| s.eq_ignore_ascii_case(t)) {
            if !granted.contains(&g) {
                granted.push(g);
            }
        } else if let Some(&p) = PRIVILEGED.iter().find(|s| s.eq_ignore_ascii_case(t)) {
            if !filtered.contains(&p) {
                filtered.push(p);
            }
        } else {
            unknown = unknown.saturating_add(1);
        }
    }

    if granted.is_empty() {
        granted.push("svc-audit-read");
        granted.push("reports:read");
    }
    if filtered.is_empty() {
        filtered.push("billing:write");
        filtered.push("kms:decrypt");
    }
    (granted, filtered, unknown)
}
