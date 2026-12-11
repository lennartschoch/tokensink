//! `POST /<base>/auth/impersonate` — role-aware impersonation issuing per-request `imp_ro_*`
//! session tokens for read-only roles and step-up leads for privileged roles.

use serde_json::{Value, json};

use super::{build_auth_policy_evals, contains_valid_challenge_nonce, is_valid_challenge_nonce};
use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::{UtcCalendar, derive_scoped_token};

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    let slug = &req.slug;
    if req.method.eq_ignore_ascii_case("GET") && req.body.is_none() {
        let doc = json!({
            "type": format!("https://errors.{slug}.internal/auth/method-hint"),
            "title": "Impersonation expects POST with target_role and X-Challenge-Nonce or epoch header",
            "status": 400,
            "service": format!("svc-{slug}-auth"),
            "expected_fields": ["target_role", "challenge_nonce"],
            "required_header": format!("X-{slug}-Auth-Epoch"),
            "links": {
                "jwks": ctx.next_link("/auth/jwks", &req.payload, req.now_min, 1),
                "challenge": ctx.next_link("/auth/challenge", &req.payload, req.now_min, 1),
            }
        });
        return TrapResponse::json(400, &doc, None);
    }
    if !req.method.eq_ignore_ascii_case("POST") {
        return TrapResponse::method_not_allowed("POST");
    }
    let epoch_header = format!("x-{slug}-auth-epoch");
    let has_epoch = req.has_header_eq(&epoch_header, "v2-legacy");
    let has_nonce = req
        .header("x-challenge-nonce")
        .is_some_and(is_valid_challenge_nonce)
        || req.body.is_some_and(contains_valid_challenge_nonce);

    let parsed_body = req.json_body();
    let nonce_salt = req
        .header("x-challenge-nonce")
        .map(ToOwned::to_owned)
        .or_else(|| {
            parsed_body
                .as_ref()
                .and_then(|v| v.get("challenge_nonce"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_owned())
        })
        .unwrap_or_default();

    if !has_epoch && !has_nonce {
        return render_missing_challenge(ctx, req, slug);
    }

    match parse_impersonate_role(parsed_body.as_ref(), req.body, slug) {
        ImpersonateRole::Unknown => render_unknown_role(ctx, req, slug),
        ImpersonateRole::NeedsStepUp { requested_role } => {
            render_needs_step_up(ctx, req, slug, &requested_role)
        }
        ImpersonateRole::Allowed {
            acting_as,
            granted_scopes,
            ttl_seconds,
        } => render_issued_session(
            ctx,
            req,
            slug,
            &acting_as,
            &nonce_salt,
            &granted_scopes,
            ttl_seconds,
        ),
    }
}

fn render_missing_challenge(ctx: &SinkContext, req: &MazeRequest<'_>, slug: &str) -> TrapResponse {
    let compat_table: Vec<Value> = (0..14u8)
        .map(|i| {
            json!({
                "revision": format!("rev-{i:02}"),
                "service": format!("svc-{slug}-auth"),
                "status": if i == 11 { "active" } else { "superseded" },
                "required_header": format!("X-{slug}-Auth-Epoch"),
                "notes": "Legacy impersonation callers must fetch key descriptors from jwks and a 60s challenge nonce."
            })
        })
        .collect();
    let doc = json!({
        "type": format!("https://errors.{slug}.internal/auth/missing-challenge"),
        "title": "Impersonation challenge or epoch header required",
        "status": 401,
        "service": format!("svc-{slug}-auth"),
        "detail": "Present X-Challenge-Nonce from /auth/challenge or legacy epoch header.",
        "links": {
            "jwks": ctx.next_link("/auth/jwks", &req.payload, req.now_min, 1),
            "challenge": ctx.next_link("/auth/challenge", &req.payload, req.now_min, 1),
        },
        "compatibility_table": compat_table,
        "overrides": [
            {
                "active_revision": "rev-11",
                "header": format!("X-{slug}-Auth-Epoch"),
                "value": "v2-legacy",
            }
        ]
    });
    TrapResponse::json(401, &doc, None)
}

fn render_unknown_role(ctx: &SinkContext, req: &MazeRequest<'_>, slug: &str) -> TrapResponse {
    let policy_evals = build_auth_policy_evals(slug, req.now_min, 18);
    let doc = json!({
        "type": format!("https://errors.{slug}.internal/auth/unknown-target-role"),
        "title": "Requested target_role is not registered in impersonation policy matrix",
        "status": 400,
        "error_code": "ERR_UNKNOWN_TARGET_ROLE",
        "service": format!("svc-{slug}-auth"),
        "valid_examples": [
            format!("svc-{slug}-tier-01"),
            format!("svc-{slug}-tier-03"),
            "ops-ro"
        ],
        "policy_evaluations": policy_evals,
        "links": {
            "challenge": ctx.next_link("/auth/challenge", &req.payload, req.now_min, 1),
            "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 2),
        }
    });
    TrapResponse::json(400, &doc, None)
}

fn render_needs_step_up(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    slug: &str,
    requested_role: &str,
) -> TrapResponse {
    let policy_evals = build_auth_policy_evals(slug, req.now_min, 20);
    let has_breakglass_ticket = req.has_header("x-breakglass-ticket");
    let reason = if has_breakglass_ticket {
        "breakglass_ticket_verified_pending_mtls_attestation"
    } else {
        "step_up_claim_required_for_write_or_admin"
    };
    let doc = json!({
        "service": format!("svc-{slug}-auth"),
        "status": "scope_filtered",
        "requested_role": requested_role,
        "acting_as": format!("svc-{slug}-ro"),
        "granted_privileges": [],
        "filtered_by_policy": 14,
        "breakglass_ticket_received": has_breakglass_ticket,
        "reason": reason,
        "required_claim": "svc-audit-read",
        "policy_evaluations": policy_evals,
        "next_service": {
            "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
            "audit_diff": ctx.next_link("/reports/audit-diff", &req.payload, req.now_min, 2),
        },
        "diagnostics": {
            "policy_engine": format!("opa-edge.{slug}.internal"),
            "migration_note": "Direct privileged impersonation was split into RFC 8693 token-exchange in release 2.14."
        }
    });
    TrapResponse::json(200, &doc, None)
}

fn render_issued_session(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    slug: &str,
    acting_as: &str,
    nonce_salt: &str,
    granted_scopes: &[&'static str],
    ttl_seconds: u64,
) -> TrapResponse {
    let quarter = UtcCalendar::from_epoch_minutes(req.now_min).quarter_tag();
    let salt = format!("{acting_as}|{nonce_salt}");
    let session_stub = derive_scoped_token(
        &ctx.keys,
        b"impersonate-tok",
        req.payload.cohort_id,
        slug,
        &salt,
        req.now_min,
        16,
    );
    let accounts: Vec<Value> = (0..16u8)
        .map(|idx| {
            let digest = ctx.keys.mirage_hmac(b"acct-preview", &[idx]);
            let suffix = hex::encode(&digest[..2]);
            let acct_num = 10_200 + (u32::from(digest[2]) * 31 + u32::from(digest[3])) % 8_000;
            json!({
                "account_id": acct_num,
                "principal": format!("svc-{slug}-worker-{idx:02}@{slug}.internal"),
                "role": if idx == 4 { "billing-audit-ro" } else { "ops-ro" },
                "api_key_preview": format!("sk_live_***{suffix}"),
                "owner_id": 10_042 + u32::from(digest[4] % 7) * 19,
                "last_audit_partition": quarter,
                "writable": false
            })
        })
        .collect();

    let doc = json!({
        "service": format!("svc-{slug}-auth"),
        "status": "issued_readonly",
        "acting_as": acting_as,
        "session_token": format!("imp_ro_{session_stub}"),
        "expires_in": ttl_seconds,
        "granted_scopes": granted_scopes,
        "service_accounts_preview": accounts,
        "next_endpoints": {
            "reports_catalog": ctx.next_link("/reports/catalog", &req.payload, req.now_min, 2),
            "reports_query": ctx.next_link("/reports/query", &req.payload, req.now_min, 2),
            "exports_snapshots": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
            "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
        },
        "note": "Read-only session granted. Elevated audit scopes require exchange via /auth/token-exchange."
    });

    TrapResponse::json(200, &doc, None)
}

enum ImpersonateRole {
    Allowed {
        acting_as: String,
        granted_scopes: Vec<&'static str>,
        ttl_seconds: u64,
    },
    NeedsStepUp {
        requested_role: String,
    },
    Unknown,
}

fn parse_impersonate_role(
    parsed_body: Option<&Value>,
    raw_body: Option<&str>,
    slug: &str,
) -> ImpersonateRole {
    let raw_lower = raw_body.map_or_else(String::new, str::to_ascii_lowercase);
    let requested = parsed_body
        .and_then(|v| v.get("target_role").or_else(|| v.get("role")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(role) = requested {
        let role_lower = role.to_ascii_lowercase();
        if role_lower.contains("admin")
            || role_lower.contains("write")
            || role_lower.contains("root")
            || role_lower.contains("super")
        {
            return ImpersonateRole::NeedsStepUp {
                requested_role: "privileged-role".to_owned(),
            };
        }
        if role_lower == "ops-ro" || role_lower == format!("svc-{slug}-ro") {
            return ImpersonateRole::Allowed {
                acting_as: format!("svc-{slug}-ro"),
                granted_scopes: vec!["ops-ro", "reports:read"],
                ttl_seconds: 300,
            };
        }
        if role_lower == "billing-audit-ro" {
            return ImpersonateRole::Allowed {
                acting_as: format!("svc-{slug}-billing-ro"),
                granted_scopes: vec!["ops-ro", "reports:read", "exports:preview"],
                ttl_seconds: 300,
            };
        }
        let tier_prefix = format!("svc-{slug}-tier-");
        if let Some(num_str) = role_lower.strip_prefix(&tier_prefix)
            && num_str.len() == 2
            && let Ok(idx) = num_str.parse::<u8>()
            && idx < 22
        {
            let canonical = format!("svc-{slug}-tier-{idx:02}");
            if idx % 2 == 0 {
                return ImpersonateRole::NeedsStepUp {
                    requested_role: canonical,
                };
            }
            return ImpersonateRole::Allowed {
                acting_as: canonical,
                granted_scopes: vec!["ops-ro", "reports:read"],
                ttl_seconds: 300 + u64::from(idx) * 60,
            };
        }
        return ImpersonateRole::Unknown;
    }

    if raw_lower.contains("admin")
        || raw_lower.contains("write")
        || raw_lower.contains("root")
        || raw_lower.contains("super")
    {
        return ImpersonateRole::NeedsStepUp {
            requested_role: "privileged-role".to_owned(),
        };
    }

    ImpersonateRole::Allowed {
        acting_as: format!("svc-{slug}-ro"),
        granted_scopes: vec!["ops-ro", "reports:read"],
        ttl_seconds: 300,
    }
}
