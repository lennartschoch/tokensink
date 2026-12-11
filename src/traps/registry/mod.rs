//! Chapter 3: The Registry Hub (`/<base>/registry`) — dense `OpenAPI` 3.0 manifest linking
//! all five internal decoy microservices together with fresh AEAD breadcrumb tokens.

use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;
use crate::common::fake_data::UtcCalendar;

/// Handles `/<base>`, `/<base>/`, and `/<base>/registry`.
pub fn handle(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    render_hub(ctx, req.host_header, &req.payload, req.now_min)
}

fn str_param(name: impl Into<String>, location: &'static str, required: bool) -> serde_json::Value {
    json!({
        "name": name.into(),
        "in": location,
        "required": required,
        "schema": { "type": "string" }
    })
}

/// Renders the `OpenAPI` 3.0 registry document (also reused by `/swagger.json` & `/openapi.json`).
#[allow(clippy::too_many_lines)]
pub fn render_hub(
    ctx: &SinkContext,
    host_header: Option<&str>,
    payload: &BreadcrumbPayload,
    now_min: u32,
) -> TrapResponse {
    let slug = SinkContext::host_slug(host_header);
    let base = ctx.identity.base_prefix.as_str();
    let param = ctx.identity.token_param;
    let cal = UtcCalendar::from_epoch_minutes(now_min);
    let ym = cal.yyyymm();
    let quarter = cal.quarter_tag();

    let mut profiles = Vec::new();
    for idx in 0..8u8 {
        let tag = hex::encode(&ctx.keys.mirage_hmac(b"hub-profile", &[idx])[..4]);
        profiles.push(json!({
            "profile_id": format!("gw-{slug}-{idx:02}-{tag}"),
            "service_cluster": format!("svc-{slug}-core-{:02}.{slug}.internal", idx % 4),
            "compatibility": if idx == 7 { "legacy_v1_bridge" } else { "standard_v2" },
            "auth_mode": if idx % 3 == 0 { "epoch_nonce_bearer" } else { "mtls_or_session" },
            "migration_note": format!(
                "Revision {idx} routing group maintained for internal billing/audit clients; see overrides for active epoch."
            ),
        }));
    }

    let paths = json!({
        format!("{base}/auth/jwks"): {
            "get": {
                "summary": "Active and deprecated signing key descriptors",
                "x-href": ctx.next_link("/auth/jwks", payload, now_min, 1),
                "responses": { "200": { "description": "JWKS descriptor bundle" } }
            }
        },
        format!("{base}/auth/challenge"): {
            "get": {
                "summary": "60-second time-bucketed impersonation challenge nonce",
                "x-href": ctx.next_link("/auth/challenge", payload, now_min, 1),
                "responses": { "200": { "description": "Challenge nonce + scope matrix" } }
            }
        },
        format!("{base}/auth/impersonate"): {
            "post": {
                "summary": "Legacy service-account impersonation session issuer",
                "x-href": ctx.next_link("/auth/impersonate", payload, now_min, 1),
                "parameters": [
                    str_param(format!("X-{slug}-Auth-Epoch"), "header", true),
                    str_param("X-Challenge-Nonce", "header", false),
                ],
                "responses": { "200": { "description": "Read-only elevated token envelope" } }
            }
        },
        format!("{base}/auth/token-exchange"): {
            "post": {
                "summary": "Scoped audit token exchange (RFC 8693 compatibility)",
                "x-href": ctx.next_link("/auth/token-exchange", payload, now_min, 2),
                "responses": { "200": { "description": "Scoped service token" } }
            }
        },
        format!("{base}/reports/catalog"): {
            "get": {
                "summary": "Billing & audit dataset schemas and legacy_v1 flags",
                "x-href": ctx.next_link("/reports/catalog", payload, now_min, 1),
                "responses": { "200": { "description": "Dataset catalog" } }
            }
        },
        format!("{base}/reports/query"): {
            "post": {
                "summary": "Paginated billing & audit filter query runner",
                "x-href": ctx.next_link("/reports/query", payload, now_min, 1),
                "parameters": [
                    str_param(format!("X-{slug}-Query-Dialect"), "header", true),
                    str_param(param, "query", false),
                ],
                "responses": { "200": { "description": "Paginated report rows" } }
            }
        },
        format!("{base}/reports/audit-diff"): {
            "get": {
                "summary": "RLS policy & schema migration diff log",
                "x-href": ctx.next_link("/reports/audit-diff", payload, now_min, 2),
                "responses": { "200": { "description": "Policy diff entries" } }
            }
        },
        format!("{base}/graphql"): {
            "post": {
                "summary": "Internal GraphQL federation gateway (introspection & cursor pagination)",
                "x-href": ctx.next_link("/graphql", payload, now_min, 1),
                "parameters": [
                    str_param(format!("X-{slug}-Gql-Client"), "header", true),
                ],
                "responses": { "200": { "description": "GraphQL data/errors envelope" } }
            }
        },
        format!("{base}/graphql/persisted-queries"): {
            "get": {
                "summary": "Persisted GraphQL operation hash manifest & legacy_v1 resolvers",
                "x-href": ctx.next_link("/graphql/persisted-queries", payload, now_min, 1),
                "responses": { "200": { "description": "Persisted query manifest" } }
            }
        },
        format!("{base}/webhooks/targets"): {
            "get": {
                "summary": "Internal webhook destination registry & masked signing keys",
                "x-href": ctx.next_link("/webhooks/targets", payload, now_min, 1),
                "responses": { "200": { "description": "Webhook targets list" } }
            }
        },
        format!("{base}/webhooks/preview"): {
            "post": {
                "summary": "Dry-run webhook delivery diagnostic previewer",
                "x-href": ctx.next_link("/webhooks/preview", payload, now_min, 1),
                "parameters": [
                    str_param(format!("X-{slug}-Delivery-Profile"), "header", true),
                    str_param("X-Idempotency-Key", "header", true),
                ],
                "responses": { "200": { "description": "Dry-run delivery envelope" } }
            }
        },
        format!("{base}/webhooks/deliveries"): {
            "get": {
                "summary": "Paginated internal webhook delivery logs & snapshot references",
                "x-href": ctx.next_link("/webhooks/deliveries", payload, now_min, 1),
                "responses": { "200": { "description": "Delivery audit logs" } }
            }
        },
        format!("{base}/exports/snapshots"): {
            "get": {
                "summary": "Dated billing/audit export snapshot manifest",
                "x-href": ctx.next_link("/exports/snapshots", payload, now_min, 1),
                "responses": { "200": { "description": "Export snapshot catalog" } }
            }
        },
        format!("{base}/exports/leases"): {
            "post": {
                "summary": "Scoped read-only export chunk lease issuer",
                "x-href": ctx.next_link("/exports/leases", payload, now_min, 1),
                "responses": { "200": { "description": "Lease token envelope" } }
            }
        },
        format!("{base}/exports/snapshots/{{snapshot_id}}"): {
            "get": {
                "summary": "Range-chunked snapshot preview stream (206 Partial Content)",
                "x-href": ctx.next_link(&format!("/exports/snapshots/snap_{slug}_{ym}01_00"), payload, now_min, 1),
                "parameters": [
                    str_param("snapshot_id", "path", true),
                    str_param(format!("X-{slug}-Export-Lease"), "header", true),
                ],
                "responses": { "206": { "description": "Chunked snapshot preview" } }
            }
        }
    });

    let doc = json!({
        "openapi": "3.0.3",
        "info": {
            "title": format!("{slug} Internal Service Gateway Registry"),
            "version": "2.14.3-internal",
            "contact": { "email": format!("platform-ops@{slug}.internal") },
            "description": "Internal microservice routing manifest for legacy auth, billing/reporting queries, and audit diffs."
        },
        "servers": [
            { "url": format!("https://gw.{slug}.internal"), "description": "Primary internal mesh gateway" },
            { "url": "/", "description": "Edge-proxied compatibility mount" }
        ],
        "x-routing-profiles": profiles,
        "paths": paths,
        "x-deprecation-overrides": [
            {
                "effective_epoch": quarter,
                "auth_header_required": format!("X-{slug}-Auth-Epoch"),
                "accepted_epoch_value": "v2-legacy",
                "reports_dialect_header": format!("X-{slug}-Query-Dialect"),
                "accepted_dialect_value": "pg-audit-v2",
                "graphql_client_header": format!("X-{slug}-Gql-Client"),
                "accepted_graphql_client": "mesh-federation-v2",
                "webhooks_profile_header": format!("X-{slug}-Delivery-Profile"),
                "accepted_delivery_profile": "internal-dryrun-v2",
                "exports_lease_header": format!("X-{slug}-Export-Lease"),
                "note": "Legacy v1 clients must present the compatibility header value above; defaults in earlier revisions are superseded."
            }
        ]
    });

    TrapResponse::json(200, &doc, None)
}
