//! Discovery entry traps (`/swagger.json`, `/openapi.json`, `/api/config`, `/actuator/env`,
//! `/debug/vars`, `/backup.sql`, `/server-status`).
//! Only `/swagger.json` and `/openapi.json` serve the `OpenAPI` registry; every other path returns
//! a distinct, service-appropriate body (or `403`) so scanners never observe identical aliases.

use serde_json::json;

use crate::common::context::{SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;
use crate::common::fake_data::UtcCalendar;
use crate::traps::registry;

const DISCOVERY_PATHS: &[&str] = &[
    "/swagger.json",
    "/openapi.json",
    "/api/config",
    "/actuator/env",
    "/debug/vars",
    "/backup.sql",
    "/server-status",
];

/// Returns `true` if `(method, canonical_path)` matches a discovery trap (`GET`/`HEAD` only).
pub fn is_match(method: &str, canonical_path: &str) -> bool {
    (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        && DISCOVERY_PATHS.contains(&canonical_path)
}

/// Renders a distinct, service-appropriate response for each discovery trap path.
pub fn render(
    ctx: &SinkContext,
    canonical_path: &str,
    host_header: Option<&str>,
    cohort_id: [u8; 4],
    now_min: u32,
) -> TrapResponse {
    let slug = SinkContext::host_slug(host_header);
    let bucket_min = now_min - (now_min % 15);
    let payload = BreadcrumbPayload::new(cohort_id, bucket_min, 0);
    let cal = UtcCalendar::from_epoch_minutes(bucket_min);

    match canonical_path {
        "/swagger.json" | "/openapi.json" => {
            registry::render_hub(ctx, host_header, &payload, now_min)
        }
        "/backup.sql" => TrapResponse::json(
            403,
            &json!({
                "error": "forbidden",
                "message": "Direct SQL dump download is disabled; use authenticated snapshot export leases.",
            }),
            None,
        ),
        "/server-status" => render_server_status(ctx, &slug, &payload, cal),
        "/debug/vars" => render_debug_vars(ctx, &slug, &payload),
        "/actuator/env" => render_actuator_env(ctx, &slug, &payload, cal.year),
        _ => render_api_config(ctx, &slug, &payload),
    }
}

fn render_server_status(
    ctx: &SinkContext,
    slug: &str,
    payload: &BreadcrumbPayload,
    cal: UtcCalendar,
) -> TrapResponse {
    let hub_tok = ctx
        .keys
        .seal_breadcrumb_stable(payload, b"server-status-hub");
    let hub = ctx.hub_url(&hub_tok);
    let now_str = cal.apache_status_time();
    let body = format!(
        "Apache Server Status for edge-gw-01.{slug}.internal\n\
         Server Version: Apache/2.4.62 (Debian)\n\
         Server MPM: event\n\
         Current Time: {now_str}\n\
         Server uptime: 19 days 4 hours 11 minutes\n\
         Total accesses: 482914 - Total Traffic: 14.2 GB\n\
         1.42 requests/sec - 31.8 kB/second\n\
         3 requests currently being processed, 125 idle workers\n\
         ___W____W_______R_______________________________________________\n\
         Active internal upstream routes:\n\
         \tGET {hub} HTTP/1.1 -> svc-{slug}-gateway\n\
         \tGET {base}/reports/catalog HTTP/1.1 -> svc-{slug}-reports\n",
        base = ctx.identity.base_prefix,
    );
    TrapResponse {
        status: 200,
        content_type: "text/plain; charset=utf-8",
        extra_headers: vec![],
        body,
        timing_delay_ms: None,
    }
}

fn render_debug_vars(ctx: &SinkContext, slug: &str, payload: &BreadcrumbPayload) -> TrapResponse {
    let hub_tok = ctx.keys.seal_breadcrumb_stable(payload, b"debug-vars-hub");
    let hub = ctx.hub_url(&hub_tok);
    TrapResponse::json(
        200,
        &json!({
            "cmdline": [
                format!("/usr/local/bin/{slug}-gateway"),
                "--config=/etc/gateway/staging.yaml",
                "--listen=:8080"
            ],
            "build": {
                "service": format!("svc-{slug}-gateway"),
                "go_version": "go1.23.4",
                "git_sha": hex::encode(&ctx.keys.mirage_hmac(b"debug-sha", slug.as_bytes())[..6]),
            },
            "memstats": {
                "Alloc": 18_432_912u64,
                "TotalAlloc": 914_220_112u64,
                "Sys": 42_991_616u64,
                "NumGC": 148u32,
            },
            "routes": {
                "registry_manifest": hub,
                "metrics_namespace": format!("{slug}_gw_v2"),
            }
        }),
        None,
    )
}

fn render_actuator_env(
    ctx: &SinkContext,
    slug: &str,
    payload: &BreadcrumbPayload,
    year: i32,
) -> TrapResponse {
    let hub_tok = ctx
        .keys
        .seal_breadcrumb_stable(payload, b"actuator-env-hub");
    let hub = ctx.hub_url(&hub_tok);
    TrapResponse {
        status: 200,
        content_type: "application/vnd.spring-boot.actuator.v3+json; charset=utf-8",
        extra_headers: vec![],
        body: serde_json::to_string_pretty(&json!({
            "activeProfiles": ["staging", "eu-central-1"],
            "propertySources": [
                {
                    "name": "applicationConfig: [classpath:/application-staging.yml]",
                    "properties": {
                        "spring.application.name": { "value": format!("{slug}-billing-gateway") },
                        "gateway.internal.registryPath": { "value": hub },
                        "gateway.internal.dbHost": { "value": format!("pg-billing-ro.{slug}.internal") },
                        "gateway.internal.dbPassword": { "value": "******" },
                        "gateway.kms.keyLabel": { "value": format!("kms-{slug}-audit-{year}") }
                    }
                }
            ]
        }))
        .unwrap_or_default(),
        timing_delay_ms: None,
    }
}

fn render_api_config(ctx: &SinkContext, slug: &str, payload: &BreadcrumbPayload) -> TrapResponse {
    let hub_tok = ctx.keys.seal_breadcrumb_stable(payload, b"api-config-hub");
    let hub = ctx.hub_url(&hub_tok);
    TrapResponse::json(
        200,
        &json!({
            "env": "staging",
            "region": "eu-central-1",
            "service_domain": format!("{slug}.internal"),
            "api_base": ctx.identity.base_prefix,
            "schema_manifest": hub,
            "features": {
                "graphql_apq": true,
                "step_up_audit": true,
                "webhook_preview_dry_run": true
            }
        }),
        None,
    )
}
