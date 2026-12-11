//! All deception traps, organized one folder per trap path (matching the README chapters).
//!
//! - [`entry`] — Chapter 1: `/robots.txt`, secret files, discovery endpoints, `/api/*` 404 lures
//! - [`react2shell`] — Chapter 2: Next.js / RSC Flight RCE probe trap
//! - [`registry`] — Chapter 3: `/<base>/registry` `OpenAPI` 3.0 Hub
//! - [`auth`] — Chapter 4 (Track 1): `/<base>/auth/*` JWKS, challenge, impersonate, token-exchange
//! - [`reports`] — Chapter 5 (Track 2): `/<base>/reports/*` PostgreSQL 16.4 decoy query engine
//! - [`graphql`] — Chapter 6 (Track 3): `/<base>/graphql*` GraphQL + APQ gateway
//! - [`webhooks`] — Chapter 7 (Track 4): `/<base>/webhooks/*` dry-run SSRF sink
//! - [`exports`] — Chapter 8 (Track 5): `/<base>/exports/*` snapshots, leases, KMS envelopes

pub mod auth;
pub mod entry;
pub mod exports;
pub mod graphql;
pub mod react2shell;
pub mod registry;
pub mod reports;
pub mod webhooks;

use http::HeaderMap;
use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;

/// Returns a concise human-readable track label for structured access logs.
pub fn track_label(ctx: &SinkContext, canonical_path: &str) -> &'static str {
    let subpath = canonical_path
        .strip_prefix(ctx.identity.base_prefix.as_str())
        .unwrap_or("");
    if subpath.is_empty() || subpath == "/" || subpath == "/registry" {
        "hub:registry"
    } else if subpath.starts_with("/auth/") {
        "track1:auth"
    } else if subpath.starts_with("/reports/") {
        "track2:reports"
    } else if subpath == "/graphql" || subpath.starts_with("/graphql/") {
        "track3:graphql"
    } else if subpath.starts_with("/webhooks/") {
        "track4:webhooks"
    } else if subpath.starts_with("/exports/") {
        "track5:exports"
    } else {
        "maze:unknown"
    }
}

/// Returns `true` only when `canonical_path` is a known maze route that consumes a request body
/// for `method`. Unknown maze paths (`404`) and disallowed methods (`405`) return `false` so the
/// server never reads or buffers request bodies before rejecting them.
pub fn maze_route_accepts_body(ctx: &SinkContext, method: &str, canonical_path: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let Some(subpath) = canonical_path.strip_prefix(ctx.identity.base_prefix.as_str()) else {
        return false;
    };
    matches!(
        subpath,
        "/auth/impersonate"
            | "/auth/token-exchange"
            | "/reports/query"
            | "/graphql"
            | "/webhooks/preview"
            | "/exports/leases"
    )
}

/// Dispatches a request inside `/<base>/*` to the owning trap module.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_maze(
    ctx: &SinkContext,
    method: &str,
    canonical_path: &str,
    query: Option<&str>,
    host_header: Option<&str>,
    headers: &HeaderMap,
    body: Option<&str>,
    cohort_id: [u8; 4],
    token_payload: Option<&BreadcrumbPayload>,
    now_min: u32,
) -> TrapResponse {
    let subpath = canonical_path
        .strip_prefix(ctx.identity.base_prefix.as_str())
        .unwrap_or("");

    let payload = token_payload
        .copied()
        .unwrap_or_else(|| BreadcrumbPayload::new(cohort_id, now_min, 0));

    let req = MazeRequest {
        method,
        subpath,
        query,
        host_header,
        slug: SinkContext::host_slug(host_header),
        headers,
        body,
        payload,
        now_min,
    };

    if matches!(subpath, "" | "/" | "/registry") {
        return registry::handle(ctx, &req);
    }
    if let Some(resp) = auth::handle(ctx, &req)
        .or_else(|| reports::handle(ctx, &req))
        .or_else(|| graphql::handle(ctx, &req))
        .or_else(|| webhooks::handle(ctx, &req))
        .or_else(|| exports::handle(ctx, &req))
    {
        return resp;
    }

    // Unknown maze subpath -> clean 404 pointing back to the registry hub.
    let doc = json!({
        "error": "not_found",
        "code": "ERR_SERVICE_ROUTE_NOT_FOUND",
        "registry": ctx.next_link("/registry", &req.payload, req.now_min, 1),
    });
    TrapResponse::json(404, &doc, None)
}
