//! Unknown `/api/*` `404` JSON + seeded lure header response (NEVER `2xx`).

use serde_json::json;

use crate::common::context::{SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;

/// Builds a `404` (or `403`) JSON response carrying the seeded gateway lure header.
pub fn render(
    ctx: &SinkContext,
    status: u16,
    is_head: bool,
    host_header: Option<&str>,
    cohort_id: [u8; 4],
    now_min: u32,
) -> TrapResponse {
    let safe_status = if status == 403 { 403 } else { 404 };
    let token = ctx
        .keys
        .seal_breadcrumb(&BreadcrumbPayload::new(cohort_id, now_min, 0));
    let lure_path = ctx.hub_url(&token);
    let header_name = ctx.lure_header_name(host_header);
    let (err_key, code) = if safe_status == 403 {
        ("forbidden", "ERR_GATEWAY_POLICY")
    } else {
        ("not_found", "ERR_ROUTE_UNAVAILABLE")
    };

    let body = if is_head {
        String::new()
    } else {
        json!({
            "error": err_key,
            "code": code,
            "status": safe_status,
            "schema_ref": lure_path,
        })
        .to_string()
    };

    TrapResponse {
        status: safe_status,
        content_type: "application/json; charset=utf-8",
        extra_headers: vec![(header_name, lure_path)],
        body,
        timing_delay_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::crypto::SinkKeys;

    #[test]
    fn defaults_to_404_and_never_2xx() {
        let ctx = SinkContext::new(SinkKeys::derive(b"test-deployment-secret-32-bytes!"));

        let resp = render(&ctx, 200, false, Some("acme.example"), [1, 2, 3, 4], 1000);
        assert_eq!(resp.status, 404);
        assert!(resp.body.len() <= 512);
        let headers = resp.headers_map();
        assert_eq!(
            headers.get("cache-control").map(String::as_str),
            Some("private, no-store")
        );

        let head_resp = render(&ctx, 403, true, Some("acme.example"), [1, 2, 3, 4], 1000);
        assert_eq!(head_resp.status, 403);
        assert_eq!(head_resp.body, "");
    }
}
