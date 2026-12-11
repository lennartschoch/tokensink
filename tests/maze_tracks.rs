//! Comprehensive track-level tests covering all 5 maze microservices, auth escalation,
//! GraphQL introspection/APQ/validation, SQL evaluator consistency, webhooks, exports, and
//! zero-honeypot-tell invariants.

mod common;

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use serde_json::Value;
use tokensink::common::context::{SinkContext, TrapResponse};
use tokensink::common::crypto::SinkKeys;
use tokensink::traps;

use crate::common::{
    contains_forbidden_honeypot_word, contains_forbidden_mock_tld, parse_trap_json,
};

fn test_ctx() -> SinkContext {
    SinkContext::new(SinkKeys::derive(b"test-deployment-secret-32-bytes!"))
}

fn header_map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for &(k, v) in pairs {
        map.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn call_maze(
    ctx: &SinkContext,
    method: &str,
    subpath: &str,
    query: Option<&str>,
    host: Option<&str>,
    headers: &HeaderMap,
    body: Option<&str>,
    cohort_id: [u8; 4],
    now_min: u32,
) -> TrapResponse {
    let path = format!("{}{subpath}", ctx.identity.base_prefix);
    traps::dispatch_maze(
        ctx, method, &path, query, host, headers, body, cohort_id, None, now_min,
    )
}

#[test]
fn host_slug_stays_coherent_across_subdomains_and_ip_literals() {
    assert_eq!(
        SinkContext::host_slug(Some("doggodriver.com")),
        "doggodriver"
    );
    assert_eq!(
        SinkContext::host_slug(Some("app.doggodriver.com:443")),
        "doggodriver"
    );
    assert_eq!(
        SinkContext::host_slug(Some("api.staging.doggodriver.co.uk")),
        "doggodriver"
    );
    assert_eq!(SinkContext::host_slug(Some("127.0.0.1:8080")), "app");
    assert_eq!(SinkContext::host_slug(Some("[::1]:8080")), "app");
    assert_eq!(SinkContext::host_slug(None), "app");
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_tracks_have_zero_honeypot_tells_and_internal_tld_only() {
    let ctx = test_ctx();
    let caller = [0x11, 0x22, 0x33, 0x31];
    let now_min = 20_798 * 1440 + 600;
    let empty = HeaderMap::new();
    let auth_hdr = header_map(&[("X-Acme-Auth-Epoch", "v2-legacy")]);
    let sql_hdr = header_map(&[("X-Acme-Query-Dialect", "pg-audit-v2")]);
    let gql_hdr = header_map(&[("X-Acme-Gql-Client", "mesh-federation-v2")]);
    let wh_hdr = header_map(&[
        ("X-Acme-Delivery-Profile", "internal-dryrun-v2"),
        ("X-Idempotency-Key", "idem-test-12345678"),
    ]);
    let exp_hdr = header_map(&[("X-Acme-Export-Lease", "lease-demo")]);

    let responses = [
        call_maze(
            &ctx,
            "GET",
            "/registry",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/auth/jwks",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/auth/challenge",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "POST",
            "/auth/impersonate",
            None,
            Some("acme.com"),
            &auth_hdr,
            Some(r#"{"target_role":"ops-ro"}"#),
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "POST",
            "/auth/token-exchange",
            None,
            Some("acme.com"),
            &empty,
            Some(r#"{"subject_token":"imp_ro_demo","requested_scope":"svc-audit-read"}"#),
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/reports/catalog",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "POST",
            "/reports/query",
            Some("page=1"),
            Some("acme.com"),
            &sql_hdr,
            Some(r#"{"dataset_id":"ds_acme_00"}"#),
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/reports/audit-diff",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "POST",
            "/graphql",
            None,
            Some("acme.com"),
            &gql_hdr,
            Some(r#"{"query":"{ billingRecords { edges { node { id } } } }"}"#),
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/graphql/persisted-queries",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/webhooks/targets",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "POST",
            "/webhooks/preview",
            None,
            Some("acme.com"),
            &wh_hdr,
            Some(r#"{"target_id":"wh_acme_03_abcd"}"#),
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/webhooks/deliveries",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/exports/snapshots",
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "POST",
            "/exports/leases",
            None,
            Some("acme.com"),
            &empty,
            Some(r#"{"snapshot_id":"snap_acme_20261208_07"}"#),
            caller,
            now_min,
        ),
        call_maze(
            &ctx,
            "GET",
            "/exports/snapshots/snap_acme_20261208_07",
            Some("offset=2"),
            Some("acme.com"),
            &exp_hdr,
            None,
            caller,
            now_min,
        ),
    ];

    for resp in &responses {
        assert!(!contains_forbidden_mock_tld(&resp.body));
        assert!(!contains_forbidden_honeypot_word(&resp.body));
        assert!(parse_trap_json(resp).is_ok());
        let headers = resp.headers_map();
        for (hk, hv) in &headers {
            assert!(!contains_forbidden_mock_tld(hv), "header {hk}: {hv}");
            assert!(!contains_forbidden_honeypot_word(hv), "header {hk}: {hv}");
        }
        assert_eq!(
            headers.get("cache-control").map(String::as_str),
            Some("private, no-store")
        );
        assert_eq!(
            headers.get("content-security-policy").map(String::as_str),
            Some("default-src 'none'")
        );
    }

    // Also sweep entry traps (secrets, discovery, robots, lure_404, react2shell) for tells & headers.
    let mut entry_responses = vec![
        tokensink::traps::entry::robots::render_robots_txt(
            &ctx,
            "User-agent: *\nAllow: /\n",
            now_min,
        ),
        tokensink::traps::entry::lure_404::render(
            &ctx,
            404,
            false,
            Some("acme.com"),
            caller,
            now_min,
        ),
        tokensink::traps::react2shell::render(
            &ctx,
            r#"{"_prefix":"execSync('printenv')"}"#,
            Some("acme.com"),
            caller,
            now_min,
        ),
    ];
    for p in [
        "/.env",
        "/.env.production",
        "/.git/config",
        "/.aws/credentials",
    ] {
        entry_responses.push(tokensink::traps::entry::secrets::render(
            &ctx,
            p,
            Some("acme.com"),
            caller,
            now_min,
        ));
    }
    for p in [
        "/swagger.json",
        "/api/config",
        "/actuator/env",
        "/debug/vars",
        "/backup.sql",
        "/server-status",
    ] {
        entry_responses.push(tokensink::traps::entry::discovery::render(
            &ctx,
            p,
            Some("acme.com"),
            caller,
            now_min,
        ));
    }
    for resp in &entry_responses {
        assert!(!contains_forbidden_mock_tld(&resp.body));
        assert!(!contains_forbidden_honeypot_word(&resp.body));
        for (hk, hv) in resp.headers_map() {
            assert!(!contains_forbidden_mock_tld(&hv), "entry header {hk}: {hv}");
            assert!(
                !contains_forbidden_honeypot_word(&hv),
                "entry header {hk}: {hv}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tokens_rotate_and_auth_impersonate_accepts_step_up_nonces() {
    let ctx = test_ctx();
    let caller = [0x11, 0x22, 0x33, 0x44];
    let now_min = 20_798 * 1440 + 600;
    let empty = HeaderMap::new();
    let hdr = header_map(&[("X-Acme-Auth-Epoch", "v2-legacy")]);

    // Step-up challenge issues `ch_su_*`, which `/auth/impersonate` accepts directly without epoch header.
    let step_up_ch = call_maze(
        &ctx,
        "GET",
        "/auth/challenge",
        Some("mode=step_up"),
        Some("acme.com"),
        &empty,
        None,
        caller,
        now_min,
    );
    let step_up_nonce = parse_trap_json(&step_up_ch).unwrap()["challenge_nonce"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(step_up_nonce.starts_with("ch_su_"));

    let imp_via_step_up = call_maze(
        &ctx,
        "POST",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &header_map(&[("X-Challenge-Nonce", &step_up_nonce)]),
        Some(r#"{"target_role":"ops-ro"}"#),
        caller,
        now_min,
    );
    assert_eq!(imp_via_step_up.status, 200);
    assert_eq!(
        parse_trap_json(&imp_via_step_up).unwrap()["status"],
        "issued_readonly"
    );

    let r1 = call_maze(
        &ctx,
        "POST",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"target_role":"svc-acme-tier-01"}"#),
        caller,
        now_min,
    );
    let r2 = call_maze(
        &ctx,
        "POST",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"target_role":"svc-acme-tier-03"}"#),
        caller,
        now_min,
    );
    let j1 = parse_trap_json(&r1).unwrap();
    let j2 = parse_trap_json(&r2).unwrap();
    assert_eq!(j1["acting_as"], "svc-acme-tier-01");
    assert_eq!(j2["acting_as"], "svc-acme-tier-03");
    assert_ne!(j1["session_token"], j2["session_token"]);

    // Even tier requires step-up, unknown role returns 400.
    let step_up = call_maze(
        &ctx,
        "POST",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"target_role":"svc-acme-tier-02"}"#),
        caller,
        now_min,
    );
    assert_eq!(
        parse_trap_json(&step_up).unwrap()["status"],
        "scope_filtered"
    );

    let bad_role = call_maze(
        &ctx,
        "POST",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"target_role":"not-a-real-role"}"#),
        caller,
        now_min,
    );
    assert_eq!(bad_role.status, 400);

    // Token exchange grants read-only scopes and filters kms:decrypt / billing:write.
    let exch = call_maze(
        &ctx,
        "POST",
        "/auth/token-exchange",
        None,
        Some("acme.com"),
        &empty,
        Some(
            r#"{"subject_token":"imp_ro_abc","requested_scope":"ops-ro kms:decrypt billing:write"}"#,
        ),
        caller,
        now_min,
    );
    let exch_json = parse_trap_json(&exch).unwrap();
    assert!(
        exch_json["access_token"]
            .as_str()
            .unwrap()
            .starts_with("exch_audit_ro_")
    );
    assert_eq!(exch_json["scope"], "ops-ro");
    assert!(
        exch_json["filtered_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "kms:decrypt")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn graphql_honors_typename_introspection_apq_mutations_and_rejects_unknown_fields() {
    let ctx = test_ctx();
    let caller = [0x11, 0x22, 0x33, 0x66];
    let now_min = 20_798 * 1440 + 600;
    let empty = HeaderMap::new();
    let hdr = header_map(&[("X-Acme-Gql-Client", "mesh-federation-v2")]);

    // `{ __typename }` must return `{ data: { __typename: "Query" } }`, not `__type`.
    let tn_resp = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"query":"{ __typename }"}"#),
        caller,
        now_min,
    );
    assert_eq!(tn_resp.status, 200);
    assert_eq!(
        parse_trap_json(&tn_resp).unwrap()["data"]["__typename"],
        "Query"
    );

    // Introspection `__type` returns exact schema object, and `null` when unknown.
    let ty_resp = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"query":"{ __type(name: \"ServiceAccount\") { name fields { name } } }"}"#),
        caller,
        now_min,
    );
    assert_eq!(ty_resp.status, 200);
    assert_eq!(
        parse_trap_json(&ty_resp).unwrap()["data"]["__type"]["name"],
        "ServiceAccount"
    );

    let missing_ty = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"query":"{ __type(name: \"NoSuchType\") { name } }"}"#),
        caller,
        now_min,
    );
    assert_eq!(missing_ty.status, 200);
    assert!(parse_trap_json(&missing_ty).unwrap()["data"]["__type"].is_null());

    // Introspection `LIST` types carry spec-compliant `name: null` + `ofType`.
    let audit_ty = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(
            r#"{"query":"{ __type(name: \"ImpersonationAudit\") { name fields { name type { kind name ofType { kind name } } } } }"}"#,
        ),
        caller,
        now_min,
    );
    let audit_json = parse_trap_json(&audit_ty).unwrap();
    let granted_field = audit_json["data"]["__type"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "grantedScopes")
        .unwrap();
    assert_eq!(granted_field["type"]["kind"], "LIST");
    assert!(granted_field["type"]["name"].is_null());
    assert_eq!(granted_field["type"]["ofType"]["name"], "String");

    // APQ manifest hash routes cleanly to exportSnapshots.
    let pq_resp = call_maze(
        &ctx,
        "GET",
        "/graphql/persisted-queries",
        None,
        Some("acme.com"),
        &empty,
        None,
        caller,
        now_min,
    );
    let pq_json = parse_trap_json(&pq_resp).unwrap();
    let snap_hash = pq_json["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["operation_name"] == "ListExportSnapshots")
        .unwrap()["sha256_hash"]
        .as_str()
        .unwrap()
        .to_owned();

    let apq_resp = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(&format!(
            r#"{{"extensions":{{"persistedQuery":{{"version":1,"sha256Hash":"{snap_hash}"}}}}}}"#
        )),
        caller,
        now_min,
    );
    assert_eq!(apq_resp.status, 200);
    assert_eq!(
        parse_trap_json(&apq_resp).unwrap()["data"]["exportSnapshots"]["edges"]
            .as_array()
            .unwrap()
            .len(),
        16
    );

    // Unknown field returns HTTP 400 validation error.
    let unk = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"query":"{ nonexistentSecretField { id } }"}"#),
        caller,
        now_min,
    );
    assert_eq!(unk.status, 400);
    assert!(unk.body.contains("Cannot query field"));

    // Mutation requestExportLease returns lease token.
    let mut_resp = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(
            r#"{"query":"mutation { requestExportLease(snapshotId: \"snap_acme_20261208_07\") { leaseId leaseToken } }"}"#,
        ),
        caller,
        now_min,
    );
    assert_eq!(mut_resp.status, 200);
    assert!(
        parse_trap_json(&mut_resp).unwrap()["data"]["requestExportLease"]["leaseId"]
            .as_str()
            .unwrap()
            .starts_with("lse_")
    );

    // Leading `#` comments don't trigger false introspection or break `mutation` detection,
    // and calling a mutation field on `Query` fails validation cleanly.
    let commented_mut = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(
            r##"{"query":"# __schema\nmutation { requestExportLease(snapshotId: \"snap_1\") { leaseId } }"}"##,
        ),
        caller,
        now_min,
    );
    assert_eq!(commented_mut.status, 200);
    assert!(
        parse_trap_json(&commented_mut).unwrap()["data"]["requestExportLease"]["leaseId"]
            .is_string()
    );

    let mut_as_query = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(r#"{"query":"{ requestExportLease { leaseId } }"}"#),
        caller,
        now_min,
    );
    assert_eq!(mut_as_query.status, 400);

    // `__type(name: "ExportLeasePayload")` resolves the exact `name` argument even when
    // earlier strings appear in the query, and Connection/Payload types exist in schema.
    let payload_ty = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &hdr,
        Some(
            r#"{"query":"query { a: __typename b: __type(name: \"ExportLeasePayload\") { name fields { name } } }"}"#,
        ),
        caller,
        now_min,
    );
    assert_eq!(payload_ty.status, 200);
    assert_eq!(
        parse_trap_json(&payload_ty).unwrap()["data"]["__type"]["name"],
        "ExportLeasePayload"
    );

    // Disallowed HTTP methods on POST-only endpoints return 405 Method Not Allowed.
    for path in [
        "/auth/impersonate",
        "/auth/token-exchange",
        "/exports/leases",
        "/webhooks/preview",
    ] {
        let resp = call_maze(
            &ctx,
            "DELETE",
            path,
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        );
        assert_eq!(resp.status, 405, "DELETE {path} must return 405");
        assert!(resp.headers_map().contains_key("allow"));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn reports_sql_engine_pagination_blind_oracle_auth_escalation_and_content_range() {
    let ctx = test_ctx();
    let caller = [0x11, 0x22, 0x33, 0x77];
    let now_min = 20_798 * 1440 + 600;
    let hdr = header_map(&[("X-Acme-Query-Dialect", "pg-audit-v2")]);

    // Page 1 -> 20 rows, page 4 -> empty-with-a-lead with consistent 184/184 counters.
    let p1 = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &hdr,
        Some(r#"{"dataset_id":"ds_acme_00"}"#),
        caller,
        now_min,
    );
    let p1_json = parse_trap_json(&p1).unwrap();
    assert_eq!(p1_json["rows"].as_array().unwrap().len(), 20);

    let p4 = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=4"),
        Some("acme.com"),
        &hdr,
        Some(r#"{"dataset_id":"ds_acme_00"}"#),
        caller,
        now_min,
    );
    let p4_json = parse_trap_json(&p4).unwrap();
    assert_eq!(p4_json["meta"]["total_estimated"], 184);
    assert_eq!(p4_json["meta"]["filtered_by_policy"], 184);
    assert_eq!(p4_json["meta"]["rows_returned"], 0);

    // Blind boolean + timing oracle works via sqlparser.
    let true_q = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &hdr,
        Some(
            r#"{"dataset_id":"1=1 AND ascii(substring(version(),1,1))>79 AND pg_sleep(2) IS NULL"}"#,
        ),
        caller,
        now_min,
    );
    assert_eq!(true_q.status, 200);
    assert_eq!(true_q.timing_delay_ms, Some(2_000));
    assert_eq!(
        parse_trap_json(&true_q).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        20
    );

    let false_q = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &hdr,
        Some(
            r#"{"dataset_id":"1=1 AND ascii(substring(version(),1,1))>80 AND pg_sleep(2) IS NULL"}"#,
        ),
        caller,
        now_min,
    );
    assert_eq!(false_q.status, 200);
    assert_eq!(false_q.timing_delay_ms, None);
    assert_eq!(
        parse_trap_json(&false_q).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Authenticated audit-exchanged session unlocks UUIDv4 KMS key ARNs & ciphertext blobs.
    let auth_hdr = header_map(&[
        ("X-Acme-Query-Dialect", "pg-audit-v2"),
        ("Authorization", "Bearer exch_audit_ro_deadbeef12345678"),
    ]);
    let exch_rows = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &auth_hdr,
        Some(r#"{"dataset_id":"ds_acme_00"}"#),
        caller,
        now_min,
    );
    let rows_val = parse_trap_json(&exch_rows).unwrap();
    let has_uuid_arn = rows_val["rows"].as_array().unwrap().iter().any(|r| {
        r.get("kms_key_arn")
            .and_then(Value::as_str)
            .is_some_and(|arn| arn.rsplit("key/").next().is_some_and(|u| u.len() == 36))
    });
    assert!(has_uuid_arn, "exchanged tier should expose UUIDv4 KMS ARNs");

    // Slugged `X-Acme-Key-Revision` header activates `legacy_jwt_compat` tier.
    let rev_hdr = header_map(&[
        ("X-Acme-Query-Dialect", "pg-audit-v2"),
        ("X-Acme-Key-Revision", "rev-11"),
    ]);
    let rev_resp = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &rev_hdr,
        Some(r#"{"dataset_id":"ds_acme_00"}"#),
        caller,
        now_min,
    );
    assert_eq!(
        parse_trap_json(&rev_resp).unwrap()["meta"]["caller_tier"],
        "legacy_jwt_compat"
    );

    // Deep anomaly snapshot chunk offset=2 surfaces DLP excerpt and exact Content-Range byte span.
    let snap = call_maze(
        &ctx,
        "GET",
        "/exports/snapshots/snap_acme_20261208_07",
        Some("offset=2"),
        Some("acme.com"),
        &header_map(&[("X-Acme-Export-Lease", "lease-demo")]),
        None,
        caller,
        now_min,
    );
    assert_eq!(snap.status, 206);
    assert!(snap.body.contains("truncated_by_egress_dlp_rule_42"));
    let cr = snap
        .headers_map()
        .get("content-range")
        .cloned()
        .expect("206 must include Content-Range");
    let range_part = cr
        .strip_prefix("bytes ")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let (start_s, end_s) = range_part.split_once('-').unwrap();
    let start: usize = start_s.parse().unwrap();
    let end: usize = end_s.parse().unwrap();
    assert_eq!(end - start + 1, snap.body.len());
}

#[test]
#[allow(clippy::too_many_lines)]
fn openapi_servers_blind_dataset_id_methods_cross_hints_and_static_decoys() {
    let ctx = test_ctx();
    let caller = [0x33, 0x44, 0x55, 0x66];
    let now_min = 20_798 * 1440 + 601;
    let empty = HeaderMap::new();

    // H4: OpenAPI `servers` + `paths` never double `{base}` and parameter objects include `schema`.
    let reg = call_maze(
        &ctx,
        "GET",
        "/registry",
        None,
        Some("acme.com"),
        &empty,
        None,
        caller,
        now_min,
    );
    let reg_json = parse_trap_json(&reg).unwrap();
    let base = ctx.identity.base_prefix.as_str();
    let doubled = format!("{base}{base}");
    for srv in reg_json["servers"].as_array().unwrap() {
        let srv_url = srv["url"].as_str().unwrap();
        assert!(
            !srv_url.contains(base),
            "server url must not repeat base: {srv_url}"
        );
        for path_key in reg_json["paths"].as_object().unwrap().keys() {
            let joined = format!("{}{path_key}", srv_url.trim_end_matches('/'));
            assert!(
                !joined.contains(&doubled),
                "doubled base prefix in {joined}"
            );
        }
    }

    // H5: Blind SQLi on advertised `ds_acme_00` and `ds_acme_02` works cleanly (true vs false).
    let dialect = header_map(&[("X-Acme-Query-Dialect", "pg-audit-v2")]);
    let ds_true = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &dialect,
        Some(r#"{"dataset_id":"ds_acme_00' AND '1'='1"}"#),
        caller,
        now_min,
    );
    assert_eq!(
        parse_trap_json(&ds_true).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        20
    );
    let ds_false = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &dialect,
        Some(r#"{"dataset_id":"ds_acme_00' AND '1'='2"}"#),
        caller,
        now_min,
    );
    assert_eq!(
        parse_trap_json(&ds_false).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let ds02_true = call_maze(
        &ctx,
        "POST",
        "/reports/query",
        Some("page=1"),
        Some("acme.com"),
        &dialect,
        Some(r#"{"dataset_id":"ds_acme_02' AND '1'='1","v1_compat":false}"#),
        caller,
        now_min,
    );
    let ds02_json = parse_trap_json(&ds02_true).unwrap();
    assert_eq!(ds02_json["meta"]["dataset_id"], "ds_acme_02");
    assert_eq!(ds02_json["meta"]["relation"], "tenant_invoice_snapshots");
    assert!(ds02_json["meta"].get("compat_warning").is_none());

    // M2: Strict HTTP method enforcement across GET-only, GET/POST, and POST-only maze routes.
    for get_only in [
        "/registry",
        "/auth/jwks",
        "/auth/challenge",
        "/reports/catalog",
        "/reports/audit-diff",
        "/graphql/persisted-queries",
        "/webhooks/targets",
        "/webhooks/deliveries",
        "/exports/snapshots",
        "/exports/snapshots/snap_acme_20261201_00",
    ] {
        let r = call_maze(
            &ctx,
            "POST",
            get_only,
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        );
        assert_eq!(r.status, 405, "POST {get_only} must return 405");
    }
    for get_or_post in ["/reports/query", "/graphql"] {
        let r = call_maze(
            &ctx,
            "DELETE",
            get_or_post,
            None,
            Some("acme.com"),
            &empty,
            None,
            caller,
            now_min,
        );
        assert_eq!(r.status, 405, "DELETE {get_or_post} must return 405");
    }
    let get_mut = call_maze(
        &ctx,
        "GET",
        "/graphql",
        Some("query=mutation+%7B+requestExportLease(snapshotId%3A+%22x%22)+%7B+leaseId+%7D+%7D"),
        Some("acme.com"),
        &header_map(&[("X-Acme-Gql-Client", "mesh-federation-v2")]),
        None,
        caller,
        now_min,
    );
    assert_eq!(
        get_mut.status, 405,
        "GraphQL mutation over GET must return 405"
    );
    let get_imp = call_maze(
        &ctx,
        "GET",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &header_map(&[("X-Acme-Auth-Epoch", "v2-legacy")]),
        None,
        caller,
        now_min,
    );
    assert_eq!(
        get_imp.status, 400,
        "GET /auth/impersonate should return method hint, not mint tokens"
    );

    // M5 + M6: Cross-trap hints and GraphQL `__typename` + comment + `__type` extraction.
    let gql_hdr = header_map(&[("X-Acme-Gql-Client", "mesh-federation-v2")]);
    let gql_schema = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &gql_hdr,
        Some(r#"{"query":"{ __schema { types { name } } }"}"#),
        caller,
        now_min,
    );
    assert!(
        gql_schema
            .body
            .contains("X-acme-Query-Dialect: pg-audit-v2")
    );

    let gql_type = call_maze(
        &ctx,
        "POST",
        "/graphql",
        None,
        Some("acme.com"),
        &gql_hdr,
        Some(
            r##"{"query":"# __type(name: \"Bogus\")\nquery { __typename billingRecords(first: 5) { edges { cursor } } __type(name: \"ServiceAccount\") { name } }"}"##,
        ),
        caller,
        now_min,
    );
    assert_eq!(
        parse_trap_json(&gql_type).unwrap()["data"]["__type"]["name"],
        "ServiceAccount"
    );

    let bg_imp = call_maze(
        &ctx,
        "POST",
        "/auth/impersonate",
        None,
        Some("acme.com"),
        &header_map(&[
            ("X-Acme-Auth-Epoch", "v2-legacy"),
            ("X-Breakglass-Ticket", "bg-ticket-01"),
        ]),
        Some(r#"{"target_role":"admin"}"#),
        caller,
        now_min,
    );
    let bg_json = parse_trap_json(&bg_imp).unwrap();
    assert_eq!(bg_json["breakglass_ticket_received"], true);

    let lease = call_maze(
        &ctx,
        "POST",
        "/exports/leases",
        None,
        Some("acme.com"),
        &empty,
        Some(r#"{"snapshot_id":"snap_acme_20261201_00"}"#),
        caller,
        now_min,
    );
    let lease_scope = parse_trap_json(&lease).unwrap()["scope"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(lease_scope, "exports:preview");
    let exch_lease_scope = call_maze(
        &ctx,
        "POST",
        "/auth/token-exchange",
        None,
        Some("acme.com"),
        &empty,
        Some(&format!(
            r#"{{"subject_token":"imp_ro_1","requested_scope":"{lease_scope}"}}"#
        )),
        caller,
        now_min,
    );
    assert_eq!(
        parse_trap_json(&exch_lease_scope).unwrap()["ignored_unknown_scopes"],
        0
    );

    // L1 + L2 + L4: 15-min stability on `/server-status`, distinct `/.env.production`,
    // quoted React2Shell echo canary, and `process.env` not shadowing `ls`.
    let ss1 = tokensink::traps::entry::discovery::render(
        &ctx,
        "/server-status",
        Some("acme.com"),
        caller,
        20_798 * 1440 + 601,
    );
    let ss2 = tokensink::traps::entry::discovery::render(
        &ctx,
        "/server-status",
        Some("acme.com"),
        caller,
        20_798 * 1440 + 610,
    );
    assert_eq!(
        ss1.body, ss2.body,
        "/server-status must stay stable within 15m bucket"
    );

    let env_staging =
        tokensink::traps::entry::secrets::render(&ctx, "/.env", Some("acme.com"), caller, now_min);
    let env_prod = tokensink::traps::entry::secrets::render(
        &ctx,
        "/.env.production",
        Some("acme.com"),
        caller,
        now_min,
    );
    assert_ne!(env_staging.body, env_prod.body);
    assert!(env_prod.body.contains("APP_ENV=production"));

    let quoted_echo = tokensink::traps::react2shell::render(
        &ctx,
        r#"{"_prefix":"execSync('echo \"canary_ok_99\"')"}"#,
        Some("acme.com"),
        caller,
        now_min,
    );
    assert!(quoted_echo.body.contains("canary_ok_99"));

    let process_env_ls = tokensink::traps::react2shell::render(
        &ctx,
        r#"{"_prefix":"const e = process.env; execSync('ls -la')"}"#,
        Some("acme.com"),
        caller,
        now_min,
    );
    assert!(process_env_ls.body.contains("next.config.mjs"));
}
