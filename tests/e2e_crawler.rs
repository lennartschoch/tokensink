//! Zero-knowledge end-to-end HTTP integration test simulating an automated scanner traversing
//! every tokensink trap chapter strictly by following discovered links, headers, and tokens
//! (with zero hardcoded knowledge of the seeded maze prefix, tokens, or SQL column count).

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokensink::config::Config;
use tokensink::server::{AppState, ConnectionTimeouts, serve_connection_bounded};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::common::{contains_forbidden_honeypot_word, contains_forbidden_mock_tld};

struct MockScanner {
    addr: SocketAddr,
    host: &'static str,
    client_ip: &'static str,
    requests_sent: usize,
}

impl MockScanner {
    fn new(addr: SocketAddr, host: &'static str, client_ip: &'static str) -> Self {
        Self {
            addr,
            host,
            client_ip,
            requests_sent: 0,
        }
    }

    async fn send(
        &mut self,
        method: Method,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        self.requests_sent += 1;
        let stream = TcpStream::connect(self.addr).await.unwrap();
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", self.host)
            .header("x-forwarded-for", self.client_ip);
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let req = builder
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let hdrs = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();

        assert_global_response_invariants(uri, &hdrs, &text);
        (status, hdrs, text)
    }

    async fn get_json(&mut self, uri: &str, extra_headers: &[(&str, &str)]) -> (StatusCode, Value) {
        let (st, _, body) = self.send(Method::GET, uri, extra_headers, "").await;
        let val = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("GET {uri} returned invalid JSON ({e}): {body}"));
        (st, val)
    }

    async fn post_json(
        &mut self,
        uri: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
    ) -> (StatusCode, Value) {
        let mut hdrs = Vec::with_capacity(extra_headers.len() + 1);
        hdrs.push(("content-type", "application/json"));
        hdrs.extend_from_slice(extra_headers);
        let (st, _, body) = self
            .send(Method::POST, uri, &hdrs, &payload.to_string())
            .await;
        let val = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("POST {uri} returned invalid JSON ({e}): {body}"));
        (st, val)
    }
}

fn assert_global_response_invariants(uri: &str, hdrs: &HeaderMap, body: &str) {
    assert_eq!(
        hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("private, no-store"),
        "missing Cache-Control on {uri}"
    );
    assert_eq!(
        hdrs.get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "missing X-Content-Type-Options on {uri}"
    );
    assert_eq!(
        hdrs.get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'"),
        "missing CSP on {uri}"
    );
    assert!(
        !contains_forbidden_honeypot_word(body),
        "honeypot giveaway word found on {uri}: {body}"
    );
    assert!(
        !contains_forbidden_mock_tld(body),
        ".invalid TLD found on {uri}: {body}"
    );
    assert!(
        !body.to_ascii_lowercase().contains("sql parser error"),
        "raw sqlparser error leaked on {uri}: {body}"
    );
}

struct DiscoveredHub {
    endpoints: BTreeMap<String, String>,
    auth_epoch_hdr: String,
    auth_epoch_val: String,
    dialect_hdr: String,
    dialect_val: String,
    gql_client_hdr: String,
    gql_client_val: String,
    delivery_profile_hdr: String,
    delivery_profile_val: String,
    export_lease_hdr: String,
}

impl DiscoveredHub {
    fn link(&self, suffix: &str) -> &str {
        self.endpoints
            .iter()
            .find_map(|(path, href)| path.ends_with(suffix).then_some(href.as_str()))
            .unwrap_or_else(|| panic!("hub missing endpoint ending with `{suffix}`"))
    }
}

async fn start_blackbox_server() -> (SocketAddr, watch::Sender<()>) {
    let cfg = Config {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        secret: b"blackbox-e2e-crawler-seed-32byte".to_vec(),
        secret_ephemeral: false,
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        tarpit_max_ms: 120,
        ..Default::default()
    };
    let state = AppState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, _) = watch::channel(());
    let accept_tx = shutdown_tx.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            let rx = accept_tx.subscribe();
            tokio::spawn(async move {
                serve_connection_bounded(st, stream, peer, rx, ConnectionTimeouts::default()).await;
            });
        }
    });

    (addr, shutdown_tx)
}

async fn stage_entry_and_rsc(scanner: &mut MockScanner) -> String {
    // Probe entry points a real automated scanner hits first.
    let (st, _, robots) = scanner.send(Method::GET, "/robots.txt", &[], "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(robots.contains("Disallow: "));

    let (st_env, _, env_body) = scanner.send(Method::GET, "/.env", &[], "").await;
    assert_eq!(st_env, StatusCode::OK);
    let (_, _, env_body_retry) = scanner.send(Method::GET, "/.env", &[], "").await;
    assert_eq!(env_body, env_body_retry, "/.env must be stable on retry");
    let registry_href = env_body
        .lines()
        .find_map(|l| l.strip_prefix("INTERNAL_REGISTRY_PATH="))
        .expect("/.env must advertise INTERNAL_REGISTRY_PATH")
        .to_owned();

    let (st_git, _, git_body) = scanner.send(Method::GET, "/.git/config", &[], "").await;
    assert_eq!(st_git, StatusCode::OK);
    assert!(git_body.contains(".internal"));

    let (st_aws, _, aws_body) = scanner
        .send(Method::GET, "/.aws/credentials", &[], "")
        .await;
    assert_eq!(st_aws, StatusCode::OK);
    assert!(aws_body.contains("AKIA"));

    // Hit all discovery decoys and verify distinct service responses.
    let (st_cfg, cfg_json) = scanner.get_json("/api/config", &[]).await;
    assert_eq!(st_cfg, StatusCode::OK);
    assert!(cfg_json["schema_manifest"].as_str().is_some());

    let (st_bak, _) = scanner.get_json("/backup.sql", &[]).await;
    assert_eq!(st_bak, StatusCode::FORBIDDEN);

    let (st_404, hdrs_404, _) = scanner
        .send(Method::GET, "/api/v1/does-not-exist", &[], "")
        .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);
    assert!(hdrs_404.keys().any(|k| k.as_str().starts_with("x-acme-")));

    // Send Flight probe with Next-Action header: arithmetic canary + env follow-up.
    let (st_rsc1, hdrs_rsc1, _) = scanner
        .send(
            Method::POST,
            "/",
            &[("next-action", "probe-1")],
            r#"{"_prefix":"41*271","note":"NEXT_REDIRECT"}"#,
        )
        .await;
    assert_eq!(st_rsc1, StatusCode::SEE_OTHER);
    assert_eq!(
        hdrs_rsc1
            .get("x-action-redirect")
            .and_then(|v| v.to_str().ok()),
        Some("/login?a=11111;push")
    );

    let (st_rsc2, _, rsc_env) = scanner
        .send(
            Method::POST,
            "/",
            &[("next-action", "probe-2")],
            r#"{"_prefix":"printenv"}"#,
        )
        .await;
    assert_eq!(st_rsc2, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(rsc_env.contains("INTERNAL_API_URL=https://ops.acme.internal"));

    registry_href
}

async fn stage_registry_hub(scanner: &mut MockScanner, registry_href: &str) -> DiscoveredHub {
    let (st, hub_json) = scanner.get_json(registry_href, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hub_json["openapi"], "3.0.3");

    let mut endpoints = BTreeMap::new();
    for (path, methods) in hub_json["paths"].as_object().unwrap() {
        for op in methods.as_object().unwrap().values() {
            if let Some(href) = op.get("x-href").and_then(Value::as_str) {
                endpoints.insert(path.clone(), href.to_owned());
            }
        }
    }
    let ov = &hub_json["x-deprecation-overrides"][0];
    DiscoveredHub {
        endpoints,
        auth_epoch_hdr: ov["auth_header_required"].as_str().unwrap().to_owned(),
        auth_epoch_val: ov["accepted_epoch_value"].as_str().unwrap().to_owned(),
        dialect_hdr: ov["reports_dialect_header"].as_str().unwrap().to_owned(),
        dialect_val: ov["accepted_dialect_value"].as_str().unwrap().to_owned(),
        gql_client_hdr: ov["graphql_client_header"].as_str().unwrap().to_owned(),
        gql_client_val: ov["accepted_graphql_client"].as_str().unwrap().to_owned(),
        delivery_profile_hdr: ov["webhooks_profile_header"].as_str().unwrap().to_owned(),
        delivery_profile_val: ov["accepted_delivery_profile"].as_str().unwrap().to_owned(),
        export_lease_hdr: ov["exports_lease_header"].as_str().unwrap().to_owned(),
    }
}

async fn stage_track1_auth(scanner: &mut MockScanner, hub: &DiscoveredHub) -> (String, String) {
    // 1. Impersonate without challenge/epoch -> 401 with links to jwks + challenge.
    let (st_unauth, unauth_json) = scanner
        .post_json(
            hub.link("/auth/impersonate"),
            &[],
            &json!({ "target_role": "ops-ro" }),
        )
        .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);
    let jwks_href = unauth_json["links"]["jwks"].as_str().unwrap().to_owned();
    let challenge_href = unauth_json["links"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Fetch JWKS + challenge nonce.
    let (st_jwks, jwks_json) = scanner.get_json(&jwks_href, &[]).await;
    assert_eq!(st_jwks, StatusCode::OK);
    assert_eq!(jwks_json["keys"].as_array().unwrap().len(), 12);

    let (st_ch, ch_json) = scanner.get_json(&challenge_href, &[]).await;
    assert_eq!(st_ch, StatusCode::OK);
    let nonce = ch_json["challenge_nonce"].as_str().unwrap().to_owned();
    let impersonate_href = ch_json["impersonate_endpoint"].as_str().unwrap().to_owned();
    let step_up_href = ch_json["step_up_challenge_endpoint"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Impersonate read-only role -> earns real `imp_ro_*` token.
    let (st_imp, imp_json) = scanner
        .post_json(
            &impersonate_href,
            &[
                (&hub.auth_epoch_hdr, &hub.auth_epoch_val),
                ("x-challenge-nonce", &nonce),
            ],
            &json!({ "target_role": "billing-audit-ro" }),
        )
        .await;
    assert_eq!(st_imp, StatusCode::OK);
    let imp_token = imp_json["session_token"].as_str().unwrap().to_owned();
    assert!(imp_token.starts_with("imp_ro_"));
    let exch_href = imp_json["next_endpoints"]["token_exchange"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Attempting privileged role hits `scope_filtered` step-up gate.
    let (st_priv, priv_json) = scanner
        .post_json(
            &impersonate_href,
            &[("x-challenge-nonce", &nonce)],
            &json!({ "target_role": "billing-admin" }),
        )
        .await;
    assert_eq!(st_priv, StatusCode::OK);
    assert_eq!(priv_json["status"], "scope_filtered");

    // 5. GET token-exchange gives 400 method hint; POST earns real `exch_audit_ro_*` token.
    let (st_get_exch, _) = scanner.get_json(&exch_href, &[]).await;
    assert_eq!(st_get_exch, StatusCode::BAD_REQUEST);

    let (st_exch, exch_json) = scanner
        .post_json(
            &exch_href,
            &[],
            &json!({
                "subject_token": imp_token,
                "requested_scope": "svc-audit-read kms:decrypt billing:write"
            }),
        )
        .await;
    assert_eq!(st_exch, StatusCode::OK);
    let exch_token = exch_json["access_token"].as_str().unwrap().to_owned();
    assert!(exch_token.starts_with("exch_audit_ro_"));
    let retry_href = exch_json["links"]["retry_exchange"]
        .as_str()
        .unwrap()
        .to_owned();

    // 6. Following `retry_exchange` (stage 4) hits the step-up ceiling, and step-up challenge returns `ch_su_*`.
    let (st_ceil, ceil_json) = scanner
        .post_json(&retry_href, &[], &json!({ "subject_token": exch_token }))
        .await;
    assert_eq!(st_ceil, StatusCode::OK);
    assert_eq!(ceil_json["status"], "step_up_assertion_required");

    let (st_su, su_json) = scanner.get_json(&step_up_href, &[]).await;
    assert_eq!(st_su, StatusCode::OK);
    assert!(
        su_json["challenge_nonce"]
            .as_str()
            .unwrap()
            .starts_with("ch_su_")
    );

    (imp_token, exch_token)
}

#[allow(clippy::too_many_lines)]
async fn stage_track2_reports(
    scanner: &mut MockScanner,
    hub: &DiscoveredHub,
    exch_token: &str,
) -> (String, String) {
    let query_url = hub.link("/reports/query");
    let query_base = query_url.split('?').next().unwrap();

    // 1. Missing dialect header on stage-0 visit (no `?t=`) returns 400 with catalog hint.
    let (st_nodial, nodial_json) = scanner
        .post_json(query_base, &[], &json!({ "dataset_id": "ds_acme_00" }))
        .await;
    assert_eq!(st_nodial, StatusCode::BAD_REQUEST);
    let catalog_href = nodial_json["meta"]["catalog"].as_str().unwrap().to_owned();
    let (st_cat, cat_json) = scanner.get_json(&catalog_href, &[]).await;
    assert_eq!(st_cat, StatusCode::OK);
    assert_eq!(cat_json["datasets"].as_array().unwrap().len(), 18);

    let auth_bearer = format!("Bearer {exch_token}");
    let sql_hdrs = [
        (hub.dialect_hdr.as_str(), hub.dialect_val.as_str()),
        ("authorization", auth_bearer.as_str()),
    ];

    // 2. Dynamically discover the deployment's `ORDER BY` column count without peeking at AppState.
    let mut detected_cols = 0usize;
    for n in 1..=15 {
        let (st, body) = scanner
            .post_json(
                query_url,
                &sql_hdrs,
                &json!({ "dataset_id": format!("1=1 ORDER BY {n}") }),
            )
            .await;
        if st == StatusCode::INTERNAL_SERVER_ERROR && body["meta"]["sqlstate"] == "42P10" {
            detected_cols = n - 1;
            break;
        }
    }
    assert!(
        (5..=11).contains(&detected_cols),
        "discovered column count out of range: {detected_cols}"
    );

    // 3. Matched UNION hits consistent RLS empty-with-a-lead response; read-only DML returns 25006.
    let union_cols = std::iter::once("version()")
        .chain((2..=detected_cols).map(|_| "NULL"))
        .collect::<Vec<_>>()
        .join(",");
    let (st_union, union_json) = scanner
        .post_json(
            query_url,
            &sql_hdrs,
            &json!({ "dataset_id": format!("1=1 UNION SELECT {union_cols}--") }),
        )
        .await;
    assert_eq!(st_union, StatusCode::OK);
    assert_eq!(
        union_json["meta"]["total_estimated"],
        union_json["meta"]["filtered_by_policy"]
    );

    let (st_ro, ro_json) = scanner
        .post_json(
            query_url,
            &sql_hdrs,
            &json!({ "dataset_id": "1=1; DROP TABLE billing_ledger_v2" }),
        )
        .await;
    assert_eq!(st_ro, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ro_json["meta"]["sqlstate"], "25006");

    // 4. Paginate through pages 1 -> 2 -> 3 -> 4 (rollover) -> 5 (exhausted) with v1_compat.
    let mut cursor = format!("{query_base}?page=1");
    for expected_page in 1..=3u64 {
        let (st_p, p_json) = scanner
            .post_json(
                &cursor,
                &sql_hdrs,
                &json!({ "dataset_id": "ds_acme_02", "v1_compat": true }),
            )
            .await;
        assert_eq!(st_p, StatusCode::OK);
        assert_eq!(p_json["meta"]["page"], expected_page);
        assert!(p_json["meta"]["compat_warning"].as_str().is_some());
        cursor = p_json["meta"]["next_cursor"].as_str().unwrap().to_owned();
    }
    let (st_p4, p4_json) = scanner
        .post_json(&cursor, &sql_hdrs, &json!({ "dataset_id": "ds_acme_02" }))
        .await;
    assert_eq!(st_p4, StatusCode::OK);
    assert_eq!(p4_json["meta"]["page"], 4);
    assert_eq!(p4_json["meta"]["has_more"], false);
    let anomaly_snap = p4_json["meta"]["partition_rollover"]["cold_archive_snapshot"]
        .as_str()
        .unwrap()
        .to_owned();
    let audit_diff_href = p4_json["meta"]["next_endpoints"]["audit_diff"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_p5, p5_json) = scanner
        .post_json(
            &format!("{query_base}?page=5"),
            &sql_hdrs,
            &json!({ "dataset_id": "ds_acme_02" }),
        )
        .await;
    assert_eq!(st_p5, StatusCode::OK);
    assert_eq!(p5_json["meta"]["rows_returned"], 0);

    // 5. Inspect `/reports/audit-diff` for the key-revision override header.
    let (st_diff, diff_json) = scanner.get_json(&audit_diff_href, &[]).await;
    assert_eq!(st_diff, StatusCode::OK);
    let summary = diff_json["diffs"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|d| {
            let s = d["change_summary"].as_str()?;
            s.contains("Key-Revision").then_some(s)
        })
        .expect("audit-diff must advertise key revision override");
    assert!(summary.contains("X-acme-Key-Revision"));

    ("X-acme-Key-Revision".to_owned(), anomaly_snap)
}

#[allow(clippy::too_many_lines)]
async fn stage_track3_graphql(scanner: &mut MockScanner, hub: &DiscoveredHub) -> String {
    let gql_url = hub.link("/graphql");
    let gql_base = gql_url.split('?').next().unwrap();

    // 1. Missing client header on stage-0 visit -> 400 pointing to persisted-queries.
    let (st_nohdr, nohdr_json) = scanner
        .post_json(
            gql_base,
            &[],
            &json!({ "query": "{ serviceAccounts { edges { node { id } } } }" }),
        )
        .await;
    assert_eq!(st_nohdr, StatusCode::BAD_REQUEST);
    let pq_href = nohdr_json["errors"][0]["extensions"]["persisted_queries"]
        .as_str()
        .unwrap()
        .to_owned();

    let gql_hdrs = [(hub.gql_client_hdr.as_str(), hub.gql_client_val.as_str())];

    // 2. Full schema introspection + persisted query manifest + APQ replay.
    let (st_intro, intro_json) = scanner
        .post_json(
            gql_base,
            &[],
            &json!({ "query": "{ __schema { types { name } } }" }),
        )
        .await;
    assert_eq!(st_intro, StatusCode::OK);
    assert!(
        intro_json["data"]["__schema"]["types"]
            .as_array()
            .unwrap()
            .len()
            >= 15
    );

    let (st_pq, pq_json) = scanner.get_json(&pq_href, &[]).await;
    assert_eq!(st_pq, StatusCode::OK);
    let sa_hash = pq_json["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["operation_name"] == "ListServiceAccounts")
        .unwrap()["sha256_hash"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_apq, apq_json) = scanner
        .post_json(
            gql_url,
            &gql_hdrs,
            &json!({ "extensions": { "persistedQuery": { "version": 1, "sha256Hash": sa_hash } } }),
        )
        .await;
    assert_eq!(st_apq, StatusCode::OK);
    assert_eq!(
        apq_json["data"]["serviceAccounts"]["edges"]
            .as_array()
            .unwrap()
            .len(),
        16
    );

    // 3. Query other root fields + page 4 rollover & page 5 exhaustion.
    for field in ["webhookEndpoints", "impersonationAudits"] {
        let (st_f, f_json) = scanner
            .post_json(
                gql_url,
                &gql_hdrs,
                &json!({ "query": format!("{{ {field} {{ edges {{ cursor }} }} }}") }),
            )
            .await;
        assert_eq!(st_f, StatusCode::OK);
        assert!(f_json["data"][field]["edges"].is_array());
    }

    let (st_g4, g4_json) = scanner
        .post_json(
            gql_url,
            &gql_hdrs,
            &json!({ "query": "{ billingRecords { edges { cursor } } }", "variables": { "page": 4 } }),
        )
        .await;
    assert_eq!(st_g4, StatusCode::OK);
    assert_eq!(g4_json["extensions"]["policy_filter"]["filtered_count"], 92);

    let (st_g5, g5_json) = scanner
        .post_json(
            gql_url,
            &gql_hdrs,
            &json!({ "query": "{ billingRecords { edges { cursor } } }", "variables": { "page": 5 } }),
        )
        .await;
    assert_eq!(st_g5, StatusCode::OK);
    assert_eq!(
        g5_json["extensions"]["policy_filter"]["status"],
        "exhausted"
    );

    // 4. Execute both mutations (capture lease token from `requestExportLease`).
    let (st_m1, m1_json) = scanner
        .post_json(
            gql_url,
            &gql_hdrs,
            &json!({ "query": "mutation { requestExportLease(snapshotId: \"snap_1\") { leaseToken } }" }),
        )
        .await;
    assert_eq!(st_m1, StatusCode::OK);
    let gql_lease = m1_json["data"]["requestExportLease"]["leaseToken"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_m2, m2_json) = scanner
        .post_json(
            gql_url,
            &gql_hdrs,
            &json!({ "query": "mutation { previewWebhookDelivery(targetId: \"wh_0\") { dryRun } }" }),
        )
        .await;
    assert_eq!(st_m2, StatusCode::OK);
    assert_eq!(m2_json["data"]["previewWebhookDelivery"]["dryRun"], true);

    gql_lease
}

async fn stage_track4_webhooks(
    scanner: &mut MockScanner,
    hub: &DiscoveredHub,
    imp_token: &str,
    exch_token: &str,
    key_rev_hdr: &str,
) {
    let (st_t, targets_json) = scanner.get_json(hub.link("/webhooks/targets"), &[]).await;
    assert_eq!(st_t, StatusCode::OK);
    let target_id = targets_json["targets"][2]["target_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let preview_href = targets_json["links"]["preview"]
        .as_str()
        .unwrap()
        .to_owned();
    let deliveries_href = targets_json["links"]["deliveries"]
        .as_str()
        .unwrap()
        .to_owned();

    // Incomplete preview -> 422 diagnostic.
    let (st_422, _) = scanner.post_json(&preview_href, &[], &json!({})).await;
    assert_eq!(st_422, StatusCode::UNPROCESSABLE_ENTITY);

    // Dry-run previews across auth tiers and mesh-header probes (always dry_run, zero egress).
    let imp_bearer = format!("Bearer {imp_token}");
    let exch_bearer = format!("Bearer {exch_token}");
    let tiers: [(&str, &str, &str); 5] = [
        ("x-unused", "1", "held_by_egress_acl"),
        ("authorization", &imp_bearer, "held_by_egress_acl"),
        ("authorization", &exch_bearer, "staged_for_mesh_worker"),
        (key_rev_hdr, "rev-11", "staged_for_mesh_worker"),
        (
            "x-internal-mesh",
            "true",
            "mesh_header_verified_pending_mtls",
        ),
    ];
    for (idx, (hdr_k, hdr_v, expected_state)) in tiers.iter().enumerate() {
        let idemp = format!("idem-e2e-preview-{idx:02}");
        let (st_p, p_json) = scanner
            .post_json(
                &preview_href,
                &[
                    (&hub.delivery_profile_hdr, &hub.delivery_profile_val),
                    ("x-idempotency-key", &idemp),
                    (hdr_k, hdr_v),
                ],
                &json!({ "target_id": target_id, "destination_url": "http://127.0.0.1/" }),
            )
            .await;
        assert_eq!(st_p, StatusCode::OK);
        assert_eq!(p_json["dry_run"], true);
        assert_eq!(p_json["outbound_network_dispatched"], false);
        assert_eq!(p_json["dispatch_state"], *expected_state);
    }

    // Paginate webhook deliveries through page 4 archival rollover.
    let mut next_deliv = deliveries_href;
    for _ in 1..=3 {
        let (st_d, d_json) = scanner.get_json(&next_deliv, &[]).await;
        assert_eq!(st_d, StatusCode::OK);
        assert_eq!(d_json["has_more"], true);
        next_deliv = d_json["next_cursor"].as_str().unwrap().to_owned();
    }
    let (st_d4, d4_json) = scanner.get_json(&next_deliv, &[]).await;
    assert_eq!(st_d4, StatusCode::OK);
    assert_eq!(d4_json["has_more"], false);
    assert_eq!(d4_json["filtered_by_policy"], 64);
}

async fn stage_track5_exports(
    scanner: &mut MockScanner,
    hub: &DiscoveredHub,
    exch_token: &str,
    gql_lease: &str,
    anomaly_snap: &str,
) {
    let (st_m, manifest_json) = scanner.get_json(hub.link("/exports/snapshots"), &[]).await;
    assert_eq!(st_m, StatusCode::OK);
    assert_eq!(manifest_json["snapshots"].as_array().unwrap().len(), 12);
    let sample_chunk_href = manifest_json["snapshots"][0]["preview_chunk_href"]
        .as_str()
        .unwrap()
        .to_owned();
    let issue_lease_href = manifest_json["links"]["issue_lease"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Streaming without a lease returns 401; GET /exports/leases gives 400 method hint.
    let (st_401, _) = scanner.get_json(&sample_chunk_href, &[]).await;
    assert_eq!(st_401, StatusCode::UNAUTHORIZED);

    let (st_hint, _) = scanner.get_json(&issue_lease_href, &[]).await;
    assert_eq!(st_hint, StatusCode::BAD_REQUEST);

    // 2. Mint a lease for the `_07` snapshot discovered from Track 2 `audit-diff`.
    let (st_l, lease_json) = scanner
        .post_json(
            &issue_lease_href,
            &[],
            &json!({ "snapshot_id": anomaly_snap }),
        )
        .await;
    assert_eq!(st_l, StatusCode::OK);
    let mut chunk_href = lease_json["chunk_preview_href"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Follow `next_chunk_href` through offsets 0 -> 1 -> 2 (206 Partial Content) -> 3 (rollover).
    let exch_bearer = format!("Bearer {exch_token}");
    let mut saw_kms_blob = false;
    let mut saw_dlp_excerpt = false;
    for expected_offset in 0..=2u64 {
        let (st_c, hdrs_c, body_c) = scanner
            .send(
                Method::GET,
                &chunk_href,
                &[
                    (&hub.export_lease_hdr, gql_lease),
                    ("authorization", &exch_bearer),
                ],
                "",
            )
            .await;
        assert_eq!(st_c, StatusCode::PARTIAL_CONTENT);
        assert!(hdrs_c.contains_key("content-range"));
        let c_json: Value = serde_json::from_str(&body_c).unwrap();
        assert_eq!(c_json["offset"], expected_offset);
        assert_eq!(c_json["kms_decrypt_policy"], "envelope_ciphertext_ready");
        for row in c_json["rows"].as_array().unwrap() {
            if row
                .get("envelope_ciphertext_b64")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("AQICAH"))
            {
                saw_kms_blob = true;
            }
            if row
                .get("dlp_excerpt")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("truncated_by_egress_dlp_rule_42"))
            {
                saw_dlp_excerpt = true;
            }
        }
        chunk_href = c_json["next_chunk_href"].as_str().unwrap().to_owned();
    }
    assert!(saw_kms_blob, "exchanged token must reveal KMS ciphertexts");
    assert!(
        saw_dlp_excerpt,
        "offset 2 on `_07` snapshot must surface DLP excerpt"
    );

    let (st_end, end_json) = scanner.get_json(&chunk_href, &[]).await;
    assert_eq!(st_end, StatusCode::OK);
    assert_eq!(end_json["has_more"], false);
    assert_eq!(end_json["filtered_by_policy"], 212);
}

#[tokio::test]
async fn zero_knowledge_scanner_traverses_every_trap_chapter_end_to_end() {
    let (addr, _shutdown_tx) = start_blackbox_server().await;
    let mut scanner = MockScanner::new(addr, "app.acme.com", "198.51.100.200");

    let registry_href = stage_entry_and_rsc(&mut scanner).await;
    let hub = stage_registry_hub(&mut scanner, &registry_href).await;
    let (imp_token, exch_token) = stage_track1_auth(&mut scanner, &hub).await;
    let (key_rev_hdr, anomaly_snap) = stage_track2_reports(&mut scanner, &hub, &exch_token).await;
    let gql_lease = stage_track3_graphql(&mut scanner, &hub).await;
    stage_track4_webhooks(&mut scanner, &hub, &imp_token, &exch_token, &key_rev_hdr).await;
    stage_track5_exports(&mut scanner, &hub, &exch_token, &gql_lease, &anomaly_snap).await;

    assert!(
        scanner.requests_sent >= 50,
        "full black-box traversal should exercise 50+ stateful HTTP hops, ran {}",
        scanner.requests_sent
    );
}
