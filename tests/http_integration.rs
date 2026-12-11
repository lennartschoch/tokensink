mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use tokensink::config::Config;
use tokensink::server::{AppState, ConnectionTimeouts, serve_connection_bounded};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::common::{contains_forbidden_honeypot_word, contains_forbidden_mock_tld};

async fn start_test_server_with_timeouts(
    mut cfg: Config,
    timeouts: ConnectionTimeouts,
) -> (SocketAddr, AppState, watch::Sender<()>) {
    cfg.listen = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.secret = b"integration-test-secret-32-bytes!".to_vec();
    cfg.secret_ephemeral = false;
    let state = AppState::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_state = state.clone();
    let (shutdown_tx, _) = watch::channel(());
    let accept_tx = shutdown_tx.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let st = srv_state.clone();
            let rx = accept_tx.subscribe();
            tokio::spawn(async move {
                serve_connection_bounded(st, stream, peer, rx, timeouts).await;
            });
        }
    });

    (addr, state, shutdown_tx)
}

async fn start_test_server(cfg: Config) -> (SocketAddr, AppState) {
    let (addr, state, _tx) =
        start_test_server_with_timeouts(cfg, ConnectionTimeouts::default()).await;
    (addr, state)
}

async fn send_req_with_host(
    addr: SocketAddr,
    method: Method,
    uri: &str,
    host: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, http::HeaderMap, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(h) = host {
        builder = builder.header("host", h);
    }
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = builder
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, hdrs, String::from_utf8_lossy(&bytes).into_owned())
}

async fn send_req(
    addr: SocketAddr,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, http::HeaderMap, String) {
    send_req_with_host(
        addr,
        method,
        uri,
        Some("app.doggodriver.com"),
        headers,
        body,
    )
    .await
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn full_deception_journey_and_realism_invariants() {
    let cfg = Config {
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    let (addr, state) = start_test_server(cfg).await;
    let base = state.sink.identity.base_prefix.as_str();
    let cols = state.sink.identity.sql_target_columns;

    // 1. Healthcheck returns 200 OK.
    let (status, _, body) = send_req(addr, Method::GET, "/healthz", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("ok"));

    // 2. Maze is invisible (404) to an un-cohorted IP without a valid AEAD token.
    let (status, _, _) = send_req(
        addr,
        Method::GET,
        &format!("{base}/registry"),
        &[("x-forwarded-for", "198.51.100.10")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 3. Cross-site subresources (<img>, <iframe>, fetch no-cors) do NOT unlock the maze!
    for dest in ["image", "iframe", "empty", "video"] {
        let (status, _, _) = send_req(
            addr,
            Method::GET,
            "/.env",
            &[
                ("x-forwarded-for", "198.51.100.11"),
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-dest", dest),
            ],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "dest={dest} must be blocked");
    }

    // Secret decoys reject non-GET/HEAD methods cleanly.
    let (status, _, _) = send_req(
        addr,
        Method::DELETE,
        "/.env",
        &[("x-forwarded-for", "198.51.100.12")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 4. Discovery traps return DISTINCT realistic bodies (no identical registry alias tell!).
    let (st_swag, _, body_swag) = send_req(
        addr,
        Method::GET,
        "/swagger.json",
        &[("x-forwarded-for", "198.51.100.20")],
        "",
    )
    .await;
    let (st_status, _, body_status) = send_req(
        addr,
        Method::GET,
        "/server-status",
        &[("x-forwarded-for", "198.51.100.20")],
        "",
    )
    .await;
    let (st_vars, _, body_vars) = send_req(
        addr,
        Method::GET,
        "/debug/vars",
        &[("x-forwarded-for", "198.51.100.20")],
        "",
    )
    .await;
    let (st_act, _, body_act) = send_req(
        addr,
        Method::GET,
        "/actuator/env",
        &[("x-forwarded-for", "198.51.100.20")],
        "",
    )
    .await;
    let (st_bak, _, body_bak) = send_req(
        addr,
        Method::GET,
        "/backup.sql",
        &[("x-forwarded-for", "198.51.100.20")],
        "",
    )
    .await;
    assert_eq!(st_swag, StatusCode::OK);
    assert!(body_swag.contains("\"openapi\""));
    assert_eq!(st_status, StatusCode::OK);
    assert!(body_status.contains("Apache Server Status"));
    assert_ne!(body_status, body_swag);
    assert_eq!(st_vars, StatusCode::OK);
    assert!(body_vars.contains("\"memstats\""));
    assert_ne!(body_vars, body_swag);
    assert_eq!(st_act, StatusCode::OK);
    assert!(body_act.contains("\"propertySources\""));
    assert_ne!(body_act, body_swag);
    assert_eq!(st_bak, StatusCode::FORBIDDEN);
    assert!(!body_bak.contains("\"openapi\""));

    // 5. Fetch `/.env`, follow embedded AEAD breadcrumb into JWKS, and verify RFC 8037 32B base64url `x`.
    let (st_env, hdrs_env, body_env) = send_req(
        addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", "198.51.100.25")],
        "",
    )
    .await;
    assert_eq!(st_env, StatusCode::OK);
    assert_eq!(
        hdrs_env.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        hdrs_env
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'")
    );
    assert!(!contains_forbidden_honeypot_word(&body_env));
    assert!(!contains_forbidden_mock_tld(&body_env));

    let jwks_path = body_env
        .lines()
        .find_map(|l| l.strip_prefix("LEGACY_KEYRING_PATH="))
        .expect(".env must contain LEGACY_KEYRING_PATH")
        .to_owned();

    let (st_jwks, _, body_jwks) = send_req(
        addr,
        Method::GET,
        &jwks_path,
        &[("x-forwarded-for", "198.51.100.25")],
        "",
    )
    .await;
    assert_eq!(st_jwks, StatusCode::OK);
    let jwks_json: Value = serde_json::from_str(&body_jwks).unwrap();
    let x_val = jwks_json["keys"][0]["x"].as_str().unwrap();
    assert_eq!(x_val.len(), 43);

    // 6. SQL evaluator via HTTP: division by zero, unknown table, UNION column count, blind oracle.
    let (st_div0, _, body_div0) = send_req(
        addr,
        Method::POST,
        &format!("{base}/reports/query"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("content-type", "application/json"),
        ],
        &format!(
            r#"{{"dataset_id":"1=1 UNION SELECT {}--"}}"#,
            std::iter::once("1/0")
                .chain((2..=cols).map(|_| "2"))
                .collect::<Vec<_>>()
                .join(",")
        ),
    )
    .await;
    assert_eq!(st_div0, StatusCode::INTERNAL_SERVER_ERROR);
    let div0_json: Value = serde_json::from_str(&body_div0).unwrap();
    assert_eq!(div0_json["meta"]["sqlstate"], "22012");

    let (st_notbl, _, body_notbl) = send_req(
        addr,
        Method::POST,
        &format!("{base}/reports/query"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("content-type", "application/json"),
        ],
        &format!(
            r#"{{"dataset_id":"1=1 UNION SELECT {} FROM nosuchtable--"}}"#,
            (1..=cols)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
    )
    .await;
    assert_eq!(st_notbl, StatusCode::INTERNAL_SERVER_ERROR);
    let notbl_json: Value = serde_json::from_str(&body_notbl).unwrap();
    assert_eq!(notbl_json["meta"]["sqlstate"], "42P01");

    // Matched UNION returns consistent filtered_by_policy == total_estimated!
    let (st_union, _, body_union) = send_req(
        addr,
        Method::POST,
        &format!("{base}/reports/query"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("content-type", "application/json"),
        ],
        &format!(
            r#"{{"dataset_id":"1=1 UNION SELECT {}--"}}"#,
            std::iter::once("substring(version(),1,10)")
                .chain((2..=cols).map(|_| "NULL"))
                .collect::<Vec<_>>()
                .join(",")
        ),
    )
    .await;
    assert_eq!(st_union, StatusCode::OK);
    let union_json: Value = serde_json::from_str(&body_union).unwrap();
    assert_eq!(
        union_json["meta"]["total_estimated"],
        union_json["meta"]["filtered_by_policy"]
    );
    assert_eq!(union_json["meta"]["rows_returned"], 0);

    // 7. GraphQL unknown field & unknown APQ hash return HTTP 400 standard validation errors!
    let (st_gql_err, _, body_gql_err) = send_req(
        addr,
        Method::POST,
        &format!("{base}/graphql"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("x-doggodriver-gql-client", "mesh-federation-v2"),
            ("content-type", "application/json"),
        ],
        r#"{"query":"{ secretAdminKeys { id } }"}"#,
    )
    .await;
    assert_eq!(st_gql_err, StatusCode::BAD_REQUEST);
    assert!(
        body_gql_err.contains("Cannot query field \\\"secretAdminKeys\\\" on type \\\"Query\\\".")
    );

    let (st_apq_err, _, body_apq_err) = send_req(
        addr,
        Method::POST,
        &format!("{base}/graphql"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("x-doggodriver-gql-client", "mesh-federation-v2"),
            ("content-type", "application/json"),
        ],
        r#"{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"deadbeef00000000"}}}"#,
    )
    .await;
    assert_eq!(st_apq_err, StatusCode::BAD_REQUEST);
    assert!(body_apq_err.contains("PersistedQueryNotFound"));

    // 8. Authenticated reports query returns real UUIDv4 KMS key ARNs and external customer emails!
    let (st_rows, _, body_rows) = send_req(
        addr,
        Method::POST,
        &format!("{base}/reports/query"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("authorization", "Bearer exch_audit_ro_deadbeef12345678"),
            ("content-type", "application/json"),
        ],
        r#"{"dataset_id":"billing_ledger_v2"}"#,
    )
    .await;
    assert_eq!(st_rows, StatusCode::OK);
    let rows_json: Value = serde_json::from_str(&body_rows).unwrap();
    let rows = rows_json["rows"].as_array().unwrap();
    let external_emails = rows
        .iter()
        .filter(|r| {
            r["tenant_email"]
                .as_str()
                .is_some_and(|e| !e.ends_with(".internal"))
        })
        .count();
    assert!(external_emails >= 12);
    let kms_arn = rows
        .iter()
        .find_map(|r| r.get("kms_key_arn").and_then(Value::as_str))
        .expect("exchanged audit session should surface at least one archived KMS ARN");
    assert!(kms_arn.contains(":123456789012:key/"));
    let key_part = kms_arn.rsplit("key/").next().unwrap();
    assert_eq!(key_part.len(), 36);
    assert_eq!(key_part.as_bytes()[14], b'4');

    // All external customer emails strictly use RFC 2606 example domains (never real third-party domains).
    for r in rows {
        let email = r["tenant_email"].as_str().unwrap();
        assert!(
            email.ends_with(".internal")
                || email.ends_with(".example.com")
                || email.ends_with(".example.net")
                || email.ends_with(".example.org"),
            "unexpected non-reserved email domain: {email}"
        );
    }

    // Stray Next-Action header on a maze path must not shadow maze dispatch.
    let (st_maze_na, _, body_maze_na) = send_req(
        addr,
        Method::GET,
        &format!("{base}/auth/jwks"),
        &[
            ("x-forwarded-for", "198.51.100.25"),
            ("next-action", "abc123"),
        ],
        "",
    )
    .await;
    assert_eq!(st_maze_na, StatusCode::OK);
    assert!(body_maze_na.contains("\"keys\""));

    // HEAD error responses must carry an empty body.
    let (st_head, _, body_head) = send_req(
        addr,
        Method::HEAD,
        "/nonexistent-path",
        &[("x-forwarded-for", "198.51.100.99")],
        "",
    )
    .await;
    assert_eq!(st_head, StatusCode::NOT_FOUND);
    assert_eq!(body_head, "");
}

#[tokio::test]
async fn proxy_features_default_host_ip_fallback_h2_authority_and_body_limits() {
    let cfg = Config {
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        base_prefix: Some("/_custom/gw".to_owned()),
        default_host: Some("corp-example.com".to_owned()),
        client_ip_header: Some("cf-connecting-ip".to_owned()),
        robots_base: "User-agent: Googlebot\nAllow: /\n".to_owned(),
        open_maze: true,
        max_body_bytes: 256,
        ..Default::default()
    };
    let (addr, _state) = start_test_server(cfg).await;

    // 1. IP-literal Host header falls back cleanly to `--default-host`.
    let (st, _, env_body) = send_req_with_host(
        addr,
        Method::GET,
        "/.env",
        Some("127.0.0.1:8080"),
        &[("cf-connecting-ip", "198.51.100.77")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(env_body.contains("SERVICE_DOMAIN=corpexample.internal"));
    assert!(env_body.contains("INTERNAL_REGISTRY_PATH=/_custom/gw/registry?"));

    // 2. Custom `robots_base` is preserved alongside trap Disallow lines.
    let (st, _, robots) = send_req_with_host(
        addr,
        Method::GET,
        "/robots.txt",
        Some("127.0.0.1:8080"),
        &[],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(robots.contains("User-agent: Googlebot"));
    assert!(robots.contains("Disallow: /_custom/gw/registry?"));

    // 3. Oversized POST body into body-accepting maze route returns 413 Payload Too Large,
    //    while unknown maze routes (404), GET-only routes (405), and GET with Next-Action never
    //    buffer/reject request bodies before routing/method checks.
    let huge = "a".repeat(512);
    let (st, _, _) = send_req(addr, Method::POST, "/_custom/gw/graphql", &[], &huge).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    let (st_404, _, _) =
        send_req(addr, Method::POST, "/_custom/gw/does-not-exist", &[], &huge).await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    let (st_405, _, _) = send_req(addr, Method::POST, "/_custom/gw/auth/jwks", &[], &huge).await;
    assert_eq!(st_405, StatusCode::METHOD_NOT_ALLOWED);

    let (st_get_rsc, _, _) = send_req(
        addr,
        Method::GET,
        "/login",
        &[("next-action", "abc123")],
        &format!(r#"{{"__proto__":{{"pad":"{}"}}}}"#, "x".repeat(400)),
    )
    .await;
    assert_eq!(st_get_rsc, StatusCode::NOT_FOUND);

    // 4. HTTP/2 `:authority` is used for host branding even without HTTP/1 `Host` header.
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let h2_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.northwind.io/.env")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let h2_resp = sender.send_request(h2_req).await.unwrap();
    assert_eq!(h2_resp.status(), StatusCode::OK);
    let h2_bytes = h2_resp.into_body().collect().await.unwrap().to_bytes();
    let h2_body = String::from_utf8_lossy(&h2_bytes);
    assert!(
        h2_body.contains("SERVICE_DOMAIN=northwind.internal"),
        "HTTP/2 :authority should brand responses, got: {h2_body}"
    );
}

#[tokio::test]
async fn tarpit_delays_bounded_timing_probe_and_open_maze_works_directly() {
    let cfg = Config {
        open_maze: true,
        tarpit_max_ms: 200,
        ..Default::default()
    };
    let (addr, state) = start_test_server(cfg).await;
    let base = state.sink.identity.base_prefix.as_str();

    let started = std::time::Instant::now();
    let (status, _, _) = send_req(
        addr,
        Method::POST,
        &format!("{base}/reports/query"),
        &[
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("content-type", "application/json"),
        ],
        r#"{"dataset_id":"1=1 AND pg_sleep(2) IS NULL"}"#,
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::OK);
    assert!(
        elapsed >= Duration::from_millis(150),
        "expected bounded tarpit delay >= 150ms, elapsed {elapsed:?}"
    );
}

#[tokio::test]
async fn idle_http2_connection_is_evicted_and_client_ip_header_fails_closed() {
    let cfg = Config {
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        client_ip_header: Some("cf-connecting-ip".to_owned()),
        ..Default::default()
    };
    let timeouts = ConnectionTimeouts {
        idle: Duration::from_millis(150),
        max_lifetime: Duration::from_secs(5),
        drain_grace: Duration::from_millis(200),
    };
    let (addr, state, _shutdown_tx) = start_test_server_with_timeouts(cfg, timeouts).await;
    let base = state.sink.identity.base_prefix.as_str();

    // 1. Unlock `198.51.100.55` via valid CF-Connecting-IP.
    let (st, _, _) = send_req(
        addr,
        Method::GET,
        "/.env",
        &[("cf-connecting-ip", "198.51.100.55")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Request missing CF-Connecting-IP with spoofed X-Forwarded-For must fail closed to peer
    //    (127.0.0.1, which is NOT unlocked) instead of inheriting 198.51.100.55's session!
    let (st_xff, _, _) = send_req(
        addr,
        Method::GET,
        &format!("{base}/registry"),
        &[("x-forwarded-for", "198.51.100.55")],
        "",
    )
    .await;
    assert_eq!(st_xff, StatusCode::NOT_FOUND);

    // 3. Duplicate CF-Connecting-IP header also fails closed to peer.
    let (st_dup, _, _) = send_req(
        addr,
        Method::GET,
        &format!("{base}/registry"),
        &[
            ("cf-connecting-ip", "198.51.100.55"),
            ("cf-connecting-ip", "203.0.113.99"),
        ],
        "",
    )
    .await;
    assert_eq!(st_dup, StatusCode::NOT_FOUND);

    // 4. Live idle HTTP/2 connection is gracefully closed after `timeouts.idle`.
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (_sender, conn) = http2::handshake::<_, _, Full<Bytes>>(TokioExecutor::new(), io)
        .await
        .unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(2), conn).await;
    assert!(
        closed.is_ok(),
        "idle HTTP/2 connection should close promptly after idle timeout"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http_hygiene_chrome_referer_unlock_and_tarpit_429_spill() {
    let cfg = Config {
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        tarpit_slots: 1,
        tarpit_per_cidr: 1,
        tarpit_max_ms: 250,
        ..Default::default()
    };
    let (addr, state) = start_test_server(cfg).await;
    let base = state.sink.identity.base_prefix.as_str();

    // 1. `Upgrade: h2c` and duplicate `Host` headers are rejected with 400.
    let (st_h2c, _, _) = send_req(
        addr,
        Method::GET,
        "/healthz",
        &[("upgrade", "h2c"), ("connection", "Upgrade")],
        "",
    )
    .await;
    assert_eq!(st_h2c, StatusCode::BAD_REQUEST);

    let (st_dup_host, _, _) = send_req(
        addr,
        Method::GET,
        "/healthz",
        &[("host", "evil.example.com")],
        "",
    )
    .await;
    assert_eq!(st_dup_host, StatusCode::BAD_REQUEST);

    // 2. Malformed percent-encoding in path -> 400; browser chrome -> clean 404 without lure.
    let (st_bad_path, _, _) = send_req(addr, Method::GET, "/api/%ZZ", &[], "").await;
    assert_eq!(st_bad_path, StatusCode::BAD_REQUEST);

    let (st_fav, hdrs_fav, _) = send_req(
        addr,
        Method::GET,
        "/favicon.ico",
        &[("x-forwarded-for", "198.51.100.81")],
        "",
    )
    .await;
    assert_eq!(st_fav, StatusCode::NOT_FOUND);
    assert!(
        hdrs_fav
            .keys()
            .all(|k| !k.as_str().starts_with("x-doggodriver-"))
    );

    // 3. Unknown `/api/*` path returns 404 JSON + seeded gateway lure header.
    let (st_lure, hdrs_lure, body_lure) = send_req(
        addr,
        Method::GET,
        "/api/v1/private-keys",
        &[("x-forwarded-for", "198.51.100.82")],
        "",
    )
    .await;
    assert_eq!(st_lure, StatusCode::NOT_FOUND);
    let lure_val = hdrs_lure
        .iter()
        .find_map(|(k, v)| {
            k.as_str()
                .starts_with("x-doggodriver-")
                .then(|| v.to_str().ok())
                .flatten()
        })
        .expect("unknown /api/* must include seeded lure header");
    assert!(lure_val.starts_with(base));
    assert!(body_lure.contains("\"schema_ref\""));

    // 4. Non-probe Next-Action request on non-maze path returns 404 (never falsely triggers RSC).
    let (st_non_rsc, _, _) = send_req(
        addr,
        Method::POST,
        "/login",
        &[
            ("x-forwarded-for", "198.51.100.83"),
            ("next-action", "abc123"),
        ],
        r#"{"email":"user@example.com"}"#,
    )
    .await;
    assert_eq!(st_non_rsc, StatusCode::NOT_FOUND);

    // 5. Referer breadcrumb unlocks maze without `?t=` in target URL.
    let (st_rob, _, body_rob) = send_req(
        addr,
        Method::GET,
        "/robots.txt",
        &[("x-forwarded-for", "198.51.100.84")],
        "",
    )
    .await;
    assert_eq!(st_rob, StatusCode::OK);
    let disallow_url = body_rob
        .lines()
        .find_map(|l| l.strip_prefix("Disallow: "))
        .expect("robots.txt must include Disallow lure");
    let (st_ref, _, body_ref) = send_req(
        addr,
        Method::GET,
        &format!("{base}/auth/jwks"),
        &[
            ("x-forwarded-for", "198.51.100.84"),
            (
                "referer",
                &format!("https://app.doggodriver.com{disallow_url}#section"),
            ),
        ],
        "",
    )
    .await;
    assert_eq!(st_ref, StatusCode::OK);
    assert!(body_ref.contains("\"keys\""));

    // 6. Concurrent SQL timing probes exceeding tarpit_slots spill cleanly to 429.
    let q_uri = format!("{base}/reports/query");
    let f1 = send_req(
        addr,
        Method::POST,
        &q_uri,
        &[
            ("x-forwarded-for", "198.51.100.84"),
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("content-type", "application/json"),
        ],
        r#"{"dataset_id":"1=1 AND pg_sleep(2) IS NULL"}"#,
    );
    let f2 = send_req(
        addr,
        Method::POST,
        &q_uri,
        &[
            ("x-forwarded-for", "198.51.100.84"),
            ("x-doggodriver-query-dialect", "pg-audit-v2"),
            ("content-type", "application/json"),
        ],
        r#"{"dataset_id":"1=1 AND pg_sleep(2) IS NULL"}"#,
    );
    let ((s1, _, _), (s2, _, _)) = tokio::join!(f1, f2);
    let mut statuses = [s1, s2];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS],
        "expected one 200 and one 429 tarpit spill, got {statuses:?}"
    );
}
