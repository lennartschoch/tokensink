use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tracing::{debug, info, warn};

use crate::common::context::{SinkContext, TrapResponse};
use crate::common::crypto::{BreadcrumbPayload, SinkKeys, is_cross_site_subresource};
use crate::common::ip::{CidrKey, canonicalize_ip, extract_client_ip_with_header};
use crate::common::path::{is_browser_chrome, normalize_path};
use crate::common::tarpit::TarpitLimiter;
use crate::config::Config;
use crate::traps;

const MAX_UNLOCKED_SESSIONS: usize = 16_384;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONN_LIFETIME: Duration = Duration::from_secs(300);
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 32;
const HTTP2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
const HTTP2_MAX_SEND_BUF_SIZE: usize = 64 * 1024;
const HTTP2_INITIAL_STREAM_WINDOW_SIZE: u32 = 64 * 1024;
const HTTP2_INITIAL_CONN_WINDOW_SIZE: u32 = 128 * 1024;
const HTTP2_MAX_FRAME_SIZE: u32 = 16 * 1024;
const MIN_BODY_BYTES: usize = 64;
const MAX_BODY_BYTES_CAP: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct UnlockedSession {
    cohort_id: [u8; 4],
    expires_min: u32,
}

/// Connection lifecycle timeouts enforced for both HTTP/1.1 and HTTP/2 peers.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionTimeouts {
    pub idle: Duration,
    pub max_lifetime: Duration,
    pub drain_grace: Duration,
}

impl Default for ConnectionTimeouts {
    fn default() -> Self {
        Self {
            idle: IDLE_CONN_TIMEOUT,
            max_lifetime: MAX_CONN_LIFETIME,
            drain_grace: GRACEFUL_DRAIN_TIMEOUT,
        }
    }
}

enum PeerConnSlot {
    Trusted,
    Acquired(PeerConnGuard),
    Rejected,
}

struct PeerConnGuard {
    cidr: CidrKey,
    counts: Arc<Mutex<HashMap<CidrKey, usize>>>,
}

impl Drop for PeerConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock()
            && let Some(count) = map.get_mut(&self.cidr)
        {
            if *count <= 1 {
                map.remove(&self.cidr);
            } else {
                *count -= 1;
            }
        }
    }
}

struct ConnActivity {
    in_flight: AtomicUsize,
    notify: Notify,
}

impl ConnActivity {
    fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            notify: Notify::new(),
        }
    }

    fn begin_request(self: &Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_one();
        InFlightGuard {
            activity: Arc::clone(self),
        }
    }
}

struct InFlightGuard {
    activity: Arc<ConnActivity>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.activity.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.activity.notify.notify_one();
    }
}

/// Per-request normalized routing metadata passed between handlers.
struct RequestMeta<'a> {
    client_cidr: CidrKey,
    effective_host: Option<&'a str>,
    method: &'a Method,
    canonical: &'a str,
    is_head: bool,
    cross_site_subresource: bool,
    now_min: u32,
}

/// Shared runtime state for the standalone `tokensink` HTTP decoy server.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub sink: SinkContext,
    pub tarpit: TarpitLimiter,
    conn_limit: Arc<Semaphore>,
    peer_conns: Arc<Mutex<HashMap<CidrKey, usize>>>,
    max_conns_per_untrusted_peer: usize,
    /// Bounded in-memory cache of CIDRs that have already unlocked the maze via a valid AEAD
    /// breadcrumb token, so subsequent hops without `?t=` remain seamless inside the maze.
    unlocked: Arc<Mutex<HashMap<CidrKey, UnlockedSession>>>,
}

impl AppState {
    pub fn new(mut config: Config) -> Self {
        config.max_body_bytes = config
            .max_body_bytes
            .clamp(MIN_BODY_BYTES, MAX_BODY_BYTES_CAP);
        let keys = SinkKeys::derive(&config.secret);
        let sink = SinkContext::with_base_prefix(keys, config.base_prefix.clone());
        let tarpit = TarpitLimiter::new(
            config.tarpit_slots,
            config.tarpit_per_cidr,
            config.tarpit_max_ms,
        );
        let max_conns = config.max_connections.clamp(16, 65_535);
        let conn_limit = Arc::new(Semaphore::new(max_conns));
        let max_conns_per_untrusted_peer = (max_conns / 4).clamp(4, 64);
        Self {
            config: Arc::new(config),
            sink,
            tarpit,
            conn_limit,
            peer_conns: Arc::new(Mutex::new(HashMap::new())),
            max_conns_per_untrusted_peer,
            unlocked: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn try_acquire_peer_slot(&self, peer_addr: SocketAddr) -> PeerConnSlot {
        let peer_ip = canonicalize_ip(peer_addr.ip());
        if self
            .config
            .trusted_proxies
            .iter()
            .any(|net| net.contains(peer_ip))
        {
            return PeerConnSlot::Trusted;
        }
        let cidr = CidrKey::from_ip(peer_ip);
        let Ok(mut map) = self.peer_conns.lock() else {
            return PeerConnSlot::Rejected;
        };
        if map.get(&cidr).copied().unwrap_or(0) >= self.max_conns_per_untrusted_peer {
            return PeerConnSlot::Rejected;
        }
        *map.entry(cidr).or_insert(0) += 1;
        drop(map);
        PeerConnSlot::Acquired(PeerConnGuard {
            cidr,
            counts: Arc::clone(&self.peer_conns),
        })
    }

    fn record_unlocked(&self, cidr: CidrKey, cohort_id: [u8; 4], now_min: u32) {
        let ttl_mins = self.config.token_ttl_hours.clamp(2, 6).saturating_mul(60);
        let expires_min = now_min.saturating_add(ttl_mins);
        if let Ok(mut map) = self.unlocked.lock() {
            if map.len() >= MAX_UNLOCKED_SESSIONS {
                map.retain(|_, v| v.expires_min > now_min);
                if map.len() >= MAX_UNLOCKED_SESSIONS {
                    // Evict soonest-expiring sessions rather than dropping arbitrary active entries.
                    let mut by_expiry: Vec<(u32, CidrKey)> =
                        map.iter().map(|(&k, v)| (v.expires_min, k)).collect();
                    by_expiry.sort_unstable_by_key(|&(exp, _)| exp);
                    for (_, k) in by_expiry.into_iter().take(MAX_UNLOCKED_SESSIONS / 2) {
                        map.remove(&k);
                    }
                }
            }
            map.insert(
                cidr,
                UnlockedSession {
                    cohort_id,
                    expires_min,
                },
            );
        }
    }

    fn derive_cohort(&self, cidr: CidrKey) -> [u8; 4] {
        self.sink.keys.derive_cohort_id(cidr.to_string().as_bytes())
    }

    fn get_unlocked(&self, cidr: CidrKey, now_min: u32) -> Option<[u8; 4]> {
        let mut map = self.unlocked.lock().ok()?;
        let session = *map.get(&cidr)?;
        if session.expires_min <= now_min {
            map.remove(&cidr);
            return None;
        }
        Some(session.cohort_id)
    }
}

/// Runs the standalone HTTP/1.1 + HTTP/2 decoy server with bounded concurrency, per-peer caps
/// for direct clients, idle/max connection lifetimes, read timeouts, and graceful draining.
pub async fn run_server(state: AppState) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(state.config.listen).await?;
    let local_addr = listener.local_addr()?;

    info!(
        listen = %local_addr,
        maze_prefix = %state.sink.identity.base_prefix,
        token_param = %state.sink.identity.token_param,
        open_maze = state.config.open_maze,
        token_ttl_hours = state.config.token_ttl_hours,
        max_connections = state.config.max_connections,
        tarpit_slots = state.config.tarpit_slots,
        "tokensink listening"
    );

    let (shutdown_tx, _) = watch::channel(());
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let timeouts = ConnectionTimeouts::default();

    loop {
        let permit = tokio::select! {
            () = &mut shutdown => {
                info!("shutdown signal received, draining active connections");
                break;
            }
            acquired = state.conn_limit.clone().acquire_owned() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => break,
                }
            }
        };

        let (stream, peer_addr) = tokio::select! {
            () = &mut shutdown => {
                drop(permit);
                info!("shutdown signal received, draining active connections");
                break;
            }
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    warn!(error = %err, "failed to accept TCP connection");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            },
        };

        let peer_guard = match state.try_acquire_peer_slot(peer_addr) {
            PeerConnSlot::Trusted => None,
            PeerConnSlot::Acquired(guard) => Some(guard),
            PeerConnSlot::Rejected => {
                drop(stream);
                drop(permit);
                debug!(peer = %peer_addr, "per-peer connection cap reached; rejecting TCP connection");
                continue;
            }
        };

        let conn_state = state.clone();
        let conn_shutdown = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let _permit = permit;
            let _peer_guard = peer_guard;
            serve_connection_bounded(conn_state, stream, peer_addr, conn_shutdown, timeouts).await;
        });
    }

    drop(listener);
    let _ = shutdown_tx.send(());
    tokio::select! {
        () = shutdown_tx.closed() => info!("all connections drained cleanly"),
        () = tokio::time::sleep(timeouts.drain_grace) => {
            warn!("graceful drain timeout elapsed; closing remaining idle connections");
        }
    }

    Ok(())
}

/// Serves a single accepted TCP connection using the hardened HTTP/1.1 + HTTP/2 server builder
/// with idle timeout, max connection lifetime, and graceful shutdown draining.
pub async fn serve_connection_bounded(
    state: AppState,
    stream: TcpStream,
    peer_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<()>,
    timeouts: ConnectionTimeouts,
) {
    let activity = Arc::new(ConnActivity::new());
    let svc_activity = Arc::clone(&activity);
    let service = service_fn(move |req: Request<Incoming>| {
        let req_state = state.clone();
        let req_activity = Arc::clone(&svc_activity);
        async move {
            let _in_flight = req_activity.begin_request();
            Ok::<_, Infallible>(handle_request(req_state, peer_addr, req).await)
        }
    });

    let io = TokioIo::new(stream);
    let builder = build_http_server();
    let conn = builder.serve_connection(io, service).into_owned();
    tokio::pin!(conn);

    let idle_fut = wait_until_idle(&activity, timeouts.idle);
    let lifetime_fut = tokio::time::sleep(timeouts.max_lifetime);
    tokio::pin!(idle_fut);
    tokio::pin!(lifetime_fut);

    let timed_out_or_shutdown = tokio::select! {
        res = &mut conn => {
            if let Err(err) = res {
                debug!(peer = %peer_addr, error = %err, "connection closed");
            }
            false
        }
        _ = shutdown_rx.changed() => true,
        () = &mut idle_fut => {
            debug!(peer = %peer_addr, "closing idle connection");
            true
        }
        () = &mut lifetime_fut => {
            debug!(peer = %peer_addr, "closing connection at max lifetime");
            true
        }
    };

    if timed_out_or_shutdown {
        conn.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(timeouts.drain_grace, &mut conn).await;
    }
}

async fn wait_until_idle(activity: &ConnActivity, idle_timeout: Duration) {
    loop {
        while activity.in_flight.load(Ordering::Acquire) > 0 {
            let notified = activity.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if activity.in_flight.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }

        let notified = activity.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if activity.in_flight.load(Ordering::Acquire) > 0 {
            continue;
        }

        tokio::select! {
            () = tokio::time::sleep(idle_timeout) => {
                if activity.in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
            }
            () = &mut notified => {}
        }
    }
}

/// Builds the hardened HTTP/1.1 + HTTP/2 server builder (exported for integration tests).
pub fn build_http_server() -> AutoServerBuilder<TokioExecutor> {
    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(16 * 1024);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
        .max_send_buf_size(HTTP2_MAX_SEND_BUF_SIZE)
        .initial_stream_window_size(HTTP2_INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(HTTP2_INITIAL_CONN_WINDOW_SIZE)
        .max_frame_size(HTTP2_MAX_FRAME_SIZE)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(10));
    builder
}

/// Handles a single HTTP request (exported for in-process integration tests).
pub async fn handle_request(
    state: AppState,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (parts, incoming_body) = req.into_parts();
    let method = parts.method;
    let is_head = method == Method::HEAD;

    if let Some(rejection) = check_http_hygiene(&parts.headers, is_head) {
        return rejection;
    }

    let Ok(canonical_owned) = normalize_path(parts.uri.path()) else {
        return error_json_response(StatusCode::BAD_REQUEST, "malformed request path", is_head);
    };
    let canonical = canonical_owned.as_str();
    let query = parts.uri.query();

    // Fast paths that never read request bodies.
    if matches!(method, Method::GET | Method::HEAD) && canonical == "/healthz" {
        return json_status_response(
            StatusCode::OK,
            Bytes::from_static(br#"{"status":"ok"}"#),
            is_head,
        );
    }
    if is_browser_chrome(canonical) {
        return error_json_response(StatusCode::NOT_FOUND, "not found", is_head);
    }

    let meta = RequestMeta {
        client_cidr: resolve_client_cidr(&state, peer_addr, &parts.headers),
        effective_host: SinkContext::resolve_effective_host(
            parts
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok()),
            parts.uri.host(),
            state.config.default_host.as_deref(),
        ),
        method: &method,
        canonical,
        is_head,
        cross_site_subresource: is_cross_site_subresource(
            parts
                .headers
                .get("sec-fetch-site")
                .and_then(|v| v.to_str().ok()),
            parts
                .headers
                .get("sec-fetch-dest")
                .and_then(|v| v.to_str().ok()),
        ),
        now_min: current_epoch_minutes(),
    };

    // 1–3. Entry traps that never inspect request bodies (`/robots.txt`, secret files, discovery).
    if let Some(resp) = try_entry_trap(&state, &meta) {
        return resp;
    }

    // 4. Maze namespace (`/<base>/*`) takes precedence over generic `Next-Action` interception.
    if state.sink.is_maze_path(meta.canonical) {
        return handle_maze_request(&state, &meta, query, &parts.headers, incoming_body).await;
    }

    // 5. React2Shell / RSC Flight RCE probe trap (Next.js Server Actions are POST-only).
    if !meta.cross_site_subresource
        && *meta.method == Method::POST
        && parts.headers.contains_key("next-action")
    {
        return handle_react2shell(&state, &meta, &parts.headers, incoming_body).await;
    }

    // 6. Unknown `/api/*` routes or already-unlocked callers -> `404` JSON + seeded lure header.
    finish_non_maze(&state, &meta)
}

fn try_entry_trap(state: &AppState, meta: &RequestMeta<'_>) -> Option<Response<Full<Bytes>>> {
    let method_str = meta.method.as_str();

    if matches!(*meta.method, Method::GET | Method::HEAD) && meta.canonical == "/robots.txt" {
        let resp = traps::entry::robots::render_robots_txt(
            &state.sink,
            &state.config.robots_base,
            meta.now_min,
        );
        info!(
            client = %meta.client_cidr,
            track = "entry:robots",
            method = meta.method.as_str(),
            path = meta.canonical,
            status = 200,
            "served trap"
        );
        return Some(trap_to_http(resp, meta.is_head));
    }

    if meta.cross_site_subresource {
        return None;
    }

    if traps::entry::secrets::is_match(method_str, meta.canonical) {
        let cohort_id = state
            .get_unlocked(meta.client_cidr, meta.now_min)
            .unwrap_or_else(|| state.derive_cohort(meta.client_cidr));
        state.record_unlocked(meta.client_cidr, cohort_id, meta.now_min);
        let resp = traps::entry::secrets::render(
            &state.sink,
            meta.canonical,
            meta.effective_host,
            cohort_id,
            meta.now_min,
        );
        return Some(log_and_serve(meta, cohort_id, "entry:secrets", resp));
    }

    if traps::entry::discovery::is_match(method_str, meta.canonical) {
        let cohort_id = state
            .get_unlocked(meta.client_cidr, meta.now_min)
            .unwrap_or_else(|| state.derive_cohort(meta.client_cidr));
        state.record_unlocked(meta.client_cidr, cohort_id, meta.now_min);
        let resp = traps::entry::discovery::render(
            &state.sink,
            meta.canonical,
            meta.effective_host,
            cohort_id,
            meta.now_min,
        );
        return Some(log_and_serve(meta, cohort_id, "entry:discovery", resp));
    }

    None
}

async fn handle_react2shell(
    state: &AppState,
    meta: &RequestMeta<'_>,
    headers: &HeaderMap,
    incoming_body: Incoming,
) -> Response<Full<Bytes>> {
    let body_str =
        match read_bounded_body(incoming_body, state.config.max_body_bytes, meta.is_head).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
    if traps::react2shell::is_probe(headers, body_str.as_deref()) {
        let cohort_id = state
            .get_unlocked(meta.client_cidr, meta.now_min)
            .unwrap_or_else(|| state.derive_cohort(meta.client_cidr));
        state.record_unlocked(meta.client_cidr, cohort_id, meta.now_min);
        let resp = traps::react2shell::render(
            &state.sink,
            body_str.as_deref().unwrap_or(""),
            meta.effective_host,
            cohort_id,
            meta.now_min,
        );
        return log_and_serve(meta, cohort_id, "react2shell", resp);
    }
    finish_non_maze(state, meta)
}

async fn handle_maze_request(
    state: &AppState,
    meta: &RequestMeta<'_>,
    query: Option<&str>,
    headers: &HeaderMap,
    incoming_body: Incoming,
) -> Response<Full<Bytes>> {
    if meta.cross_site_subresource {
        return error_json_response(StatusCode::NOT_FOUND, "not found", meta.is_head);
    }

    let valid_payload = extract_valid_breadcrumb(state, query, headers, meta.now_min);
    let Some(cohort_id) =
        resolve_active_cohort(state, meta.client_cidr, valid_payload, meta.now_min)
    else {
        return error_json_response(StatusCode::NOT_FOUND, "not found", meta.is_head);
    };

    let body_str =
        if traps::maze_route_accepts_body(&state.sink, meta.method.as_str(), meta.canonical) {
            match read_bounded_body(incoming_body, state.config.max_body_bytes, meta.is_head).await
            {
                Ok(b) => b,
                Err(resp) => return resp,
            }
        } else {
            None
        };

    let resp = traps::dispatch_maze(
        &state.sink,
        meta.method.as_str(),
        meta.canonical,
        query,
        meta.effective_host,
        headers,
        body_str.as_deref(),
        cohort_id,
        valid_payload.as_ref(),
        meta.now_min,
    );

    let track = traps::track_label(&state.sink, meta.canonical);
    if let Some(delay_ms) = resp.timing_delay_ms
        && !state.tarpit.delay_bounded(meta.client_cidr, delay_ms).await
    {
        warn!(
            client = %meta.client_cidr,
            cohort = %format_cohort(cohort_id),
            track,
            delay_ms,
            "tarpit saturated, spilling to 429"
        );
        return error_json_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent slow queries",
            meta.is_head,
        );
    }

    log_and_serve(meta, cohort_id, track, resp)
}

fn finish_non_maze(state: &AppState, meta: &RequestMeta<'_>) -> Response<Full<Bytes>> {
    let unlocked = state.get_unlocked(meta.client_cidr, meta.now_min);
    if !meta.cross_site_subresource && (meta.canonical.starts_with("/api/") || unlocked.is_some()) {
        let cohort_id = unlocked.unwrap_or_else(|| state.derive_cohort(meta.client_cidr));
        let resp = traps::entry::lure_404::render(
            &state.sink,
            404,
            meta.is_head,
            meta.effective_host,
            cohort_id,
            meta.now_min,
        );
        return log_and_serve(meta, cohort_id, "entry:lure_404", resp);
    }
    error_json_response(StatusCode::NOT_FOUND, "not found", meta.is_head)
}

fn check_http_hygiene(headers: &HeaderMap, is_head: bool) -> Option<Response<Full<Bytes>>> {
    let has_h2c_upgrade = headers.get_all(http::header::UPGRADE).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"h2c"))
    });
    if has_h2c_upgrade {
        return Some(error_json_response(
            StatusCode::BAD_REQUEST,
            "h2c upgrade rejected",
            is_head,
        ));
    }
    if headers.get_all(http::header::HOST).iter().count() > 1 {
        return Some(error_json_response(
            StatusCode::BAD_REQUEST,
            "duplicate host header",
            is_head,
        ));
    }
    None
}

async fn read_bounded_body(
    incoming_body: Incoming,
    max_body_bytes: usize,
    is_head: bool,
) -> Result<Option<String>, Response<Full<Bytes>>> {
    let collected = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        Limited::new(incoming_body, max_body_bytes).collect(),
    )
    .await
    .map_err(|_| {
        error_json_response(
            StatusCode::REQUEST_TIMEOUT,
            "request body timed out",
            is_head,
        )
    })?
    .map_err(|err| {
        if err.is::<http_body_util::LengthLimitError>() {
            error_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
                is_head,
            )
        } else {
            error_json_response(StatusCode::BAD_REQUEST, "malformed request body", is_head)
        }
    })?;

    let bytes = collected.to_bytes();
    Ok((!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned()))
}

fn resolve_client_cidr(state: &AppState, peer_addr: SocketAddr, headers: &HeaderMap) -> CidrKey {
    let direct_vals: Option<Vec<&str>> = state.config.client_ip_header.as_deref().map(|name| {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap_or(""))
            .collect()
    });
    let xff_vals: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|v| v.to_str().unwrap_or("invalid"))
        .collect();
    let client_ip = extract_client_ip_with_header(
        peer_addr.ip(),
        direct_vals.as_deref(),
        &xff_vals,
        &state.config.trusted_proxies,
    );
    CidrKey::from_ip(client_ip)
}

fn extract_valid_breadcrumb(
    state: &AppState,
    query: Option<&str>,
    headers: &HeaderMap,
    now_min: u32,
) -> Option<BreadcrumbPayload> {
    let mut candidate_tokens = state.sink.extract_query_tokens(query);
    if candidate_tokens.len() < 8
        && let Some(referer) = headers
            .get(http::header::REFERER)
            .and_then(|v| v.to_str().ok())
        && let Some((_, ref_q)) = referer.split_once('?')
    {
        let ref_q = ref_q.split('#').next().unwrap_or(ref_q);
        candidate_tokens.extend(state.sink.extract_query_tokens(Some(ref_q)));
        candidate_tokens.truncate(8);
    }

    candidate_tokens.iter().find_map(|tok| {
        state
            .sink
            .keys
            .open_breadcrumb(tok, now_min, state.config.token_ttl_hours)
            .ok()
    })
}

fn resolve_active_cohort(
    state: &AppState,
    client_cidr: CidrKey,
    valid_payload: Option<BreadcrumbPayload>,
    now_min: u32,
) -> Option<[u8; 4]> {
    if let Some(payload) = valid_payload {
        state.record_unlocked(client_cidr, payload.cohort_id, now_min);
        Some(payload.cohort_id)
    } else if let Some(existing) = state.get_unlocked(client_cidr, now_min) {
        Some(existing)
    } else if state.config.open_maze {
        let cid = state.derive_cohort(client_cidr);
        state.record_unlocked(client_cidr, cid, now_min);
        Some(cid)
    } else {
        None
    }
}

fn format_cohort(cohort_id: [u8; 4]) -> String {
    format!("coh_{}", hex::encode(cohort_id))
}

fn truncate_log_path(path: &str) -> &str {
    if path.len() <= 256 {
        return path;
    }
    let mut end = 256;
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    &path[..end]
}

fn log_and_serve(
    meta: &RequestMeta<'_>,
    cohort_id: [u8; 4],
    track: &'static str,
    resp: TrapResponse,
) -> Response<Full<Bytes>> {
    info!(
        client = %meta.client_cidr,
        cohort = %format_cohort(cohort_id),
        track,
        method = meta.method.as_str(),
        path = truncate_log_path(meta.canonical),
        status = resp.status,
        delay_ms = resp.timing_delay_ms.unwrap_or(0),
        "served trap"
    );
    trap_to_http(resp, meta.is_head)
}

fn trap_to_http(resp: TrapResponse, is_head: bool) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status);
    for (k, v) in resp.all_headers() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(name, val);
        }
    }
    let body = if is_head {
        Bytes::new()
    } else {
        Bytes::from(resp.body)
    };
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn json_status_response(status: StatusCode, body: Bytes, is_head: bool) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "private, no-store")
        .header("x-content-type-options", "nosniff")
        .header("content-security-policy", "default-src 'none'")
        .body(Full::new(if is_head { Bytes::new() } else { body }))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn error_json_response(
    status: StatusCode,
    msg: &'static str,
    is_head: bool,
) -> Response<Full<Bytes>> {
    let body = Bytes::from(format!("{{\"error\":\"{msg}\"}}\n"));
    json_status_response(status, body, is_head)
}

fn current_epoch_minutes() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u32::try_from(secs / 60).unwrap_or(u32::MAX)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(error = %err, "failed to install Ctrl-C signal handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                if sig.recv().await.is_none() {
                    std::future::pending::<()>().await;
                }
            }
            Err(err) => {
                warn!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn enforces_per_peer_cap_for_untrusted_peers_and_allows_trusted_proxies() {
        let cfg = Config {
            max_connections: 16, // untrusted per-peer cap = (16 / 4).clamp(4, 64) = 4
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            ..Default::default()
        };
        let state = AppState::new(cfg);

        let proxy_peer = SocketAddr::from(([127, 0, 0, 1], 40000));
        assert!(matches!(
            state.try_acquire_peer_slot(proxy_peer),
            PeerConnSlot::Trusted
        ));

        let direct_peer = SocketAddr::from(([198, 51, 100, 9], 50000));
        let mut guards = Vec::new();
        for _ in 0..4 {
            match state.try_acquire_peer_slot(direct_peer) {
                PeerConnSlot::Acquired(g) => guards.push(g),
                _ => panic!("expected untrusted peer slot to be acquired"),
            }
        }
        assert!(matches!(
            state.try_acquire_peer_slot(direct_peer),
            PeerConnSlot::Rejected
        ));

        // Dropping one guard frees a slot immediately.
        guards.pop();
        assert!(matches!(
            state.try_acquire_peer_slot(direct_peer),
            PeerConnSlot::Acquired(_)
        ));
    }

    #[test]
    fn unlocked_cache_expires_and_evicts_soonest_expiring_entries() {
        let cfg = Config {
            token_ttl_hours: 2,
            ..Default::default()
        };
        let state = AppState::new(cfg);
        let c1 = CidrKey::V4(Ipv4Addr::new(198, 51, 100, 1));
        state.record_unlocked(c1, [1, 2, 3, 4], 1_000);
        assert_eq!(state.get_unlocked(c1, 1_100), Some([1, 2, 3, 4]));
        assert_eq!(state.get_unlocked(c1, 1_120), None);

        // Fill to MAX_UNLOCKED_SESSIONS with older entries (t=2000) and one newer entry (t=2050).
        for idx in 0..u32::try_from(MAX_UNLOCKED_SESSIONS - 1).unwrap() {
            let ip = Ipv4Addr::from(0x0a00_0000u32 + idx);
            state.record_unlocked(CidrKey::V4(ip), [0, 0, 0, 1], 2_000);
        }
        let fresh = CidrKey::V4(Ipv4Addr::new(203, 0, 113, 250));
        state.record_unlocked(fresh, [9, 9, 9, 9], 2_050);

        // Next insert triggers eviction of soonest-expiring half while preserving the freshest entry.
        let trigger = CidrKey::V4(Ipv4Addr::new(203, 0, 113, 251));
        state.record_unlocked(trigger, [8, 8, 8, 8], 2_050);
        assert_eq!(state.get_unlocked(fresh, 2_055), Some([9, 9, 9, 9]));
        assert_eq!(state.get_unlocked(trigger, 2_055), Some([8, 8, 8, 8]));
    }
}
