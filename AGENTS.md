# AGENTS.md

Instructions for AI coding agents working in the `tokensink` repository.

## Project overview & layout

`tokensink` is a standalone, pure-Rust, stateless HTTP deception server (honeypot/tarpit) designed to burn autonomous AI pentest agents' context and tokens on harmless synthetic services behind a reverse proxy.

- `src/main.rs` — CLI entrypoint, startup warnings, tracing init.
- `src/config.rs` — unified `TOKENSINK_*` env var + CLI flag parsing, validation, and clamping (single source of truth: `Config::set_option`).
- `src/server.rs` — hardened Hyper HTTP/1.1 + HTTP/2 server (`build_http_server`, `serve_connection_bounded`, `handle_request`), connection/per-peer limits, idle & max-lifetime timeouts, `Sec-Fetch-*` guard, and `unlocked` CIDR cache.
- `src/common/` — shared primitives:
  - `crypto.rs` — HKDF-SHA256 subkeys (`SinkKeys`) and XChaCha20-Poly1305 AEAD breadcrumbs (`seal_breadcrumb`, `seal_breadcrumb_stable`, `open_breadcrumb`).
  - `context.rs` — `SinkContext`, `TrapResponse`, `MazeRequest`, `CallerTier`, `FALLBACK_TOKEN_PARAMS`.
  - `ip.rs` — `IpNet`, `CidrKey`, and fail-closed client IP extraction (`extract_client_ip_with_header`).
  - `path.rs` & `probes.rs` — path normalization, shared `percent_decode`, query helpers, `contains_ascii_word`, `sanitize_ident_token`.
  - `fake_data.rs` — deterministic synthetic credentials, KMS ciphertexts/UUIDs, customer emails, scoped tokens, and `UtcCalendar`.
  - `tarpit.rs` — bounded global + per-CIDR async delay semaphore (`TarpitLimiter`).
  - `sql/` — `sqlparser`-backed (`PostgreSqlDialect`) bounded read-only PostgreSQL 16.4 decoy evaluator (`SYNTHETIC_TABLES`, `catalog.rs`, `expr.rs`, `functions.rs`, `runner.rs`).
- `src/traps/` — one directory per trap family, matching the `README.md` chapters:
  - `entry/` (Ch. 1), `react2shell/` (Ch. 2), `registry/` (Ch. 3), `auth/` (Ch. 4), `reports/` (Ch. 5), `graphql/` (Ch. 6), `webhooks/` (Ch. 7), `exports/` (Ch. 8).
- `tests/` — `maze_tracks.rs` (track-level invariants & zero-tell checks) and `http_integration.rs` (full HTTP/1.1 + HTTP/2 server tests using `serve_connection_bounded`).
- `website/` — Next.js marketing/docs site (see `website/AGENTS.md` before editing files in `website/`).

## Verification commands

Run all of these before finishing any Rust change:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo check --all-targets --locked
cargo test --all-targets
```

For changes under `website/`:

```bash
cd website && npm run check && npm run build
```

## Rust & build constraints

- **Edition & MSRV:** Rust 2024, `rust-version = "1.88"`.
- **Strict lints (`Cargo.toml`):** `unsafe_code = "forbid"`, `clippy::all = "deny"`, `clippy::pedantic = "warn"`, and `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `exit`, `await_holding_lock` are all **denied** in `src/` (allowed in tests via `clippy.toml`).
- **Pure Rust, minimal deps:** Do not introduce C/assembly build dependencies (`Dockerfile` builds a static musl binary into `FROM scratch` with `cargo build --release --locked`).
- **Keep `Cargo.lock` synced:** Any `Cargo.toml` dependency/feature edit must update `Cargo.lock` and pass `cargo check --all-targets --locked`.

## Security & defensive invariants (non-negotiable)

1. **Zero outbound network traffic & zero hack-back:** Traps must stay strictly local and harmless — never make outbound connections, never emit exploits, zip bombs, or malicious config commands.
2. **Mandatory safety headers on every HTTP response:** `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`. Strip response bodies on `HEAD` requests everywhere (including errors).
3. **Zero third-party collateral domains/accounts:**
   - All synthetic internal infrastructure hosts must use the reserved `.internal` TLD.
   - External-looking decoy customer emails must use RFC 2606 reserved domains (`.example.com`, `.example.net`, `.example.org`), never real public domains.
   - Synthetic AWS ARNs must use dummy account ID `123456789012`.
4. **Bounded CPU, memory, and connections:**
   - Never read request bodies before routing/method checks; enforce `max_body_bytes` (`32 KiB`) and `BODY_READ_TIMEOUT`.
   - Keep SQL evaluation bounded by `MAX_SQL_INPUT_BYTES`, `MAX_RECURSION_LIMIT`, `MAX_EVAL_STEPS`, `MAX_SUBQUERY_ROWS`, and `MAX_SQL_TEXT_BYTES` — any loop over attacker-controlled strings (such as `LIKE`/`ILIKE`) must charge `EvalRunner::tick()`.
   - Clamp all semaphore capacities (`max_connections`, `tarpit_slots`, `tarpit_per_cidr`) in both `Config` and constructors so `tokio::sync::Semaphore::new` can never panic.
   - Preserve connection idle timeout, max lifetime, HTTP/2 limits, and per-peer caps for untrusted peers in `src/server.rs`.
5. **Proxy & browser safety:**
   - Never trust `X-Forwarded-For` or `--client-ip-header` unless the TCP peer matches `trusted_proxies`.
   - When `--client-ip-header` is configured, **fail closed** to `peer` if missing, malformed, or duplicated — never fall back to `X-Forwarded-For`.
   - Preserve the `is_cross_site_subresource` (`Sec-Fetch-Site` / `Sec-Fetch-Dest`) guard so third-party pages cannot force browsers into unlocking the maze.
   - Keep `SinkKeys` fields private and `Config::Debug` secret-redacted; read config files via bounded `Read::take`, never `metadata().len()` + `read_to_string()`.

## Deception & realism invariants

- **Zero honeypot tells:** Never emit words like `simulated`, `simulator`, `mock`, `decoy`, `canned`, `synthetic`, `nonfunctional`, `placeholder`, or the `.invalid` TLD in any HTTP response body or header (enforced by `tests/common/mod.rs` and `tests/maze_tracks.rs`).
- **Never leak implementation errors:** Do not expose raw `sqlparser` error text (`"sql parser error: ..."`) or Rust debug output in HTTP responses.
- **Stable static decoys:** Static-looking entry traps (`/.env`, `/.git/config`, `/.aws/credentials`, `/server-status`, `/debug/vars`, `/actuator/env`, `/api/config`) must use 15-minute quantized buckets with `seal_breadcrumb_stable` so immediate retries return byte-identical bodies.
- **Honest HTTP semantics:** Return `405 Method Not Allowed` (`TrapResponse::method_not_allowed`) for unsupported methods on `POST`-only endpoints, and keep maze routing ahead of `Next-Action` interception.

## Conventions when extending `tokensink`

- Add new CLI/env options through `ConfigOption` and `Config::set_option` in `src/config.rs` so env vars and CLI flags never drift.
- Reuse existing shared helpers (`common::path::percent_decode`, `common::probes::{contains_ascii_word, sanitize_ident_token}`, `common::sql::SYNTHETIC_TABLES`, `common::sql::check_text_len`) rather than duplicating parsers/sanitizers.
- Whenever adding a new trap route or fixing a security/realism bug, add a test in `tests/maze_tracks.rs` (including the zero-tell sweep) and/or `tests/http_integration.rs`.
