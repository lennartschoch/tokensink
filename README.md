<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/logo-light.svg" />
  <img src=".github/assets/logo-light.svg" alt="tokensink logo" width="84" height="84" />
</picture>

# tokensink

**Flush hackers down the drain.**

A stateless Rust server that mimics a web server full of realistic vulnerabilities — built to keep AI pentest agents busy for as long as possible, burning through their tokens chasing secrets that don't exist.

[![Docs](https://img.shields.io/badge/docs-tokensink.io%2Fdocs-0b0b0c?style=flat-square)](https://tokensink.io/docs)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-0b0b0c?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-5a5d63?style=flat-square)](LICENSE-MIT)

[Docs](https://tokensink.io/docs) · [Quick Start](#quick-start) · [How It Works](#how-it-works) · [Proxy Setup](#wire-into-your-reverse-proxy) · [Configuration](#configuration)

</div>

---

Drop **tokensink** behind Caddy, Nginx, Traefik, or Cloudflare and route scanner probes (`/.env`, `/.git/config`, `/swagger.json`, etc.) or an unused subdomain to it. There is no LLM, no database, and zero outbound network traffic — just a single `~6 MB` binary using a few megabytes of RAM while an attacker burns context exploring a maze of fake services.

---

## How it works

AI agents stay on a target for as long as it seems to be working. tokensink is built to keep rewarding them: every probe returns something that looks like progress, so the agent stays convinced the real prize is just one step further.

1. **Bait at the front door.** Attackers find their way in through paths they already probe — leaked `/.env` files, `/.git/config`, `/.aws/credentials`, `/robots.txt`, `/swagger.json`, and a fake Next.js / React Server Components RCE (`Next-Action`). Each one carries an encrypted breadcrumb pointing to a hidden internal gateway.
2. **Hidden from everyone else.** Direct visits to the gateway return a plain `404` unless the client followed a breadcrumb (or you pass `--open-maze` for a dedicated decoy subdomain). Every service name, hostname, and header adapts to your `Host` header automatically.
3. **A little success at every step.** Following the breadcrumb opens an OpenAPI registry linking five realistic fake services. Each one looks and answers like the real thing, and each one leads to the next.

```text
  Scanner / AI Agent
        │
        ├──► /.env, /.git/config, /.aws/credentials, /robots.txt
        ├──► /swagger.json, /server-status, /debug/vars, /actuator/env
        └──► React2Shell (Next-Action) RCE probes
                    │
                    ▼  (embeds encrypted AEAD breadcrumb token)
           /<base>/registry  (OpenAPI 3.0 Hub)
        ┌──────┬────────┴────────┬──────────┬───────────┐
        ▼      ▼                 ▼          ▼           ▼
     Track 1  Track 2         Track 3    Track 4     Track 5
      Auth    Postgres SQL    GraphQL    Webhooks    Exports / KMS
     (JWKS,   (sqlparser +    (Schema,   (Dry-run    (Leases, chunks,
     step-up)  blind SQLi)     APQ)       SSRF sink)  KMS envelopes)
        ▲      │                 │          │           │
        └──────┴─────────────────┴──────────┴───────────┘
                 every track cross-links to the others
```

### Five real-world holes, ready to be found

- **Auth service** (`/<base>/auth/*`) — Plays an internal OAuth and token-exchange service, complete with a published JWKS and an impersonation endpoint. Low-privilege tokens come easily; admin is always one more step-up away.
- **Reporting database** (`/<base>/reports/*`) — Plays a PostgreSQL 16.4 reporting database with a classic injection point. It parses the injected SQL and answers with authentic errors, virtual catalog tables, and bounded timing delays, but row-level security hides every row worth stealing.
- **GraphQL gateway** (`/<base>/graphql*`) — Plays an internal GraphQL gateway with open introspection and persisted queries. It returns real typed data, but keys only ever come back masked.
- **Webhook previewer** (`/<base>/webhooks/*`) — Plays a webhook previewer that looks like an SSRF pivot into your network. Every request renders as a dry run, and nothing ever leaves the server.
- **Export archive** (`/<base>/exports/*`) — Plays a backup and export service full of chunked snapshots, truncated API keys, and KMS-wrapped secrets that look decryptable. They never are.

Read the full trap-by-trap breakdown in the [documentation](https://tokensink.io/docs).

---

## Quick start

### Prebuilt binary

Download a prebuilt static binary and its SHA-256 checksum from [GitHub Releases](https://github.com/lennartschoch/tokensink/releases/latest) (Linux `x86_64`/`aarch64` static musl and macOS Apple Silicon/Intel):

```bash
# Example: Linux x86_64 (replace v0.1.0 and target as needed)
TAG="v0.1.0"
TARGET="x86_64-unknown-linux-musl"
curl -fsSLO "https://github.com/lennartschoch/tokensink/releases/download/${TAG}/tokensink-${TAG}-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/lennartschoch/tokensink/releases/download/${TAG}/tokensink-${TAG}-${TARGET}.tar.gz.sha256"
sha256sum -c "tokensink-${TAG}-${TARGET}.tar.gz.sha256"
tar -xzf "tokensink-${TAG}-${TARGET}.tar.gz"

TOKENSINK_SECRET="$(openssl rand -hex 32)" \
  "./tokensink-${TAG}-${TARGET}/tokensink" \
  --listen 127.0.0.1:8080 \
  --base-prefix /_ops/v2 \
  --trusted-proxies 127.0.0.1/32,::1/128
```

### Docker Compose

The included [Dockerfile](Dockerfile) builds a static musl binary into `FROM scratch` running as non-root (`65532:65532`), and [docker-compose.yml](docker-compose.yml) sets `read_only: true`, `cap_drop: [ALL]`, and a `64m` memory limit.

```bash
export TOKENSINK_SECRET="$(openssl rand -hex 32)"
docker compose up -d --build
```

### Docker

```bash
docker build -t tokensink:latest .

docker run -d \
  --name tokensink \
  --restart unless-stopped \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --memory 64m \
  -p 127.0.0.1:8080:8080 \
  -e TOKENSINK_SECRET="$(openssl rand -hex 32)" \
  -e TOKENSINK_BASE_PREFIX="/_ops/v2" \
  -e TOKENSINK_TRUSTED_PROXIES="127.0.0.1/32,::1/128" \
  tokensink:latest
```

### Build from source

Requires Rust 1.88+ (pure Rust, no C dependencies):

```bash
cargo build --release --locked

TOKENSINK_SECRET="$(openssl rand -hex 32)" \
  ./target/release/tokensink \
  --listen 127.0.0.1:8080 \
  --base-prefix /_ops/v2 \
  --trusted-proxies 127.0.0.1/32,::1/128
```

### Verify it's running

```bash
# Healthcheck
curl -s http://127.0.0.1:8080/healthz
# {"status":"ok"}

# Direct visit to the maze stays hidden
curl -s -o /dev/null -w "%{http_code}\n" -H "Host: acme.com" \
  http://127.0.0.1:8080/_ops/v2/registry
# 404

# Entry bait returns a host-branded decoy with a breadcrumb into the maze
curl -s -H "Host: acme.com" http://127.0.0.1:8080/.env
```

---

## Wire into your reverse proxy

Pin a single prefix with `--base-prefix /_ops/v2` and set `--trusted-proxies` to your proxy's CIDR so each scanner gets its own IP attribution.

### Caddy

```nginx
example.com {
    @decoys {
        path /.env /.env.production /.git/config /.aws/credentials
        path /swagger.json /openapi.json /api/config /server-status /debug/vars /actuator/env /backup.sql
        path /_ops/v2 /_ops/v2/*
    }

    # Optional — ONLY enable if your site does NOT use Next.js Server Actions:
    @rsc_probes {
        header Next-Action *
    }

    handle @decoys     { reverse_proxy 127.0.0.1:8080 }
    handle @rsc_probes { reverse_proxy 127.0.0.1:8080 }
    handle             { reverse_proxy 127.0.0.1:3000 }
}
```

### Nginx

```nginx
location ~ ^/(\.env(\.production)?|\.git/config|\.aws/credentials|swagger\.json|openapi\.json|api/config|server-status|debug/vars|actuator/env|backup\.sql|_ops/v2)($|/) {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

<details>
<summary><strong>Traefik & Cloudflare</strong></summary>

**Traefik** (set `TOKENSINK_TRUSTED_PROXIES` to your Traefik container or network CIDR):

```yaml
http:
  routers:
    tokensink-decoys:
      rule: >-
        Host(`example.com`) && (
          Path(`/.env`, `/.env.production`, `/.git/config`, `/.aws/credentials`,
               `/swagger.json`, `/openapi.json`, `/api/config`, `/server-status`,
               `/debug/vars`, `/actuator/env`, `/backup.sql`) ||
          PathPrefix(`/_ops/v2`)
        )
      priority: 100
      service: tokensink
  services:
    tokensink:
      loadBalancer:
        servers:
          - url: "http://tokensink:8080"
```

**Cloudflare** (fail-closed single-IP header extraction — never falls back to `X-Forwarded-For`):

```bash
tokensink \
  --base-prefix /_ops/v2 \
  --trusted-proxies 127.0.0.1/32,::1/128 \
  --client-ip-header CF-Connecting-IP
```

</details>

> **Dedicated decoy subdomain:** You can also point an unused subdomain like `staging-api.example.com` straight at tokensink with `--open-maze` so scanners can walk into the gateway immediately.

---

## Configuration

Every option can be passed as a CLI flag or `TOKENSINK_*` environment variable (CLI flags take precedence):

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--listen` | `TOKENSINK_LISTEN` | `127.0.0.1:8080` | TCP bind address (`Dockerfile` sets `0.0.0.0:8080`) |
| `--secret` | `TOKENSINK_SECRET` | random on boot | Seed for keys, deterministic routes, and breadcrumb tokens |
| `--secret-file` | `TOKENSINK_SECRET_FILE` | *(none)* | Read deployment seed from a file (max 4 KiB) |
| `--base-prefix` | `TOKENSINK_BASE_PREFIX` | seeded on boot | Pin a custom maze prefix (e.g. `/_ops/v2`) |
| `--trusted-proxies` | `TOKENSINK_TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy CIDRs trusted for client IP headers |
| `--client-ip-header` | `TOKENSINK_CLIENT_IP_HEADER` | *(none)* | Single-IP header trusted from proxies (`CF-Connecting-IP`, `X-Real-IP`) |
| `--default-host` | `TOKENSINK_DEFAULT_HOST` | *(none)* | Fallback hostname slug when `Host` is missing or an IP literal |
| `--robots-base` | `TOKENSINK_ROBOTS_BASE` | `Allow: /` | Base `robots.txt` file to merge trap `Disallow:` lines into |
| `--token-ttl-hours` | `TOKENSINK_TOKEN_TTL_HOURS` | `4` | Breadcrumb token lifetime (`2..=6` hours) |
| `--open-maze` | `TOKENSINK_OPEN_MAZE` | `false` | Allow direct access to `/<base>/*` without a prior breadcrumb |
| `--max-connections` | `TOKENSINK_MAX_CONNECTIONS` | `512` | Max concurrent TCP connections (`16..=65535`) |
| `--tarpit-slots` | `TOKENSINK_TARPIT_SLOTS` | `32` | Global concurrent SQL timing-probe delay slots (`1..=4096`) |
| `--tarpit-per-cidr` | `TOKENSINK_TARPIT_PER_CIDR` | `2` | Max concurrent delay slots per client CIDR (`1..=64`) |
| `--tarpit-max-ms` | `TOKENSINK_TARPIT_MAX_MS` | `4000` | Maximum timing delay in milliseconds (`100..=4000`) |
| `--log-format` | `TOKENSINK_LOG_FORMAT` | `pretty` | Log output format (`pretty` or `json`) |

Built-in healthcheck: `GET /healthz` → `200 OK` (`{"status":"ok"}`).

See [tokensink.io/docs](https://tokensink.io/docs) for logging, hardening, and full trap internals.

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
