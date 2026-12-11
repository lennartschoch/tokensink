# syntax=docker/dockerfile:1

FROM rust:1.88-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN arch="$(uname -m)" \
    && target="${arch}-unknown-linux-musl" \
    && rustup target add "$target" \
    && target_env="$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')" \
    && export "CARGO_TARGET_${target_env}_LINKER=musl-gcc" \
    && export "CARGO_TARGET_${target_env}_RUSTFLAGS=-C target-feature=+crt-static" \
    && cargo build --release --locked --target "$target" \
    && cp "target/${target}/release/tokensink" /tmp/tokensink

FROM scratch
COPY --from=builder /tmp/tokensink /tokensink

USER 65532:65532
EXPOSE 8080

ENV TOKENSINK_LISTEN=0.0.0.0:8080
ENV TOKENSINK_LOG_FORMAT=json

ENTRYPOINT ["/tokensink"]
