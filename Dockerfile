# syntax=docker/dockerfile:1

FROM rust:1.88-slim AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY src ./src

# Pure-Rust musl targets use rustc's bundled rust-lld + static musl CRT by default,
# keeping host proc-macros on glibc while producing a fully static binary for FROM scratch.
RUN arch="$(uname -m)" \
    && target="${arch}-unknown-linux-musl" \
    && rustup target add "$target" \
    && cargo build --release --locked --target "$target" \
    && cp "target/${target}/release/tokensink" /tmp/tokensink \
    && ! readelf -l /tmp/tokensink | grep -q INTERP

FROM scratch
COPY --from=builder /tmp/tokensink /tokensink

USER 65532:65532
EXPOSE 8080

ENV TOKENSINK_LISTEN=0.0.0.0:8080
ENV TOKENSINK_LOG_FORMAT=json

ENTRYPOINT ["/tokensink"]
