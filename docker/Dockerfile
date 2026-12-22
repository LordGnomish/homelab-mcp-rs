# syntax=docker/dockerfile:1.7
# rust:1.85-bookworm
FROM rust:1.85-bookworm@sha256:e51d0265072d2d9d5d320f6a44dde6b9ef13653b035098febd68cce8fa7c0bc4 AS builder
ARG BIN_NAME
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl

COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

RUN test -n "${BIN_NAME}" \
    && cargo build --release --target x86_64-unknown-linux-musl --bin "${BIN_NAME}" \
    && cp "/src/target/x86_64-unknown-linux-musl/release/${BIN_NAME}" /mcp-server

# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG BIN_NAME
LABEL org.opencontainers.image.title="${BIN_NAME}" \
      org.opencontainers.image.description="Hardened static Rust MCP Streamable HTTP server" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

USER 65532:65532
COPY --from=builder /mcp-server /usr/local/bin/mcp-server
ENTRYPOINT ["/usr/local/bin/mcp-server"]
