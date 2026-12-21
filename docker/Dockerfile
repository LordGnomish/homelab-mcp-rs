# syntax=docker/dockerfile:1.7
ARG RUST_VERSION=1.85

FROM rust:${RUST_VERSION}-alpine AS builder
ARG BIN_NAME
WORKDIR /src

RUN apk add --no-cache musl-dev

COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

RUN test -n "${BIN_NAME}" &&     cargo build --release --bin "${BIN_NAME}" &&     cp "/src/target/release/${BIN_NAME}" /mcp-server

FROM gcr.io/distroless/static-debian12:nonroot
ARG BIN_NAME
LABEL org.opencontainers.image.title="${BIN_NAME}" \
      org.opencontainers.image.description="Hardened Rust MCP Streamable HTTP server" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

USER 65532:65532
COPY --from=builder /mcp-server /usr/local/bin/mcp-server
ENTRYPOINT ["/usr/local/bin/mcp-server"]
