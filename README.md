# homelab-mcp-rs

Production-grade, defense-in-depth **Model Context Protocol (MCP)** Streamable HTTP servers for self-hosted homelab and cloud infrastructure, written in **Rust**.

Dual-licensed under **MIT** and **Apache-2.0**.

## Workspace Crates

| Crate | Default Port | Tools | Security Highlights |
| --- | --- | --- | --- |
| `mcp-core` | — | Shared library | Streamable HTTP JSON-RPC 2.0 (`/mcp`), `/healthz`, constant-time Bearer auth (`subtle`), DNS rebinding `Host` allowlist, custom `rustls` SHA-256 leaf cert pinning, structured JSON audit logger with secret redaction, strict input validators |
| `proxmox-mcp` | `8769` | **20** (16 RO + 4 audited writes) | `PVEAPIToken` auth, SHA-256 TLS pinning, strict node/VMID/disk/UPID/snapshot validation, destructive rollback `confirm=true` guard |
| `unifi-mcp` | `8765` | **25** (20 RO + 5 audited writes) | Local gateway `X-API-KEY` + SHA-256 TLS pinning, blocks `SYSTEM_DEFINED` firewall edits, protected-policy `confirm_protected=true` guard, uplink switch-port `confirm_uplink=true` guard |
| `hetzner-mcp` | `8766` | **14** (strictly GET-only) | Compile-time and runtime GET-only HTTP client; no mutating methods exist |
| `evcc-mcp` | `8767` | **20** (7 RO + 13 audited controls) | Optional Bearer/password auth + SHA-256 TLS pinning, strict numeric/enum/ID bounds validation on all loadpoint, vehicle-plan, and battery controls |
| `home-assistant-mcp` | `8774` | **16** (11 RO + 5 audited writes) | Long-Lived Access Token Bearer auth + SHA-256 TLS pinning, strict entity/domain/service validation, `confirm_sensitive=true` guard for sensitive domains (`lock`, `alarm_control_panel`, `cover`, `homeassistant`, `hassio`, `update`), redacted error-log summary |

## Security Model

1. **Loopback-only by default**: Bind containers to `127.0.0.1` and expose via a zero-trust tunnel or authenticated reverse proxy.
2. **Constant-time Bearer authentication**: Every `POST /mcp` request is authenticated with `subtle::ConstantTimeEq`. `GET /healthz` exposes minimal health metadata only.
3. **DNS rebinding protection**: Requests with an unrecognized `Host` header are rejected with `403 Forbidden`.
4. **SHA-256 TLS certificate pinning**: Local appliances with self-signed certificates are verified against an exact SHA-256 leaf digest using a custom `rustls::client::danger::ServerCertVerifier` — never `danger_accept_invalid_certs`.
5. **Audited writes**: Every state-changing tool call emits a single-line JSON audit event with automatic recursive secret redaction.
6. **Minimal distroless containers**: Multi-stage Rust builds produce tiny non-root (`65532:65532`) images with `read_only: true` and `cap_drop: [ALL]`.

## Quick Start

```bash
# Run checks and tests locally
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run an individual server locally
export MCP_BEARER_TOKEN="replace-with-strong-random-token"
export PROXMOX_BASE_URL="https://192.0.2.10:8006"
export PROXMOX_API_TOKEN_ID="mcp@pve!monitor"
export PROXMOX_API_TOKEN_SECRET="replace-with-token-secret"
export PROXMOX_TLS_FINGERPRINT="aa:bb:..." # optional 64-hex SHA-256 leaf digest
cargo run --release --bin proxmox-mcp
```

See `docker-compose.example.yml` for hardened Docker Compose deployment templates.
