# homelab-mcp-rs

Production-grade, defense-in-depth **Model Context Protocol (MCP)** Streamable HTTP servers for self-hosted homelab and cloud infrastructure, written in **Rust**.

Dual-licensed under **MIT** and **Apache-2.0**.

## Workspace Crates

| Crate | Default Port | Tools | Security Highlights |
| --- | --- | --- | --- |
| `mcp-core` | — | Shared library | Streamable HTTP JSON-RPC 2.0 (`/mcp`), `/healthz`, constant-time Bearer auth (`subtle`), DNS rebinding `Host` allowlist, custom `rustls` SHA-256 leaf cert pinning, structured JSON audit logger with secret redaction, strict input validators |
| `proxmox-mcp` | `8769` | **23** (18 RO + 5 audited writes; 18 if `PROXMOX_READ_ONLY=true`) | `PVEAPIToken` auth, SHA-256 TLS pinning, strict node/VMID/disk/UPID/snapshot validation, destructive rollback/delete `confirm=true` guard, optional `PROXMOX_READ_ONLY=true` toggle |
| `unifi-mcp` | `8765` | **25** (20 RO + 5 audited writes) | Local gateway `X-API-KEY` + SHA-256 TLS pinning, firewall policies for Network 10.2+ (stored switched off, compared, then switched on; only `USER_DEFINED` ones can be changed), protected-policy `confirm_protected=true` guard, uplink switch-port `confirm_uplink=true` guard |
| `hetzner-mcp` | `8766` | **19** (14 RO + 5 audited writes; 14 if `HETZNER_READ_ONLY=true`) | Exact `confirm_server_name` guard on delete/resize, delete/rebuild protection toggle (disable refused for protected servers), `HETZNER_PROTECTED_SERVERS` denylist, optional `HETZNER_READ_ONLY=true` toggle, structured JSON audit logging |
| `evcc-mcp` | `8767` | **21** (7 RO + 14 audited controls) | Optional Bearer/password auth + SHA-256 TLS pinning, strict numeric/enum/ID bounds validation on all loadpoint, vehicle-plan, and battery controls |
| `home-assistant-mcp` | `8774` | **13** by default (11 RO + 2 audited writes; `run_script` / `trigger_automation` only if `HOME_ASSISTANT_ALLOWED_ACTIONS` names them) | Long-Lived Access Token Bearer auth + SHA-256 TLS pinning, `call_service` allow-list, sensitive domains need `confirm_sensitive=true` and an exact `entity_id`, notify only for `HOME_ASSISTANT_OWNER_DEVICES` (empty by default), redacted error-log summary |

| `teslamate-mcp` | `8768` | **12** (strictly read-only SQL) | `sqlx` PostgreSQL pool enforcing `default_transaction_read_only=on` and `statement_timeout=5000ms`, 100% parameterized queries, zero raw SQL input |
| `paperless-mcp` | `8770` | **11** (8 RO + 3 audited writes) | Paperless-ngx token auth, strict pagination/ordering/color/ID validation, audited metadata & tag updates |
| `adguard-mcp` | `8771` | **11** (6 RO + 5 audited writes) | AdGuard Home Basic auth, strict DNS rewrite domain/answer & custom rule validation, audited protection/filtering/rewrite mutations |
| `immich-mcp` | `8772` | **10** (8 RO + 2 audited writes) | Immich `x-api-key` auth, strict UUID validation, smart/metadata search, audited album creation & asset assignment |
| `metrics-mcp` | `8773` | **7** (strictly read-only) | Prometheus/VictoriaMetrics PromQL queries with timeout & 1000-point cap + Uptime Kuma `/metrics` exposition parser |
| `nextcloud-mcp` | `8775` | **13** (9 RO + 4 audited writes) | Nextcloud WebDAV + OCS v2 API (`OCS-APIRequest: true`), strict WebDAV path normalization & traversal protection, `quick-xml` PROPFIND parser, public-link shares only (`create_share` refuses notifying user/group/email shares), audited MKCOL/share/MOVE |
| `proton-mcp` | `8776` | **8** (4 RO + 3 audited safe writes + 1 destructive batch move; 4 if `PROTON_READ_ONLY=true`) | Proton Mail Bridge loopback IMAP (`127.0.0.1:1143`), mandatory PEM or SHA-256 TLS pinning, bounded large-mailbox listing, `uid_validity` checks, sanitized IMAP search, RFC 5322 draft-only `APPEND` (never auto-sends), single and batch `UID MOVE` (never `EXPUNGE`), audited writes |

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
