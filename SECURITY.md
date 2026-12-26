# Security Policy

## Defense-in-Depth Architecture

All servers in `homelab-mcp-rs` are built on `mcp-core` and enforce:

- **Loopback-only binding by default** (`127.0.0.1:<port>`). Place servers behind a zero-trust tunnel or reverse proxy with mutual authentication.
- **Constant-time Bearer authentication** (`subtle::ConstantTimeEq`) on `/mcp`.
- **DNS rebinding protection** via strict `Host` header allowlisting (`MCP_ALLOWED_HOSTS`).
- **SHA-256 TLS certificate fingerprint pinning** via a custom `rustls` `ServerCertVerifier` for self-signed local appliances (Proxmox VE, UniFi Gateways) — never disabling certificate verification.
- **Strict input validation** on all tool arguments (IDs, node names, VMIDs, IPv4/CIDR, MAC addresses, disk paths, snapshot names, UPIDs).
- **Structured JSON audit logging** for every state-changing action with automatic secret redaction.
- **Hardened non-root containers** (`gcr.io/distroless/static-debian13:nonroot`, `UID 65532`, read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`).

## Reporting a Vulnerability

Please open a private security advisory on GitHub rather than a public issue if you discover a security vulnerability.
