# homelab-mcp-rs

Production-grade, defense-in-depth **Model Context Protocol (MCP)** Streamable HTTP servers for self-hosted homelab and cloud infrastructure, written in **Rust**.

Dual-licensed under **MIT** and **Apache-2.0**.

## Workspace Crates

| Crate | Default Port | Tools | Security Highlights |
| --- | --- | --- | --- |
| `mcp-core` | — | Shared library | Streamable HTTP JSON-RPC 2.0 (`/mcp`), `/healthz`, constant-time Bearer auth (`subtle`), DNS rebinding `Host` allowlist, custom `rustls` SHA-256 leaf cert pinning, structured JSON audit logger with secret redaction, strict input validators, one `MCP_READ_ONLY` write switch (on by default) |
| `proxmox-mcp` | `8769` | **18** by default (23 if `MCP_READ_ONLY=false`: 18 RO + 5 audited writes) | `PVEAPIToken` auth, SHA-256 TLS pinning, strict node/VMID/disk/UPID/snapshot validation, destructive rollback/delete `confirm=true` guard, read-only by default |
| `unifi-mcp` | `8765` | **20** by default (25 if `MCP_READ_ONLY=false`: 20 RO + 5 audited writes) | Local gateway `X-API-KEY` + SHA-256 TLS pinning, firewall policies for Network 10.2+ (stored switched off, compared, then switched on; only `USER_DEFINED` ones can be changed), protected-policy `confirm_protected=true` guard, switch ports (network by VLAN id or by id from `list_networks`, profile by id from `list_port_profiles`; the uplink needs `confirm_uplink=true`; refused if it is not known whether a port is the uplink, and for VLAN settings next to a profile; all ports are read back) |
| `hetzner-mcp` | `8766` | **14** by default (20 if `MCP_READ_ONLY=false`: 14 RO + 6 audited writes) | Exact `confirm_server_name` guard on delete, resize and switching protection off, `HETZNER_PROTECTED_SERVERS` refuses delete, protection off, shutdown, reboot and poweroff, read-only by default, structured JSON audit logging |
| `evcc-mcp` | `8767` | **7** by default (21 if `MCP_READ_ONLY=false`: 7 RO + 14 audited controls) | Optional Bearer/password auth + SHA-256 TLS pinning, strict numeric/enum/ID bounds validation on all loadpoint, vehicle-plan, and battery controls |
| `home-assistant-mcp` | `8774` | **10** by default (12 if `MCP_READ_ONLY=false`: 10 RO + 2 audited writes; 11 / 13 if `HOME_ASSISTANT_TEMPLATES=yes`; `run_script` / `trigger_automation` only if `HOME_ASSISTANT_ALLOWED_ACTIONS` names them) | Long-Lived Access Token Bearer auth + SHA-256 TLS pinning, `call_service` allow-list, sensitive domains need `confirm_sensitive=true` and an exact `entity_id`, so do scripts, automations and every scene that is not known to be harmless, optional list of allowed entities, notify only for `HOME_ASSISTANT_OWNER_DEVICES` (empty by default), `render_template` only if `HOME_ASSISTANT_TEMPLATES` is a clear yes, redacted error-log summary |
| `teslamate-mcp` | `8768` | **12** (strictly read-only SQL) | Explicit least-privilege SELECT-only database role, `default_transaction_read_only=on`, `statement_timeout=5000ms`, parameterized queries, and health reporting of direct data-change privileges |
| `paperless-mcp` | `8770` | **8** by default (11 if `MCP_READ_ONLY=false`: 8 RO + 3 audited writes) | Paperless-ngx token auth, strict pagination/ordering/color/ID validation, audited metadata & tag updates |
| `adguard-mcp` | `8771` | **6** by default (11 if `MCP_READ_ONLY=false`: 6 RO + 5 audited writes) | AdGuard Home Basic auth, strict DNS rewrite domain/answer & custom rule validation, audited protection/filtering/rewrite mutations |
| `immich-mcp` | `8772` | **8** by default (10 if `MCP_READ_ONLY=false`: 8 RO + 2 audited writes) | Immich 3 or later (checked at the start and by `/healthz`), `x-api-key` auth, strict UUID validation, smart/metadata search, audited album creation & asset assignment |
| `metrics-mcp` | `8773` | **7** (strictly read-only) | Prometheus/VictoriaMetrics PromQL queries with timeout & 1000-point cap + Uptime Kuma `/metrics` exposition parser |
| `nextcloud-mcp` | `8775` | **9** by default (13 if `MCP_READ_ONLY=false`: 9 RO + 4 audited writes) | Nextcloud WebDAV + OCS v2 API (`OCS-APIRequest: true`), strict WebDAV path normalization & traversal protection, `quick-xml` PROPFIND parser with decoded names, public-link shares only (`create_share` refuses notifying user/group/email shares; a link is read-only unless asked otherwise and needs an expiry date or a password plus `confirm_public_link=true`; the longest time for a link is a setting of Nextcloud), an OCS error inside HTTP 200 is an error, audited MKCOL/share/MOVE |
| `proton-mcp` | `8776` | **4** by default (8 if `MCP_READ_ONLY=false`: 4 RO + 3 audited safe writes + 1 destructive batch move; 9 with the approval page) | Proton Mail Bridge loopback IMAP (`127.0.0.1:1143`), mandatory PEM or SHA-256 TLS pinning, bounded large-mailbox listing, `uid_validity` checks, sanitized IMAP search, RFC 5322 drafts by `APPEND`, a mail goes out only after the owner said yes on a page of its own (point 14), single and batch `UID MOVE` (never `EXPUNGE`), audited writes |

## Security Model

1. **Loopback-only by default**: Bind containers to `127.0.0.1` and expose via a zero-trust tunnel or authenticated reverse proxy.
2. **Constant-time Bearer authentication**: Every `POST /mcp` request is authenticated with `subtle::ConstantTimeEq`. `GET /healthz` exposes minimal health metadata only.
3. **DNS rebinding protection**: Requests with an unrecognized `Host` header are rejected with `403 Forbidden`.
4. **SHA-256 TLS certificate pinning**: Local appliances with self-signed certificates are verified against an exact SHA-256 leaf digest using a custom `rustls::client::danger::ServerCertVerifier` — never `danger_accept_invalid_certs`.
5. **Read-only by default**: `MCP_READ_ONLY` is on unless it is set to a clear no. Write tools (`readOnlyHint: false`) are neither listed nor callable in that mode. A value that is not a clear yes or no stops the start. The older names `PROXMOX_READ_ONLY`, `HETZNER_READ_ONLY`, `EVCC_READ_ONLY` and `PROTON_READ_ONLY` keep working for one release. If an older name and `MCP_READ_ONLY` disagree, the start stops too. The start line in the log says which mode is on (`read_only`).
6. **Audited writes**: Every state-changing tool call writes an `intent` line before the upstream call and a `result` line after it, with the same id and with the old and the new value. The write is refused if the intent line cannot be stored. Many tools first read the old value and wait up to five seconds for it. The result is `ok` (`success` for the tools of `proton-mcp`) if the upstream has accepted the change. It is `error` if nothing was sent or the upstream did not do what was asked, and the line says so if a part was done. In all other cases it is `unknown`: the call was cut off, no answer came, it cannot be read, or the upstream had a failure of its own (HTTP 5xx). A service of Home Assistant can have several steps, so there a refusal (HTTP 400) is `unknown` too. Proxmox and Hetzner work on an accepted change afterwards, the line has the id of that task. For Home Assistant the line has the entities that changed while the call ran, with their new state (`changed_during_call`). A device that reports later is missing there, and the list is empty if nothing changed. If no named entity is there or available, the call is an error, and so are `set_input_helper` if Home Assistant ignores the value and `trigger_automation` if the automation did not start, for example because of its own condition. After `unknown`, or if the result line is missing because the process ended, look at the device: the change may have been made. An old value of `null` means that there was none, or that the tool makes something new and did not look. `unknown` means that it is not known. Two calls at the same moment can log the same old value. Only tools that replace a whole list or policy wait for each other: `add_custom_rule`, `assign_document_tags`, `update_switch_port` and the firewall tools. Secret fields, including `code`, `pin`, `psk` and `passphrase`, are redacted, and so are the values of Home Assistant helpers that may hold a code. The lines go to stdout. Set `MCP_AUDIT_LOG_FILE` to keep them in a file too, with one file per server and in a folder that the server can write to. If it cannot, the log says so at the start.
7. **No secrets in answers**: Read tools return a fixed list of fields, also inside objects. The core also drops any JSON key that starts with `x_` or names a password, key, token, or secret. The audit log takes the names from the same list. In a URL the core hides the password of the login and parameters such as `token` or `api_key`. In log lines, notes and error texts it also hides the value of a pair such as `password=...`. `[REDACTED]` stands in its place. Home Assistant helpers that may hold a code do not show it: text fields in password mode, and text, number and select helpers with a name such as `door_pin` or `Gate code`. The core knows such names in English and a few in German and Turkish. For any other name use a text field in password mode. If fields are missing for one of these reasons, a second text in the answer names them. If the names do not fit, it counts the rest. If a read tool finds none of its fields, or not the list that it shows, that is an error.
8. **Bounded upstream answers**: One place in the core sends every HTTP request and reads every answer. An answer that is cut off, larger than 8 MiB or not the expected data is an error, also with HTTP 200. Many small parts need far more memory than their text, so for them the limit comes earlier: the data of one answer gets about 48 of the 64 MB in the example. The states of Home Assistant are read one by one, and its error log can have any size. An error keeps the status of the upstream and says why in one short line, without addresses and secrets. After a write without a certain end it says that the change may have been made.
9. **Minimal distroless containers**: Multi-stage Rust builds produce tiny non-root (`65532:65532`) images with `read_only: true` and `cap_drop: [ALL]`.
10. **Mail text is written by strangers**: Do not give `proton-mcp` the same client profile as tools that change things.
11. **Home Assistant writes**: `HOME_ASSISTANT_ALLOWED_ACTIONS` lists the scripts and automations that may be started, and is empty by default. Nobody can see from outside what they change, so each start needs `confirm_sensitive=true`. A scene or a group needs it unless everything in it could be changed without it, and a scene that does not name its devices always needs it. The assistant fills in the confirm, so it stops slips and is not an approval. `HOME_ASSISTANT_ALLOWED_ENTITIES` is an optional limit for all writes except notify. If it is set, a call has to name its entities (no area, device, label or floor), and each of them must be on the list, together with everything in a scene or a group. A script or an automation counts as itself, so it has to be on both lists. With the list, a scene that does not name its devices is refused, and so is a call whose states do not come within five seconds. `trigger_automation` respects the automation's own conditions unless `skip_condition=true`. A refused call has one line in the audit log with the outcome `refused`.
12. **Hetzner writes**: `HETZNER_PROTECTED_SERVERS` is an optional list of servers, by id or name, separated by commas. Nobody can delete, shut down, reboot or power off such a server here, or switch its delete and rebuild protection off. An id is safer than a name, because a name on the list no longer counts after a rename at Hetzner. An entry that can be neither stops the start. With a list, every stop first reads the name of the server and is refused if it does not come. A resize stays possible, but Hetzner only resizes a server that is switched off. A refused call has one line in the audit log with the outcome `blocked`.
13. **Home Assistant templates**: the other read tools answer with a fixed list of fields. A template is a small program that decides itself what it shows, so `render_template` is off until the owner switches it on. Set `HOME_ASSISTANT_TEMPLATES=yes` (or `true` or `1`) to list and allow the tool. Unset, `no`, `false` and `0` leave it off. A value that is not a clear yes or no stops the start.
14. **Nothing goes to a person without the owner's yes**: `proton_request_send` stores a mail and returns the address of a page. Nothing is sent. There the owner sees who gets what, can open the attachments, and decides in two steps within 30 minutes. Nothing else in these servers sends a mail, and CI counts every step of that way. The page answers only on a host name of its own and only to the owner. The server checks the login of Cloudflare Access itself: signature, audience, issuer, time and address. It refuses service tokens and every request with an `Authorization` header. `/mcp` never answers on that host and refuses a login of the page. Without the settings there is no page and no such tool. Settings that are incomplete or cannot work stop the start. [How to set it up](crates/proton-mcp/README.md#the-approval-page).

## Quick Start

Do you run a version from before 24 December 2026? Read [docs/upgrading.md](docs/upgrading.md) before you update.

```bash
# Run checks and tests locally
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace # TeslaMate integration also needs the disposable TESLAMATE_TEST_DATABASE_URL below

# Run an individual server locally
export MCP_BEARER_TOKEN="replace-with-strong-random-token"
# export MCP_READ_ONLY="false" # only if this server may change things
export PROXMOX_BASE_URL="https://192.0.2.10:8006"
export PROXMOX_API_TOKEN_ID="mcp@pve!monitor"
export PROXMOX_API_TOKEN_SECRET="replace-with-token-secret"
export PROXMOX_TLS_FINGERPRINT="aa:bb:..." # optional 64-hex SHA-256 leaf digest
cargo run --release --bin proxmox-mcp
```

### TeslaMate read-only role and data contract

`list_cars` reads `cars.efficiency` in **kWh/km** and returns `efficiency_wh_per_km` in **Wh/km**, multiplying the source value by 1000. Missing, zero, negative, non-finite, or unreadable efficiency is an error.

`get_vampire_drain` treats `states` only as connectivity, following the [TeslaMate v4.6.0 schema and states dashboard](https://github.com/teslamate-org/teslamate/blob/v4.6.0/grafana/dashboards/states.json). It clips connectivity intervals to the requested window and subtracts actual `drives`, `charging_processes`, and `updates`. Activity uses the actual half-open `[start_date, end_date)` interval, not the dashboard's visualization offset; a null activity end remains active through the evaluation time. Simultaneous activity types are unioned, not double-subtracted, and zero-length activities are no-ops. The response names this as `classification_contract: states_minus_drive_charge_update_intervals_open_to_evaluation`.

`battery_loss_pct` is **signed net percentage points** per connectivity state: positive means loss and negative means gain, returned as `battery_loss_semantics: signed_net_percentage_points`. Each remaining half-open segment needs two distinct sample timestamps inside that segment. The first and last samples are ordered by timestamp and position id, and each must be at most **15 minutes** from its respective boundary. Samples before the start, at the end, or during drive/charge/update activity are not used. `intervals` counts the remaining segments. Invalid activity intervals, overlapping or end-before-start connectivity intervals, future interval ends, stale or missing samples, and invalid battery levels are errors, even when activity fully covers the invalid connectivity interval. States and positions outside the evaluation window are excluded.

Create a dedicated login and grant SELECT only on the seven tables used by the tools. This migration is deliberately **additive**. Run it as a database administrator after replacing the placeholder password and checking that the tables are in `public`:

```sql
CREATE ROLE teslamate_ro
    LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
    PASSWORD 'replace-with-a-secret-from-your-secret-store';
GRANT CONNECT ON DATABASE teslamate TO teslamate_ro;
GRANT USAGE ON SCHEMA public TO teslamate_ro;
GRANT SELECT ON TABLE
    public.cars,
    public.positions,
    public.drives,
    public.geofences,
    public.charging_processes,
    public.states,
    public.updates
TO teslamate_ro;
```

These grants do not remove existing `PUBLIC`, inherited, or other privileges. Inspect the effective privileges before calling the role restricted. If write or object-creation access remains, stop and prepare a separately reviewed migration; do not apply blanket privilege revokes as part of this additive change. Do not add default privileges for future tables.

After connecting with `teslamate_ro`, `get_teslamate_health` should report `"can_change_data": false` and `"can_change_data_scope": "direct_role_privileges_only"`. The first field is a narrow diagnostic of direct DML, table ownership/DDL, and database/schema CREATE privileges, independently of the session's read-only setting. It is **not comprehensive proof of database read-only enforcement**; effective privileges and session controls still need separate review.

For the PostgreSQL integration tests, set `TESLAMATE_TEST_DATABASE_URL` only to a **loopback, disposable** administrator connection whose database name starts with `teslamate_mcp_test_`. The tests use a fixed UTC evaluation clock, create and drop uniquely named databases and authenticated non-superuser roles, grant SELECT only on the allowlisted tables, run every tool as that role, and verify restricted-table SELECT and DDL/DML denial plus time-window, closed/open drive/charge/update interval, simultaneous-activity, subsecond-boundary, fully-covered-invalid, and malformed-data cases. Never point this variable at a real TeslaMate database.

See `docker-compose.example.yml` for hardened Docker Compose deployment templates.
