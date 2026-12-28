# Architect review of `main`, 28 December 2026

This is the list of open work now. It takes the place of the list of 23 December: R1 to R23, R25 to R28, R30 and R33 are done. The old file stays, because it says why each item was needed.

"Run" means the behaviour was reproduced with a real program or a local fake. "Read" means code and vendor documentation only.

Fourteen pull requests came to `main` on 26 December without a verdict. They were reviewed afterwards, and what was missing is repaired. Two things to remember for the next ones:

- A pull request is merged after `VERDICT: APPROVED`, by the architect, and never before.
- Work comes only from this list. If a comment and this list say different things, the list counts, or you write `QUESTION:` and wait for the answer.

Work through the items in order. One item is one pull request. The rules are in `AGENTS.md`.

## Open items

### R32. Proton Mail: what became of a mail (run)

- **Where:** `crates/proton-mcp`, `crates/mcp-core/src/approval`, `docker-compose.example.yml`.
- **Must:**
  - A tool says what became of a mail by its id: waiting, sent, not sent or not certain, without the text.
  - Every refusal of Bridge that is certain leads to "nothing was sent", for example a sender that is no address of the account.
  - `proton_create_draft` writes only into the drafts folder from the settings, so its input `drafts_mailbox` goes.
  - `PROTON_BRIDGE_CERT_PATH` works with the certificate that Bridge writes. The compose example shows a Bridge that the container can reach.
- **Only if the form of the queue file changes:** a test starts the new version with a file of the old one, and the old version with a file of the new one. Nothing goes out by itself. A stored file of today is in the tests already. Files that the server does not know stay where they are and never stop the start.
- **Done when:** there is one test per point, and the compose example starts with the fake Bridge of the tests.

### R29. UniFi: a port that carries another device (read)

- **Where:** `crates/unifi-mcp/src/tools/write.rs` (`update_switch_port`).
- **Must:** a port on which another switch or an access point hangs asks for a confirm, as the uplink does. The device record has these ports in `downlink_table`. No data means no. With an input for a list of networks, `custom` and `customize` can come back.
- **Done when:** one test per kind of device on the port, each refused without the confirm and with zero upstream writes.

### R24. UniFi: which connections a firewall policy covers (read)

- **Where:** `crates/unifi-mcp/src/tools/write.rs` (`create_firewall_policy`, `update_firewall_policy`).
- **Must:** an input `connection_states`. Without it a BLOCK or REJECT policy covers every state and can also stop replies, so the answer says which states the policy covers.
- **Done when:** the field is in the body in the published form, and the policy that is read back is compared with it.

### R31. Paperless: three limits (read)

- **Where:** `crates/paperless-mcp/src`.
- **Must:** the order by `correspondent` works, Paperless calls it `correspondent__name`. A title has at most 128 characters, and an archive number ends at 4294967295.
- **Done when:** each of the three has one line in a test.

### R34. Builds and documents, the rest of R20 (read)

- **Where:** `docker/Dockerfile`, `.github/workflows/ci.yml`, `.github/workflows/security.yml`, `crates/r3-read-only-table`, and the `Cargo.toml` of the servers.
- **Must:**
  - Every build and every test uses `--locked`.
  - The secret scan also reads merge commits, and it is red if git gave it nothing to read.
  - The crate `r3-read-only-table` gets a name that fits both of its tables. The part that `tests/write_switch.rs` of the servers already checks with the real programs goes.
  - What nothing uses goes: `validate_storage_name`, `validate_ipv4_or_cidr`, `validate_event_type`, and the dependency lines (`serde`, `tracing`, `tracing-subscriber`) that their crates do not use.
- **Done when:** a changed version in `Cargo.toml` without its `Cargo.lock` stops each build, and an invented secret in a merge commit turns the scan red.

## By hand, now and then

Five scanner images in `ci.yml` and `security.yml` have a fixed version and a digest. Nobody raises them by itself. Whoever changes a workflow looks whether there is a newer one, and changes version and digest together.

## Not checked

- How a real UniFi gateway reacts to the body of a firewall policy: it may refuse it or ignore parts of it.
- Whether a real UniFi gateway always sends the list `port_overrides` of a switch, also if no port has settings of its own. Without that list `update_switch_port` sends nothing.
- Whether a changed switch port shows up in the device list of a real UniFi gateway at once. If it comes later, `update_switch_port` says "not changed so far" although it was, and needs a short wait before it looks.
- How proton-mcp works with a real Proton account. It was tried with the real Bridge 3.27.3, the fake Proton of Bridge's own tests and invented mails, also for sending.
- How the real Cloudflare Access leads back to the approval page after a new login, and whether its buttons are still called as the README says.
- How a real Immich reacts to a name that it does not know, and whether its search leaves out archived or hidden photos. immich-mcp was tried with a fake made from the published files.
- teslamate-mcp was tried with the tables that TeslaMate 4.6.0 makes itself and invented rows, home-assistant-mcp with Home Assistant 2026.2.3 and 2026.12.3, evcc-mcp with evcc 0.203.5 and 0.321.1, nextcloud-mcp with Nextcloud 35.0.4, metrics-mcp with Prometheus 3.3.1. Older versions may answer in another way.
