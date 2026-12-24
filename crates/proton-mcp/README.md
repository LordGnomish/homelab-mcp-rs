# proton-mcp

Production-grade Streamable HTTP MCP server for **Proton Mail Bridge** over pinned loopback IMAP (`127.0.0.1:1143`).

## Security Model

- **Pinned TLS only**: Requires either `PROTON_BRIDGE_CERT_PATH` (PEM CA/cert exported from Proton Mail Bridge) or `PROTON_BRIDGE_CERT_SHA256` (64-hex leaf SHA-256 fingerprint). Plaintext mode and arbitrary TLS certificate bypass are strictly refused.
- **Strict loopback enforcement**: Rejects non-loopback `PROTON_BRIDGE_HOST` values unless `PROTON_BRIDGE_ALLOW_NON_LOOPBACK=true` is explicitly set for an isolated container bridge network.
- **Drafts stay drafts**: `proton_create_draft` validates all RFC 5322 headers (zero CR/LF header injection) and `APPEND`s to `Drafts`. It sends nothing.
- **Send only after the owner approves**: `proton_request_send` stores the mail and returns the address of a small page. Nothing is sent. The owner opens the page, sees who gets what, presses Send and confirms once. Nothing else can send. The tool is listed only when writes are on and the page settings are complete.
- **UIDVALIDITY checks**: list, search and get return `uid_validity`. Move and flag tools require that value and refuse the write if `SELECT` reports a different one.
- **Non-destructive organization**: `proton_move_message` verifies destination mailbox existence and uses RFC 6851 `UID MOVE` — never permanent `EXPUNGE`. `proton_move_messages` does the same for up to 500 UIDs and is marked destructive because a large Trash move can lose mail after automatic clean-up.
- **Structured JSON audit logs**: Every write tool call (`proton_create_draft`, `proton_move_message`, `proton_move_messages`, `proton_set_flags`) writes one JSON line before the change and one after it, with automatic secret redaction. The main README says what they hold.
- **Read-only by default**: `MCP_READ_ONLY` is on unless it is set to a clear no. In that mode only the 4 read-only tools are listed or callable. `PROTON_READ_ONLY` keeps working for one release.
- **Untrusted mail text**: Message text is written by strangers. Treat it as untrusted content. Do not share this server's client profile with tools that make changes.

## Tools (8 total, 9 with the approval page)

Folder names are written as you see them in Proton Mail, for example `Folders/Übersicht`, in calls and in answers. The server translates them for Bridge. Every folder that `proton_list_mailboxes` shows as `selectable` works in all other tools, also with `%` or `*` in its name or a space at its end.

Sender, receivers, subject and date of a mail are the same in list, search and get, and the same as in Bridge: they come from its `ENVELOPE`. At most 3,000 receivers are shown, and at most 128 KiB of the `ENVELOPE` are read. If a mail has more, `headers_truncated` is true. `address not readable` stands for an address that Bridge cannot read. If Bridge cannot read the header at all, the subject is `(header not readable)`, and the text holds the whole mail. Dates are in RFC 3339. One that is not certain, for example with a time zone like `EST`, stays as the sender wrote it.

### Read-Only (`readOnlyHint: true, destructiveHint: false`)
1. `proton_list_mailboxes` — List folders and labels with message & unseen counts.
2. `proton_list_messages` — List recent messages in a mailbox (bounded `limit` 1..50, optional `offset` and `unseen_only`). Newest means by arrival date, not by UID: the first sync of Bridge runs from the newest message to the oldest, so old mail has the high numbers. The dates are read in blocks of 5,000, so no line grows with the mailbox. Returns `uid_validity`.
3. `proton_search_messages` — Search by `from`, `subject`, `text`, `since` / `before` (`YYYY-MM-DD`), `unseen_only` (strictly sanitized IMAP search). SEARCH result lines are accepted up to a bounded 2 MiB cap. The answer holds the newest `limit` matches by arrival date. Returns `uid_validity`.
4. `proton_get_message` — Fetch headers, bounded plain-text body (or stripped HTML fallback), and attachment metadata. In HTML, letters such as `&uuml;` and `&euro;` are decoded. Loads at most the first MiB of the text, attachments stay on the server. The message stays unread. The size of an attachment is calculated and can be a few bytes off. For an attached mail it can be `null`. Returns `uid_validity`.

### Audited Safe Writes (`readOnlyHint: false`)
5. `proton_create_draft` — Create validated RFC 5322 draft and `APPEND` to `Drafts`.
6. `proton_move_message` — Move message by UID to an existing mailbox (e.g. `Archive`, `Trash`, or a folder). Requires `uid_validity`. `moved` is true only if the message is no longer in the source. A target under `Labels/` only adds the label, the message stays where it is.
7. `proton_move_messages` — Move 1..500 messages by UID in one call (`UID MOVE` with a compressed UID set). Requires `uid_validity`. `destructiveHint: true`. The answer and the audit line name `moved_uids`, `unmoved_uids` and `unknown_uids`. Unknown means that the server reported an error or did not answer: Bridge may have moved these messages at Proton and shows it only after its next sync. It also means that somebody else moved some of them at the same moment.
8. `proton_set_flags` — Update `\Seen` (read/unread) and/or `\Flagged` (starred/unstarred) flags. Requires `uid_validity`.
9. `proton_request_send` — Store a mail (receivers with optional names, subject, text, optional attachments) and return `id` and `approval_url`. Listed only with writes on and complete page settings. `destructiveHint: true`.

## The approval page

The assistant prepares a mail and gives you a link. You open the page, see every receiver with name and address, the subject, the full text and the names and sizes of the attachments, press Send, and confirm once. A No is on both steps. The Yes stands further down. The buttons rest for a second after the page came up.

The page has its own host name, for example `https://approve.example.com`, and its own Cloudflare Access application. Do not add that name to `MCP_ALLOWED_HOSTS`. In Access: only your e-mail address, a login that needs you in person every time, managed OAuth off, no service token.

| Setting | Value |
| --- | --- |
| `PROTON_APPROVAL_BASE_URL` | `https://approve.example.com`, without a path |
| `CF_ACCESS_TEAM_DOMAIN` | `https://your-team.cloudflareaccess.com` |
| `CF_ACCESS_AUD` | the Application Audience (AUD) Tag of the page application |
| `PROTON_OWNER_EMAIL` | the e-mail address that you sign in with |
| `PROTON_APPROVAL_DIR` | a directory the server can write, for the queue |

All five must be set together. With only some of them the server does not start. Without them nothing can be approved. An entry expires after 30 minutes, and at most ten are waiting.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `MCP_BIND_HOST` | No | `127.0.0.1` | HTTP bind address |
| `MCP_PORT` | No | `8776` | HTTP listen port |
| `MCP_BEARER_TOKEN` | Yes | — | Constant-time Bearer token for `POST /mcp` |
| `MCP_ALLOWED_HOSTS` | No | `127.0.0.1:*,localhost:*` | DNS rebinding `Host` allowlist |
| `PROTON_BRIDGE_HOST` | No | `127.0.0.1` | Proton Mail Bridge IMAP host (loopback enforced by default) |
| `PROTON_BRIDGE_IMAP_PORT` | No | `1143` | Proton Mail Bridge IMAP port |
| `PROTON_BRIDGE_SMTP_PORT` | No | `1025` | Proton Mail Bridge SMTP port, used only after the owner approves |
| `PROTON_BRIDGE_ALLOW_NON_LOOPBACK` | No | `false` | Allow non-loopback Bridge host on isolated container networks |
| `PROTON_BRIDGE_TLS_MODE` | No | `starttls` | `starttls` (default) or `tls` (implicit IMAPS) |
| `PROTON_BRIDGE_TLS_SERVER_NAME` | No | `PROTON_BRIDGE_HOST` | TLS SNI server name |
| `PROTON_BRIDGE_CERT_PATH` | One of cert/sha256 | — | Path to Proton Mail Bridge PEM certificate |
| `PROTON_BRIDGE_CERT_SHA256` | One of cert/sha256 | — | 64-hex SHA-256 leaf certificate fingerprint |
| `PROTON_BRIDGE_USERNAME` | Yes | — | Proton Mail Bridge IMAP username |
| `PROTON_BRIDGE_PASSWORD` | Yes | — | Proton Mail Bridge generated IMAP password |
| `PROTON_BRIDGE_FROM_ADDRESS` | No | `PROTON_BRIDGE_USERNAME` | Default `From:` address for `proton_create_draft` |
| `PROTON_DRAFTS_MAILBOX` | No | `Drafts` | Target Drafts mailbox name |
| `MCP_READ_ONLY` | No | `true` | Hide and block write tools unless set to a clear no |
| `PROTON_READ_ONLY` | No | — | Legacy alias for `MCP_READ_ONLY`, kept for one release |
| `PROTON_BRIDGE_TIMEOUT_SECS` | No | `15` | Per-operation IMAP/TLS timeout (1..120s) |
| `PROTON_MAX_BODY_BYTES` | No | `65536` | Max plain-text body size returned by `proton_get_message` |
| `PROTON_APPROVAL_BASE_URL` | Together | — | `https://approve.example.com` |
| `CF_ACCESS_TEAM_DOMAIN` | Together | — | Access team domain |
| `CF_ACCESS_AUD` | Together | — | AUD tag of the page application |
| `PROTON_OWNER_EMAIL` | Together | — | Owner e-mail address |
| `PROTON_APPROVAL_DIR` | Together | — | Writable directory for the queue |
