# proton-mcp

Production-grade Streamable HTTP MCP server for **Proton Mail Bridge** over pinned loopback IMAP (`127.0.0.1:1143`), and SMTP for mails that the owner has approved.

## Security Model

- **Pinned TLS only**: Requires either `PROTON_BRIDGE_CERT_PATH` (the PEM certificate that Proton Mail Bridge writes) or `PROTON_BRIDGE_CERT_SHA256` (64-hex leaf SHA-256 fingerprint). The certificate is pinned by its digest, so it works also if Bridge is reached under another name than `127.0.0.1`. Plaintext mode and arbitrary TLS certificate bypass are strictly refused.
- **Strict loopback enforcement**: Rejects non-loopback `PROTON_BRIDGE_HOST` values unless `PROTON_BRIDGE_ALLOW_NON_LOOPBACK=true` is explicitly set for an isolated container bridge network. Bridge itself listens only on `127.0.0.1`, so in `docker-compose.example.yml` the container uses the network of the host.
- **Drafts stay drafts**: `proton_create_draft` validates all RFC 5322 headers (zero CR/LF header injection) and `APPEND`s to the drafts folder from `PROTON_DRAFTS_MAILBOX`. It sends nothing.
- **Nothing goes out without the owner's yes**: `proton_request_send` only stores a mail. It goes out after two presses on [the approval page](#the-approval-page). Nothing else in this program can send.
- **UIDVALIDITY checks**: list, search and get return `uid_validity`. Move and flag tools require that value and refuse the write if `SELECT` reports a different one.
- **Non-destructive organization**: `proton_move_message` verifies destination mailbox existence and uses RFC 6851 `UID MOVE` — never permanent `EXPUNGE`. `proton_move_messages` does the same for up to 500 UIDs and is marked destructive because a large Trash move can lose mail after automatic clean-up.
- **Structured JSON audit logs**: Every write tool call (`proton_create_draft`, `proton_move_message`, `proton_move_messages`, `proton_set_flags`) writes one JSON line before the change and one after it, with automatic secret redaction. The main README says what they hold.
- **Read-only by default**: `MCP_READ_ONLY` is on unless it is set to a clear no. In that mode only the read-only tools are listed or callable, 4 or with the approval page 5. `PROTON_READ_ONLY` keeps working for one release.
- **Untrusted mail text**: Message text is written by strangers. Treat it as untrusted content. Do not share this server's client profile with tools that make changes.

## Tools (8 total, 10 with the approval page)

Folder names are written as you see them in Proton Mail, for example `Folders/Übersicht`, in calls and in answers. The server translates them for Bridge. Every folder that `proton_list_mailboxes` shows as `selectable` works in all other tools, also with `%` or `*` in its name or a space at its end.

Sender, receivers, subject and date of a mail are the same in list, search and get, and the same as in Bridge: they come from its `ENVELOPE`. At most 3,000 receivers are shown, and at most 128 KiB of the `ENVELOPE` are read. If a mail has more, `headers_truncated` is true. `address not readable` stands for an address that Bridge cannot read. If Bridge cannot read the header at all, the subject is `(header not readable)`, and the text holds the whole mail. Dates are in RFC 3339. One that is not certain, for example with a time zone like `EST`, stays as the sender wrote it.

### Read-Only (`readOnlyHint: true, destructiveHint: false`)
1. `proton_list_mailboxes` — List folders and labels with message & unseen counts.
2. `proton_list_messages` — List recent messages in a mailbox (bounded `limit` 1..50, optional `offset` and `unseen_only`). Newest means by arrival date, not by UID: the first sync of Bridge runs from the newest message to the oldest, so old mail has the high numbers. The dates are read in blocks of 5,000, so no line grows with the mailbox. Returns `uid_validity`.
3. `proton_search_messages` — Search by `from`, `subject`, `text`, `since` / `before` (`YYYY-MM-DD`), `unseen_only` (strictly sanitized IMAP search). SEARCH result lines are accepted up to a bounded 2 MiB cap. The answer holds the newest `limit` matches by arrival date. Returns `uid_validity`.
4. `proton_get_message` — Fetch headers, bounded plain-text body (or stripped HTML fallback), and attachment metadata. In HTML, letters such as `&uuml;` and `&euro;` are decoded. Loads at most the first MiB of the text, attachments stay on the server. The message stays unread. The size of an attachment is calculated and can be a few bytes off. For an attached mail it can be `null`. Returns `uid_validity`.

### Audited Safe Writes (`readOnlyHint: false`)
5. `proton_create_draft` — Create validated RFC 5322 draft and `APPEND` to the drafts folder from the settings.
6. `proton_move_message` — Move message by UID to an existing mailbox (e.g. `Archive`, `Trash`, or a folder). Requires `uid_validity`. `moved` is true only if the message is no longer in the source. A target under `Labels/` only adds the label, the message stays where it is.
7. `proton_move_messages` — Move 1..500 messages by UID in one call (`UID MOVE` with a compressed UID set). Requires `uid_validity`. `destructiveHint: true`. The answer and the audit line name `moved_uids`, `unmoved_uids` and `unknown_uids`. Unknown means that the server reported an error or did not answer: Bridge may have moved these messages at Proton and shows it only after its next sync. It also means that somebody else moved some of them at the same moment.
8. `proton_set_flags` — Update `\Seen` (read/unread) and/or `\Flagged` (starred/unstarred) flags. Requires `uid_validity`.

### With the approval page
9. `proton_mail_status` — Say what became of a mail by the `id` that `proton_request_send` returned: `waiting`, `sent`, `not sent` or `not certain`. It is also `not certain` while it is being sent, for at most five minutes. The answer has no text, no receivers and no subject. (`readOnlyHint: true`)
10. `proton_request_send` — Store a mail for the owner and return `id` and `approval_url`. Sends nothing. Each entry in `to`, `cc` and `bcc` has one `address` and an optional `name`. Optional are `from`, `from_name` and up to 5 `attachments` in base64. The whole call may have 256 KB, so the files together about 180 KB. (`readOnlyHint: false`)

## The approval page

**What it does**
- It shows the sender and every receiver with address and name, the subject, the whole text, and every attachment with name, size and a link to open it. Exactly that goes out, and to nobody else. Long gaps and characters that nobody sees are marked. `=?` in a subject or a name is refused, because mail programs show another text for it.
- The address stands first, because the names come from the assistant.
- Send leads to a second step, "Yes, send to …". You can say no in both steps.
- You can decide for 30 minutes, at most ten mails wait, and a yes sends once.
- "Sent" means that Bridge has taken the mail. If it is certain that nothing went out, the page says why and you can decide again. "Not certain" means that there was no clear answer. Then look in your mailbox before you send it again.
- Receivers, subject, text and attachments are deleted after the decision or the time limit, after "not certain" one day after the request. A sent mail stays in your mailbox like every other.
- The audit log has the request, the decision and the result with the id, without receivers and text.

**What Bridge does on its own**
- It sends the same text to the same people only once in 30 minutes, also if a name is different. The second mail is called sent, but does not go out.
- If your Proton account attaches your public key to mails, it does so here too. The page does not show that.

**How to set it up**

The page is only as safe as the login in front of it. An AI client that is signed in through Cloudflare Access on your behalf carries the same token as your browser, so the page needs its own host name and its own application.

1. In the tunnel, add a second public host name, for example `approve.example.com`, to the same service. Do not add it to `MCP_ALLOWED_HOSTS`.
2. In Cloudflare Access, create a **new** application only for this host name. Do not add the name to the application of `/mcp`.
   - One policy: Allow, with only your own e-mail address. No service token.
   - Managed OAuth stays off.
   - Session duration: 15 minutes. The default is 24 hours, and for that long the page opens without a new login, whatever the MFA settings say.
   - Every login in person: turn on independent MFA in the Access settings. Then add your own security key or the fingerprint of your phone at once, in the App Launcher under Account, MFA devices. As long as you have none there, somebody who can read a code in your mail could add their own.
   - In this application choose Authentication, MFA, Custom MFA settings, allow only security key and biometrics, and set the authentication duration to "Require every login". Without this step a login to any other application of your team opens the page without a question. A code by mail is not enough, because the assistant can read your mail.
3. In Bridge, the connection mode of SMTP has to be STARTTLS, also if IMAP uses SSL.
4. Set all five settings, and `MCP_READ_ONLY` to `false`. With only some of the five the server does not start. With the compose example write `MCP_READ_ONLY: "false"` into the block of proton-mcp, because in `.env` it lets all servers change things.

| Setting | Value |
| --- | --- |
| `PROTON_APPROVAL_BASE_URL` | `https://approve.example.com`, without a path |
| `CF_ACCESS_TEAM_DOMAIN` | `https://your-team.cloudflareaccess.com` |
| `CF_ACCESS_AUD` | the Application Audience (AUD) Tag of the new application |
| `PROTON_OWNER_EMAIL` | the e-mail address that you sign in with |
| `PROTON_APPROVAL_DIR` | a folder on a local disk, only for this server, for the mails that wait. The server must be able to write there. `docker-compose.example.yml` sets it |

5. Restart the server and let the assistant prepare three different mails to yourself, before it writes to anybody else.
   - Say no to the first one. Nothing comes.
   - Say yes to the second one. It comes once and looks as it did on the page. Go back in the browser and press again: no other mail comes.
   - Open the link of the third one in a browser that is not signed in. Cloudflare asks for your login first, and with another e-mail address than yours the page stays closed.
   - The audit log has the lines of all three, without your address.

The server checks signature, audience, issuer, time and address of every login itself. It refuses service tokens, every request with an `Authorization` header, and `/mcp` with a login of this application. If it refuses you, its log says why.

**What no setting can prevent:** an AI that controls your browser or your computer can press the buttons too. A program that knows the password of Bridge can send without this server.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `MCP_BIND_HOST` | No | `127.0.0.1` | HTTP bind address |
| `MCP_PORT` | No | `8776` | HTTP listen port |
| `MCP_BEARER_TOKEN` | Yes | — | Constant-time Bearer token for `POST /mcp` |
| `MCP_ALLOWED_HOSTS` | No | `127.0.0.1:*,localhost:*` | DNS rebinding `Host` allowlist |
| `PROTON_BRIDGE_HOST` | No | `127.0.0.1` | Proton Mail Bridge IMAP host (loopback enforced by default) |
| `PROTON_BRIDGE_IMAP_PORT` | No | `1143` | Proton Mail Bridge IMAP port |
| `PROTON_BRIDGE_SMTP_PORT` | No | `1025` | Proton Mail Bridge SMTP port, only for approved mails |
| `PROTON_BRIDGE_ALLOW_NON_LOOPBACK` | No | `false` | Allow non-loopback Bridge host on isolated container networks |
| `PROTON_BRIDGE_TLS_MODE` | No | `starttls` | `starttls` (default) or `tls` (implicit IMAPS) |
| `PROTON_BRIDGE_TLS_SERVER_NAME` | No | `PROTON_BRIDGE_HOST` | TLS SNI server name |
| `PROTON_BRIDGE_CERT_PATH` | One of cert/sha256 | — | Path to the PEM certificate that Proton Mail Bridge exports. Only the user of Bridge can read that file, so a server with another user, as in a container, needs a copy that it can read |
| `PROTON_BRIDGE_CERT_SHA256` | One of cert/sha256 | — | 64-hex SHA-256 leaf certificate fingerprint. `docker-compose.example.yml` has the command that shows it |
| `PROTON_BRIDGE_USERNAME` | Yes | — | Proton Mail Bridge IMAP username |
| `PROTON_BRIDGE_PASSWORD` | Yes | — | Proton Mail Bridge generated IMAP password |
| `PROTON_BRIDGE_FROM_ADDRESS` | No | `PROTON_BRIDGE_USERNAME` | Default `From:` address for drafts and mails |
| `PROTON_DRAFTS_MAILBOX` | No | `Drafts` | Target Drafts mailbox name |
| `MCP_READ_ONLY` | No | `true` | Hide and block write tools unless set to a clear no |
| `PROTON_READ_ONLY` | No | — | Legacy alias for `MCP_READ_ONLY`, kept for one release |
| `PROTON_BRIDGE_TIMEOUT_SECS` | No | `15` | Per-operation IMAP/TLS timeout (1..120s) |
| `PROTON_MAX_BODY_BYTES` | No | `65536` | Max plain-text body size returned by `proton_get_message` |
