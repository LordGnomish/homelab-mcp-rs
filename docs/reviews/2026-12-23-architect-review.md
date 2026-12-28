# Architect review of `main`, 23 December 2026

The open items stand in [2026-12-28-architect-review.md](2026-12-28-architect-review.md) now. This file stays as the reason for what was changed.

Commit reviewed: `aa37ff4`. All 13 crates were read.

"Run" means the behaviour was reproduced with a local fake upstream, or checked against the vendor's published API file. "Read" means code and vendor documentation only.

## Summary

The base is good and can stay as it is: TLS pinning, the constant-time token check, the ID checks, and the pinned Actions and base images.

The weak part is between a valid request and the real device. A tool can answer "ok" while the device got something else. The tests do not notice, because the fake upstreams accept any body.

Work through the items in order. One item is one pull request. The rules are in `AGENTS.md`.

## First

### R21. Nothing reaches a person without the owner's approval

The owner's rule of 23 December 2026. This item comes before all other open items.

- **Where:** `crates/home-assistant-mcp/src/validate.rs`, `crates/home-assistant-mcp/src/tools.rs` (`call_service`), `crates/nextcloud-mcp/src/tools.rs` (`create_share`), `crates/proton-mcp/src/config.rs`.
- **Must:**
  - No tool sends a mail, a message, an invitation or a share notice to a person. The server prepares it, the owner sends it. Once R23 exists, the server may also send exactly what the owner has approved there.
  - A `confirm_*` field is not an approval, because the model fills it in.
  - Home Assistant: a list of allowed domains decides what `call_service` can call at all. The confirm for sensitive domains stays on top of it. Services that send text to people are not on the list, and text that is read out loud counts as text. A setting may name the owner's own devices, it is empty by default. Such a device never opens the way for another receiver.
  - Scenes cannot carry a text, so `scene.turn_on` stays possible, with the confirm until R6. Scripts and automations can send, so only those that the owner names in a setting on the machine can be started. That list is empty by default, and a tool that could never succeed is not listed.
  - Nextcloud: `create_share` refuses shares that notify a person or a group. Public links follow R9.
  - Proton Mail stays draft-only. The unused SMTP setting goes away.
- **Done when:** a table test in each of the three servers names every tool and shows that none of them can send to a person, with zero upstream calls for each refused one.

### R1. Refuse arguments the tool does not know (run)

- **Where:** `crates/mcp-core/src/protocol.rs` (`ToolRegistry`). Only evcc-mcp and home-assistant-mcp set `additionalProperties: false` today.
- **Now:** a misspelled or unsupported argument is dropped and the call goes ahead.
- **Must:** check arguments against the tool's own schema in one place, before the handler runs. Unknown field, missing field or wrong type gives error -32602, and nothing is sent upstream.
- **Done when:** one test loops over every tool of every server, adds a field called `not_a_field`, and gets an error with zero upstream calls.

### R2. UniFi firewall rules must match what was asked (run)

- **Where:** `crates/unifi-mcp/src/tools/write.rs:20-137` (create), `139-247` (update), `249-328` (delete).
- **Now:** `source_network_ids`, `destination_network_ids` and `source_ports` are offered (lines 35-37) but never sent, so the rule covers the whole zone. The body does not follow Ubiquiti's published schema: `portFilter` belongs inside `trafficFilter`, each address and port item needs a type, `matchOpposite` is missing, and `protocolFilter` needs a protocol object. Update sends back read-only fields.
- **Must:**
  - Build the body in the published format for Network 10.2 and later. Refuse older versions with a clear message.
  - If a restriction cannot be sent, refuse the call. Never create a wider rule than asked.
  - After a create or update, read the rule back and compare it with the request. Report a difference as an error.
  - If a BLOCK rule covers IPv4 only, say so in the answer.
  - Update and delete accept only policies whose origin is `USER_DEFINED`. Anything else, or no origin, is refused.
  - A new policy is stored switched off, compared, and only then switched on. After an unclear answer the tool looks at the gateway and says what is there. An update keeps every field that it does not know.
- **Done when:** each body is checked in tests against the published format (see R14), and there is one test per input field that proves the field is in the body.

### R3. One write switch for all servers (run)

- **Where:** `crates/mcp-core`, then every server.
- **Now:** unifi, home-assistant, nextcloud, paperless and immich have no read-only switch. Where a switch exists, writes are on by default. The `confirm_*` fields are filled in by the model itself, so they stop slips, not wrong decisions.
- **Must:** one switch in the core, on by default, based on `read_only_hint`. In read-only mode write tools are neither listed nor callable. A value that is not a clear yes or no stops the start. The old names keep working for one release.
- **Done when:** one table test covers every server with: not set, `true`, `false`, and a bad value.

### R4. Write the audit line before the call (run)

- **Where:** `crates/mcp-core/src/audit.rs:102-115`, `crates/mcp-core/src/server.rs` (`TimeoutLayer`), every write tool.
- **Now:** the line is written when the upstream call returns. If the request is cut off before that, the change may be made without a trace. A log file that cannot be written gives no warning.
- **Must:**
  - Write an `intent` line before the upstream call and a `result` line after it, with the same id.
  - Refuse the write if the `intent` line cannot be stored.
  - Say what changed, with old and new value, not only which object.
  - Add `code`, `pin`, `psk` and `passphrase` to the redaction list (`audit.rs:9-20`).
- **Done when:** a test cuts the client connection during a slow upstream call and still finds the `intent` line. One shared test runs over every write tool of every server: the `intent` line comes first, and nothing is sent upstream if it cannot be stored. The core holds no helper that no server calls.

### R5. Upstream secrets stay out of answers (run)

- **Where:** `crates/unifi-mcp/src/tools/read.rs:515-545`, then all read tools that pass on raw upstream data.
- **Must:** read tools return a fixed list of fields. As a second net, the core drops any key that starts with `x_` or names a password, key, token or secret. The audit log and the answers take the names of secret fields from one list in the core.
- **Done when:** the fake upstream puts a marker in every secret field, and no tool answer contains the marker. One table checks both: names that must be hidden, such as `psk`, `passphrase`, `authorization` and `ssh_key`, and names that must stay in an answer, such as `status_code`, `country_code` and `keyboard`.

### R13. One place that reads the answers of the upstreams (run)

This item moved up on 23 December 2026, because the next items build on true answers.

- **Where:** a new file in `crates/mcp-core/src/`, `client.rs` of the ten HTTP servers, a new `clippy.toml`.
- **Now:** every server sends the request, reads the answer and checks the status by itself, in 17 places. Answers are read into memory without a limit. One Home Assistant list call over a 38 MB answer took the process from 16 to 144 MB. The example gives each container 64 MB.
- **Must:**
  - One function in the core sends, reads and checks. A server keeps only its address, its login header and what an answer means. CI refuses code that reads an answer anywhere else (`disallowed-methods` of clippy).
  - One shared limit for the size, with a clear error. It fits the memory of the example. Tools that need a small part of a large answer must not keep the rest, `render_template` included.
  - An answer that is cut off, too large or in the wrong format is an error, also with status 200. For a read, an empty answer is an error too, and so is one in which the tool finds nothing that it knows. Two tools show a text that can be empty, `render_template` and `list_error_log_summary`: there an empty text is a result if the upstream says where it ends. After a write the error says that the change may have been made. A tool that reads a list and writes it back sends nothing if the list is missing or cut off.
  - After a write or for a health check, each server keeps what counts as a good answer today, also an empty or plain text one. An error keeps the status of the upstream. Its text is short and holds no address and no secret.
- **Done when:** the first commit only moves the code, and every test passes unchanged. The second commit changes the rules. A shared test gives every tool an answer that is cut off: each tool that reads it says error, and no write follows. The pull request shows for all tools that the old and the new program send the same request and give the same result when the answer is good.
- **Comes after:** R4 and R5. It comes before R6, because R6, R7, R9, R12 and R14 build on these answers.

### R6. Home Assistant: the confirm rule covers indirect calls (run)

- **Where:** `crates/home-assistant-mcp/src/validate.rs:7-17`, `src/tools.rs:682-740` and `trigger_automation`.
- **Must:**
  - Apply the rule to the devices that will change, not only to the domain in the service name. Scenes, scripts, automations and groups count too. If the affected devices cannot be known, ask for the confirm.
  - `trigger_automation` respects the automation's own conditions unless the caller says otherwise.
  - Refused calls are written to the audit log.
  - Add an optional list of allowed entities.
- **Done when:** there is one test per indirect way, each refused without the confirm.

### R7. Taking a lock off needs the same care as the action behind it (run)

- **Where:** `crates/hetzner-mcp/src/tools/write.rs:372-460` (`change_server_protection`), `15-78` (`power_action_server`).
- **Now:** Hetzner's delete protection can be switched off without a confirm, and clients see the tool as not destructive. The list of protected servers is not checked for power actions.
- **Must:** switching protection off needs the exact `confirm_server_name`, as `delete_server` does. Put it in a separate tool marked destructive, or leave it out. Servers in `HETZNER_PROTECTED_SERVERS` refuse shutdown, reboot and poweroff.
- **Done when:** both cases have a test with zero upstream calls.

### R26. Proton Mail: every tool shows the same message the same way (run)

- **Where:** `crates/proton-mcp/src/imap.rs`, `src/validate.rs`, `README.md`.
- **Must:**
  - Sender, receivers, subject and date of a message are the same in `proton_list_messages`, `proton_search_messages` and `proton_get_message`, and the same as in Bridge. They come from `ENVELOPE`. That line gets its own limit, because a message with very many receivers makes a long one.
  - Every folder in the answer of `proton_list_mailboxes` works in every other tool, also with `%` or `*` in its name or a space at its end.
  - Letters written as HTML entities, such as `&uuml;` and `&euro;`, are decoded in the text.
- **Done when:** tests with lines recorded from Bridge's IMAP server show each point.
- **Comes after:** R22.

### R25. `render_template` is the owner's choice (run)

- **Where:** `crates/home-assistant-mcp/src/tools.rs`, `src/config.rs`, `README.md`.
- **Why:** the other read tools answer with a fixed list of fields. A template is a small program that decides itself what it shows.
- **Must:** the tool is listed and callable only with `HOME_ASSISTANT_TEMPLATES=yes`. A value that is not a clear yes or no stops the start, as in R3. The README says how to switch it on.
- **Done when:** a test starts the real program with and without the setting.

## Next

### R8. UniFi switch ports (run)

- **Where:** `crates/unifi-mcp/src/tools/write.rs:330-482`.
- **Now:** a call with only `native_vlan_id` changes nothing and answers "ok". A port number the switch does not have is accepted. If the uplink check has no data, it lets the call through.
- **Must:** find the network for the VLAN id or refuse. Refuse unknown ports. No data in a safety check means no. Read the port back after the change.

### R9. Nextcloud (run)

- **Where:** `crates/nextcloud-mcp/src/client.rs`, `src/tools.rs:398-500`.
- **Must:**
  - Public links are read-only unless asked otherwise, and need an expiry date or a password plus a confirm. The audit line names each field by itself: path, rights, expiry date and whether a password is set, never the password.
  - `list_files` returns decoded names that can be used in the next call. It does not count the folder itself.
  - An OCS error inside an HTTP 200 answer is an error.

### R11. Proton Mail: large mailboxes and moving many messages (run, except where noted)

- **Where:** `crates/proton-mcp/src/imap.rs`, `src/tools/`.
- **Must:**
  - Ask only for the newest messages. The list of all message ids does not have to fit into one answer.
  - Return `uid_validity` with every message. The tools that move or flag messages require it and refuse if it has changed, so a rebuilt mailbox cannot hit the wrong message. (read)
  - Moving many messages in one call is possible up to a fixed number. The answer and the audit line say which messages moved and which did not. The tool is marked destructive.
- **Done when:** a mailbox with 13,000 messages can be listed. A changed `uid_validity` leads to no move and no flag change. A move that stops halfway is reported as such.

### R12. Immich 3 (read)

- **Where:** `crates/immich-mcp/src/tools.rs:127-180`, `201-265`.
- **Must:** follow the version 3 API: `shared` is now `isShared`, albums no longer contain `assets`, and some timeline parameters are gone. State the supported versions in the README and check the version at start.

### R14. Test against the vendor's API file (read)

- **Why:** this is the reason R2, R8 and R12 were not noticed. The fake upstreams accept any body.
- **Must:** keep an extract of the published OpenAPI file for each vendor that has one: paths, field names, types and limits, made by a script from the file with a pinned SHA-256. Store the vendor's own file or its texts only if its licence allows it. In tests, the fake upstream checks path, query and body against the extract. `crates/unifi-mcp/openapi/` is the example. The checker and the script exist only once. The next pull request for this item starts with a commit that only moves them: `openapi_check.rs` into the test helpers of `mcp-core`, `extract.py` into `scripts/`. The UniFi tests pass unchanged. For Postgres (teslamate-mcp) run the queries against a real database in CI.
- **Do this together with R2,** then add the other vendors one by one.

### R22. Proton Mail: addresses, folder names and size (run, except where noted)

- **Where:** `crates/proton-mcp/src/validate.rs`, `src/imap.rs`, `README.md`.
- **Must:**
  - One entry in a list of receivers is exactly one address.
  - Folder names with letters outside ASCII use the IMAP encoding in both directions. (read)
  - Only the text part of a message is loaded, not the whole message with its attachments. (read)
  - Read-only by default (R3). The README says that mail text is written by strangers and that this server should not share a client profile with tools that change things.
- **Done when:** there is one test for each of the first three points, and the README has the note.

### R23. Send after the owner's approval

The owner's decision of 23 December 2026: sending is fine, but always with the owner's approval. This text became more precise on the same day, after the first page of this kind was built and tried in a real browser.

- **Where:** `crates/mcp-core` for the queue and the page, `crates/proton-mcp` as the first server that uses them.
- **How it feels:** the assistant prepares a mail and gives the owner a link. The owner opens a small page, sees who gets what, presses send and confirms once. Nothing else can send.
- **Must, the tool:** a tool that wants to reach a person stores the message in the server and answers with an id and the address of the page. It sends nothing. Receivers, subject, text and attachments cannot be changed afterwards. An entry expires after 30 minutes, and at most ten are waiting, also with many requests at once. The limit is checked before anything goes upstream.
- **Must, who gets in:**
  - The page belongs to the server that sends. It has its own host name and its own Cloudflare Access application, and it answers only there. `/mcp` never answers there and refuses a token that carries the audience of the page.
  - The server checks the Access token itself: signature, audience, issuer, time, and the owner's e-mail address from the settings. A service token, the MCP token and every request with an `Authorization` header are refused. Without complete settings nothing can be approved, and settings that cannot work stop the start.
  - Signing keys that are withdrawn end within the hour. A failed download of the keys does not lock the owner out, and the page says that the login cannot be checked right now.
- **Must, what the owner sees:**
  - All receivers with name and address, the subject, the full text and the names and sizes of the attachments, as plain text and wrapped on a phone. The owner can open each attachment before the decision. Long gaps and characters that a screen does not show are marked, in names too.
  - Two steps, and a No in both. The button of the second step stands at another place. The buttons rest for a second after the page came up, and again after a press on a resting button. The page cannot be shown inside another page.
  - The page is true at every moment: what is missing, what is on its way, and one of three results: sent, nothing was sent (only if that is certain), or not certain. It says the same after a second press, a reload and a restart.
- **Must, sending:**
  - Both steps need a one-time value from the page. Send means exactly the stored message, once, also with two presses at the same time and with a second program that uses the same folder by mistake.
  - From the last press on it does not matter what the browser does. The send has its own time limit, and the result is always written down.
  - "The owner said yes" in a tool call is not an approval, because the server cannot know who said it.
- **Must, traces:** the audit log has the request, a decision that counted, and the result, with the id and without the text. Text, receivers and attachments are deleted after the decision or the time limit, and after one day for "not certain".
- **Done when:** tests run login, page and queue together and replace only the calls upstream. Nothing goes out without the page, with a service token, with the MCP token, with another e-mail address, with a bad signature, without the one-time value and after the time limit. An approved message goes out once. CI counts every step from the button to the call that sends, so a tool that approves by itself turns it red. Both buttons were tried in a real browser at phone size.

## Later

- **R33. adguard-mcp goes** (decided by the owner on 25 December 2026): nobody uses this server any more, so R10 is dropped. One pull request takes out the crate, its place in the workspace, in `ci.yml`, in `docker-compose.example.yml` and in `scripts/extract.py`, its rows in the README and in the shared tests, and `add_custom_rule` in `test_support.rs`. Nothing else changes. `docs/upgrading.md` says instead: stop this container and take it out of your compose file. After that `git grep -i adguard` finds only that sentence and this item.
- **R15. metrics-mcp** (run): the 1000-point limit is skipped when dates are given as text (`src/tools.rs:134-150`). Monitor names with letters outside ASCII are garbled. Two monitors with the same name are merged.
- **R16. teslamate-mcp** (run): `efficiency_wh_per_km` in `list_cars` shows kWh per km, so the number is 1000 times too small. A value that cannot be read is an error, not `0` or `null`. `get_vampire_drain` returns hours per state but no battery loss. The README shows how to make a database user that can only read the tables of the tools, CI runs every tool as this user, and `get_teslamate_health` says whether the user in use could change data.
- **R17. evcc-mcp** (read): in `set_battery_grid_charge_limit` and `set_loadpoint_vehicle` a missing argument means "delete". Ask for an explicit `clear: true`. `get_energy_summary` knows the newer names too: `autarkyHome`, `autarkyLoadpoints` and `effectivePlanSoc`. The name of a vehicle can have a colon, and there is a mode `smart`.
- **R18. unifi-mcp** (run): `console_id` is offered by many tools and never used. The other two points of this item came with R14.
- **R24. unifi-mcp** (read): an input `connection_states` for firewall policies. Without it a BLOCK or REJECT policy covers every state and can also stop replies.
- **R27. home-assistant-mcp** (run): `run_script` says "ok" if the script is still running from an earlier start and did not start again. It has to say so, as `trigger_automation` does since R6.
- **R28. nextcloud-mcp** (run): `delete_share` takes the id as `create_share` and `list_shares` show it, they show a text and it wants a number. `move_path` says in its answer if the new folder has a public link, so the caller knows who can see the file.
- **R29. unifi-mcp** (read): in `update_switch_port` a port on which another switch or an access point hangs asks for a confirm too. The device record has these ports in `downlink_table`. With an input for a list of networks, `custom` and `customize` can come back.
- **R30. mcp-core** (run): a read tool is an error if its list is missing, as README point 7 says, also if a number next to the list came. The place is `project_named_list`. The shared test that gives every tool a broken answer also checks that a tool with `read_only_hint` only reads. Only `search_assets`, `check_config` and `render_template` may ask with a POST.
- **R31. paperless-mcp** (read): the order by `correspondent` works, Paperless calls it `correspondent__name`. A title has at most 128 characters, and an archive number ends at 4294967295.
- **R32. proton-mcp** (run), after R23: a tool says what became of a mail by its id: waiting, sent, not sent or not certain, without the text. The other refusals of Bridge that are certain also lead to "nothing was sent", for example a sender that is no address of the account. `proton_create_draft` writes only into the drafts folder from the settings, so its input `drafts_mailbox` goes. `PROTON_BRIDGE_CERT_PATH` works with the certificate that Bridge writes. The compose example shows a Bridge that the container can reach. If the form of the queue file changes, a test starts the new version with a file of the old one, and the old version with a file of the new one. In it are a mail that waits, one that was sent and one that is not certain, and nothing goes out by itself.
- **R19. Protocol** (run): `notifications/cancelled` must be answered with 202 and no body (`protocol.rs:187`).
- **R20. Builds and documents** (read): build with `--locked`. Pin the scanner images in `ci.yml` and `security.yml`, they use `latest`. `SECURITY.md` names a different base image than the Dockerfile. The base image is `static-debian13`, because the Debian 12 one gets no updates any more. The secret scan also reads merge commits, and it is red if git gave it nothing to read. The crate `r3-read-only-table` stays, because the shared table of R4 lives there. It gets a name that fits both. The part that `tests/write_switch.rs` of the twelve servers already checks with the real programs goes. Remove what nothing uses: `validate_storage_name`, `validate_ipv4_or_cidr`, `validate_event_type`, and the dependency lines (`serde`, `tracing`, `tracing-subscriber`, `axum`) that their crates do not use.

## Not checked

- How a real UniFi gateway reacts to the body sent today: it may refuse it or ignore parts of it.
- Whether a real UniFi gateway always sends the list `port_overrides` of a switch, also if no port has settings of its own. Without that list `update_switch_port` sends nothing.
- Whether a changed switch port shows up in the device list of a real UniFi gateway at once. If it comes later, `update_switch_port` says "not changed so far" although it was, and needs a short wait before it looks.
- How proton-mcp works with a real Proton account. It was tried with the real Bridge 3.27.3, the fake Proton of Bridge's own tests and invented mails, also for sending.
- How the real Cloudflare Access leads back to the approval page after a new login, and whether its buttons are still called as the README says.
- How a real Immich reacts to a name that it does not know, and whether its search leaves out archived or hidden photos. immich-mcp was tried with a fake made from the published files.
