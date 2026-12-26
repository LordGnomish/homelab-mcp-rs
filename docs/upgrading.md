# Upgrading an installation from before 24 December 2026

This page is for you if the line `starting MCP Streamable HTTP server` in the log of a server has no `read_only`. With Docker you find it with `docker compose logs unifi-mcp`. Do sections 1 to 3 in this order. Sections 5 and 6 are for calls and programs that you wrote yourself.

## 1. Add the new settings

Put them next to the other settings of each server, with Docker in `docker-compose.yml` under `environment`. The old version ignores them and can keep running.

```yaml
      # every server: "false" lets it change things, as before. "true" lets it only read.
      MCP_READ_ONLY: "false"
      # home-assistant, only what you use: scripts and automations that may be started,
      # devices that may get a message, and templates
      HOME_ASSISTANT_ALLOWED_ACTIONS: "script.good_night,automation.hall_light"
      HOME_ASSISTANT_OWNER_DEVICES: "notify.mobile_app_my_phone"
      HOME_ASSISTANT_TEMPLATES: "yes"
```

- Without Docker, for example in an env file, the line is `MCP_READ_ONLY=false`, with no comment behind it.
- With Docker, a line in `.env` alone does nothing. A server only gets the names in its own block.
- Without `MCP_READ_ONLY` a server only reads, unless its older name is set to `false`.
- `MCP_READ_ONLY`, its older names and `HOME_ASSISTANT_TEMPLATES` take only `true`, `yes`, `1`, `false`, `no` or `0`. Anything else, also an empty value, stops the start.
- **proxmox, hetzner, proton, evcc:** the older names `PROXMOX_READ_ONLY`, `HETZNER_READ_ONLY`, `PROTON_READ_ONLY` and `EVCC_READ_ONLY` work for one more release. If one is set, give it the same value as `MCP_READ_ONLY`, or the server does not start. The old example file sets the first three to `false`.
- **hetzner:** `HETZNER_PROTECTED_SERVERS` takes ids or names with commas between them. Anything else in it stops the start. These servers can no longer be shut down, rebooted or powered off here.
- **immich:** needs Immich 3 or later. Update Immich first, with an older one the server does not start.
- **`MCP_AUDIT_LOG_FILE`:** if you use it and the server cannot write that file, it refuses every change.

## 2. Try one server next to the old one

Write down what `git rev-parse --short HEAD` says, you need it to go back. Then run `git pull`.

The old version keeps running on its port. Both talk to your real devices, and the calls here only read. For another server than unifi change the name, the two ports and the call. With the approval page both versions of proton-mcp show the same waiting mails. That is fine, each of them goes out only once.

```bash
docker compose build unifi-mcp
docker compose run -d --name mcp-trial -p 127.0.0.1:18765:8765 unifi-mcp
docker logs mcp-trial         # the start line, or the setting that is wrong
curl http://127.0.0.1:18765/healthz
TOKEN=...                     # the MCP_BEARER_TOKEN of this server
curl http://127.0.0.1:18765/mcp -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sites","arguments":{}}}'
docker rm -f mcp-trial        # ends the trial
```

It is good if `/healthz` has `"upstream_ok":true` and the `tool_count` from the table in the [README](../README.md), and if the call has `"isError":false`.

Without Docker, run `cargo build --release --bin unifi-mcp`. Start `target/release/unifi-mcp` with a copy of the settings and another `MCP_PORT`.

## 3. Switch over

```bash
docker compose up -d --build  # without --build the old version stays
docker compose ps             # wait half a minute: every server has to be Up, not Restarting
```

Without Docker, keep the old program file, put the new one in its place and restart it.

If a server does not stay up, its log names the wrong setting, for example `docker compose logs hetzner-mcp`. When all are up, connect your assistant (the MCP client) again, so that it reads the new list of tools.

## 4. Go back

Run `git checkout` with the version that you wrote down, and then `docker compose up -d --build`. Before you update again, run `git checkout main`. Without Docker, put the old program file back and restart it.

There is nothing to convert, and the new settings can stay. But the old version does not know them, so every server can change things again, also with `MCP_READ_ONLY: "true"`. Only the older names of section 1 prevent that. Stop the other servers that must not change anything, for example with `docker compose stop unifi-mcp`. With the old version home-assistant and nextcloud can also reach other people again, so leave these two stopped unless you want that. Connect your assistant again.

## 5. Calls that are different

Your assistant learns them from the new list of tools. In prompts, workflows and scripts you have to change them yourself. The calls of adguard, evcc, metrics, paperless, proxmox and teslamate stay the same.

- **All servers:** an argument that a tool does not know is refused, and so is a number above its limit.
- **hetzner:** `change_server_protection` is now `enable_server_protection` and `disable_server_protection`. Both take `server_id`, the second one also the exact name of the server in `confirm_server_name`. `get_server_metrics` needs `start` and `end`. `list_actions` shows only the actions of servers.
- **home-assistant:** `fire_event` is gone. `run_script`, `trigger_automation` and `render_template` need the settings of section 1, and the first two also `confirm_sensitive: true`. `trigger_automation` respects the conditions of the automation, unless the call has `skip_condition: true`.
- **home-assistant, `call_service`:**
  - Only the domains in its description work. Others are refused, for example `script`, `automation`, `homeassistant`, `tts` and `todo`, and so are `entity_id: all` and groups such as `group.all_lights`. `notify` reaches only the devices of section 1.
  - Locks, covers, valves, sirens, alarm panels and water heaters still need `confirm_sensitive: true`, and now the exact `entity_id` instead of an area. Some scenes need `confirm_sensitive: true` too, the error says so.
- **nextcloud:** `create_share` makes only public links, with `share_type: 3` and without `share_with`. It needs `confirm_public_link: true`, and an `expire_date` or a `password`. A space at the start or end of a path belongs to the name.
- **proton:** `proton_move_message` and `proton_set_flags` need the `uid_validity` that list, search and get now return. Folder names are written as you see them, `Folders/Übersicht` instead of `Folders/&ANw-bersicht`, also in the setting `PROTON_DRAFTS_MAILBOX`. Each entry in `to` and `cc` is exactly one address. `proton_request_send` is new, it needs [the approval page](../crates/proton-mcp/README.md#the-approval-page).
- **unifi:** changes of firewall policies need UniFi Network 10.2 or later. `index` is gone. A policy with ports needs `ip_protocol` `TCP`, `UDP` or `TCP_UDP`. A new policy needs a name that its two zones do not have yet. An update that changes nothing is an error. The `limit` of a list is 200 at most.
- **unifi, `update_switch_port`:** `tagged_vlan_mgmt` takes `"auto"` instead of `"allow_all"`. Its value `custom` and the value `customize` of `forward` are gone. It refuses a VLAN, a network, a profile or a port that does not exist, VLAN settings next to a port profile, and a call that changes nothing.
- **immich:** `list_albums` takes `is_shared` instead of `shared`, and also `is_owned`. `get_album` shows the album without its photos, so `without_assets` is gone. `search_assets` with `album_id` finds them, page by page. `get_timeline_buckets` takes `visibility` (`archive`, `timeline`, `hidden` or `locked`) instead of `size` and `is_archived`.

## 6. What your own programs notice

- **Answers:** the data is still in `result.content[0].text`. More texts can follow, they name what is not shown, because each read tool now has a fixed list of fields. These answers look different:
  - adguard `get_stats`: `{"name": "example.com", "value": 12}` instead of `{"example.com": 12}` in the `top_` lists.
  - immich: an album has no `owner` and `ownerId`, the owner is the first entry of `albumUsers`. `duration` is a number in milliseconds instead of a text.
  - metrics `get_uptime_kuma_status`: each monitor has an `id` when Uptime Kuma supplies `monitor_id`. Monitors with the same name but different ids stay separate, and non-ASCII names are returned unchanged. Legacy records without `monitor_id` have `id: null` and use the name-based fallback; duplicate names cannot be separated when upstream supplies no identity.
  - home-assistant `list_services`: `services` and `fields` are lists, with the name in `service` and `field`.
  - nextcloud `list_shares`: without the link. `create_share` returns it in `url`, and next to it only `id`, `path`, `item_type`, `permissions`, `expiration`, `protected` and `note`.
  - nextcloud `list_files`: without the folder itself. Names are written as you see them, `My File.txt` instead of `My%20File.txt`, and `path` goes into the next call.
  - paperless `search_documents`: without the text of the documents. `get_document` returns it.
  - proton `proton_move_message`: look at `moved`. If it is `false`, `error` says why, and `isError` is still `false`.
  - teslamate: `id` and `car_id` of a car have the real number instead of `0`, and `ascent_m` and `descent_m` are no longer empty.
  - unifi `delete_firewall_policy`: `{"deleted": true, "id": "..."}` instead of `{"ok": true}`.
  - unifi `update_switch_port`: `{"device": "...", "mac": "...", "port": {...}}` instead of the whole record of the switch.
- **Errors:** look at both `error` and `isError`. Wrong arguments (-32602) and changes on a server that only reads (-32003) come as a JSON-RPC `error`. Many error texts are new. These are errors now too: an empty or broken answer of a device to a read tool, a very large answer, a Home Assistant call for a device that is not there or not available, and a no of Nextcloud to `list_users`, `list_apps` or `get_quota`. For metrics `promql_range_query`, an invalid start or end is an error, and the 1000-sample limit applies to RFC3339 dates as well as Unix timestamps. Both endpoints count toward the limit. Inputs must be exactly representable at millisecond precision; sub-millisecond or otherwise unrepresentable values are refused before the upstream call.
- **Audit log:** each change has two lines with the same `id`, `"phase":"intent"` before it and `"phase":"result"` after it. Count only the `result` lines. The values are in `details.new` and `details.old`. The outcome `unknown` is new: the change may have been made, so look at the device. A refused call has one line without a phase.
- **/healthz:** the fields are the same, and `version` is still `0.1.0`. `tool_count` is lower if the server only reads.

## 7. TeslaMate correctness and read-only role (R16)

- Tool names and input arguments are unchanged. The response additions and stricter error behavior below are the documented R16 contract changes.
- `list_cars` now converts the database value from kWh/km and returns `efficiency_wh_per_km` in Wh/km, so the number is 1000 times larger than before. A missing, zero, negative, non-finite, or unreadable efficiency makes the call an error instead of returning null or a fabricated number.
- `get_vampire_drain` adds `battery_loss_pct`, `battery_loss_semantics: signed_net_percentage_points`, and `classification_contract: states_minus_drive_charge_update_intervals_open_to_evaluation`. Positive values are loss and negative values are gain. Connectivity intervals are clipped to the requested window and split around actual drive, charging, and update intervals. Activity uses the actual half-open `[start_date, end_date)` interval rather than the dashboard visualization offset, open activity continues to evaluation time, simultaneous activity types are unioned, and zero-length activities are no-ops. Each remaining segment needs distinct samples inside it, ordered by timestamp and position id and no more than 15 minutes from both boundaries. Invalid activity intervals, overlapping or end-before-start connectivity intervals, future interval ends, stale or missing samples, and invalid battery levels are errors, even when activity fully covers the invalid connectivity interval. Input arguments are unchanged.
- `get_teslamate_health` adds `can_change_data` and `can_change_data_scope: direct_role_privileges_only`. This is a narrow diagnostic of direct DML, table ownership/DDL, and database/schema CREATE privileges, not comprehensive proof of read-only enforcement and not only the current transaction setting.
- The [README role migration](../README.md#teslamate-read-only-role-and-data-contract) is additive and grants SELECT only on the seven used tables. It does not revoke existing privileges. Inspect effective privileges separately and do not apply blanket revokes as part of this migration. `default_transaction_read_only=on` remains defense in depth.
