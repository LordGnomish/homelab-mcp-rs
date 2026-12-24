use std::sync::Arc;

use mcp_core::args::{req_bool, req_str};
use mcp_core::audit::old_value;
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::validate_no_control_chars;
use serde_json::{json, Value};

use super::{re_server_type, req_positive_u64, ALLOWED_POWER_ACTIONS};
use crate::client::HetznerClient;

/// What Hetzner has started, for the `result` line.
fn started(res: &Result<Value, McpError>) -> Value {
    let at = |path| res.as_ref().ok().and_then(|answer| answer.pointer(path));
    json!({
        "action_id": at("/action/id"),
        "action_status": at("/action/status"),
        "image_id": at("/image/id"),
    })
}

/// The server that a guarded change is about, or the reason why it is not changed. This is the only
/// place that says no. A server that cannot be read is not changed either.
async fn guarded_server(
    c: &HetznerClient,
    tool: &str,
    action: &str,
    args: &Value,
) -> Result<Value, McpError> {
    let sid = req_positive_u64(args, "server_id")?;
    // Everything but a stop asks for the exact name.
    let confirm = match tool {
        "power_action_server" => None,
        _ => Some(confirmed_name(args)?),
    };
    // Hetzner only resizes a server that is switched off, so a resize stops nothing.
    let obeys_list = tool != "change_server_type";
    let check_list = |name: &str| match obeys_list && c.is_server_protected(sid, name) {
        true => Err(McpError::Forbidden(format!(
            "Refusing {action} on protected server {sid}: matched HETZNER_PROTECTED_SERVERS"
        ))),
        false => Ok(()),
    };
    // From here on each no leaves one line in the audit log, with the call and the reason.
    let mut line = args.clone();
    let look = async {
        check_list("")?;
        let server = c.get(&format!("/servers/{sid}"), None).await?;
        let name = server.pointer("/server/name").and_then(Value::as_str);
        let name = name.filter(|name| !name.is_empty());
        let name = name.ok_or_else(|| McpError::Upstream {
            status: 502,
            message: format!(
                "Hetzner Cloud API did not return a valid server name for server {sid}"
            ),
        })?;
        line["server_name"] = json!(name);
        check_list(name)?;
        match confirm {
            Some(confirm) if confirm != name => Err(McpError::Validation(format!(
                "confirm_server_name '{confirm}' does not match actual server name '{name}' for server {sid}"
            ))),
            _ => Ok(server),
        }
    };
    let server = look.await;
    if let Err(no) = &server {
        line["reason"] = json!(no.to_string());
        let target = format!("server:{sid}");
        c.audit().log(tool, &target, action, "blocked", &line);
    }
    server
}

fn confirmed_name(args: &Value) -> Result<String, McpError> {
    let raw = req_str(args, "confirm_server_name")?;
    let name = validate_no_control_chars(raw, "confirm_server_name", 253)?;
    if name.is_empty() {
        return Err(McpError::Validation(
            "'confirm_server_name' must not be empty".to_string(),
        ));
    }
    Ok(name)
}

/// Hetzner takes only the same value for `delete` and `rebuild`.
async fn set_protection(
    c: &HetznerClient,
    tool: &str,
    sid: u64,
    server: &Value,
    on: bool,
) -> Result<Value, McpError> {
    let known = |path| {
        let value = server.pointer(path).cloned();
        value.unwrap_or_else(|| json!("unknown"))
    };
    let body = json!({ "delete": on, "rebuild": on });
    let change = json!({
        "server_name": known("/server/name"),
        "old": known("/server/protection"),
        "new": body,
    });
    let target = format!("server:{sid}");
    let ticket = c
        .audit()
        .intent(tool, &target, "change_protection", change)
        .await?;
    let path = format!("/servers/{sid}/actions/change_protection");
    let res = c.post_json(&path, Some(&body)).await;
    ticket.done(&res, started(&res)).await;
    res
}

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<HetznerClient>) {
    // 15. power_action_server
    register_tool(
        reg,
        client,
        "power_action_server",
        "Execute a power action (poweron, shutdown, reboot, poweroff) on a Hetzner Cloud server. Servers listed in HETZNER_PROTECTED_SERVERS refuse shutdown, reboot and poweroff.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "action": { "type": "string", "enum": ["poweron", "shutdown", "reboot", "poweroff"] }
            },
            "required": ["server_id", "action"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let action_raw = req_str(&args, "action")?;
                let action = validate_no_control_chars(action_raw, "action", 32)?;
                if !ALLOWED_POWER_ACTIONS.contains(&action.as_str()) {
                    return Err(McpError::Validation(format!(
                        "action must be one of {ALLOWED_POWER_ACTIONS:?}"
                    )));
                }

                let target = format!("server:{sid}");
                let path = format!("/servers/{sid}/actions/{action}");
                // The list can name a server, so with a list a stop needs its name first.
                let server = if action != "poweron" && c.has_protected_servers() {
                    guarded_server(&c, "power_action_server", &action, &args).await?
                } else {
                    old_value(async { c.get(&format!("/servers/{sid}"), None).await.ok() }).await
                };
                let status = server.pointer("/server/status");
                let old = status.map_or_else(|| json!("unknown"), |now| json!({ "status": now }));
                let change = json!({ "old": old, "new": { "action": action } });
                let ticket = c
                    .audit()
                    .intent("power_action_server", &target, &action, change)
                    .await?;
                let res = c.post_json(&path, None).await;
                ticket.done(&res, started(&res)).await;
                res
            })
        },
    );

    // 16. delete_server
    register_tool(
        reg,
        client,
        "delete_server",
        "Permanently delete a Hetzner Cloud server. Requires exact case-sensitive confirm_server_name match and respects HETZNER_PROTECTED_SERVERS.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "confirm_server_name": { "type": "string", "minLength": 1, "maxLength": 253 }
            },
            "required": ["server_id", "confirm_server_name"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let target = format!("server:{sid}");
                let server = guarded_server(&c, "delete_server", "delete_server", &args).await?;

                let change = json!({
                    "old": { "id": sid, "name": server["server"]["name"] },
                    "new": Value::Null,
                });
                let ticket = c
                    .audit()
                    .intent("delete_server", &target, "delete_server", change)
                    .await?;
                let res = c.delete(&format!("/servers/{sid}")).await;
                ticket.done(&res, started(&res)).await;
                res
            })
        },
    );

    // 17. change_server_type
    register_tool(
        reg,
        client,
        "change_server_type",
        "Resize a Hetzner Cloud server to a different server type. Requires exact case-sensitive confirm_server_name match.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "server_type": { "type": "string", "pattern": "^[a-z0-9-]+$", "minLength": 1, "maxLength": 64 },
                "upgrade_disk": { "type": "boolean" },
                "confirm_server_name": { "type": "string", "minLength": 1, "maxLength": 253 }
            },
            "required": ["server_id", "server_type", "upgrade_disk", "confirm_server_name"]
        }),
        ToolAnnotations::control(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let st_raw = req_str(&args, "server_type")?;
                let server_type = validate_no_control_chars(st_raw, "server_type", 64)?;
                if !re_server_type().is_match(&server_type) {
                    return Err(McpError::Validation(
                        "'server_type' must match ^[a-z0-9-]+$".to_string(),
                    ));
                }
                let upgrade_disk = req_bool(&args, "upgrade_disk")?;

                let target = format!("server:{sid}");
                let tool = "change_server_type";
                let server = guarded_server(&c, tool, tool, &args).await?;

                let body = json!({
                    "server_type": server_type,
                    "upgrade_disk": upgrade_disk,
                });
                let old_type = server.pointer("/server/server_type/name").cloned();
                let old_type = old_type.unwrap_or_else(|| json!("unknown"));
                let change = json!({
                    "server_name": server["server"]["name"],
                    "old": { "server_type": old_type },
                    "new": body,
                });
                let ticket = c
                    .audit()
                    .intent("change_server_type", &target, "change_server_type", change)
                    .await?;
                let res = c
                    .post_json(&format!("/servers/{sid}/actions/change_type"), Some(&body))
                    .await;
                ticket.done(&res, started(&res)).await;
                res
            })
        },
    );

    // 18. create_server_snapshot
    register_tool(
        reg,
        client,
        "create_server_snapshot",
        "Create a snapshot image of a Hetzner Cloud server.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "description": { "type": "string", "minLength": 1, "maxLength": 200 }
            },
            "required": ["server_id", "description"]
        }),
        ToolAnnotations::control(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let desc_raw = req_str(&args, "description")?;
                let description = validate_no_control_chars(desc_raw, "description", 200)?;
                if description.is_empty() {
                    return Err(McpError::Validation(
                        "'description' must not be empty".to_string(),
                    ));
                }

                let target = format!("server:{sid}");
                let body = json!({
                    "type": "snapshot",
                    "description": description,
                });
                let change = json!({ "old": Value::Null, "new": body });
                let ticket = c
                    .audit()
                    .intent(
                        "create_server_snapshot",
                        &target,
                        "create_server_snapshot",
                        change,
                    )
                    .await?;
                let res = c
                    .post_json(&format!("/servers/{sid}/actions/create_image"), Some(&body))
                    .await;
                ticket.done(&res, started(&res)).await;
                res
            })
        },
    );
    // 19. enable_server_protection
    register_tool(
        reg,
        client,
        "enable_server_protection",
        "Switch on Hetzner Cloud delete and rebuild protection on a server.",
        json!({
            "type": "object",
            "properties": { "server_id": { "type": "integer", "minimum": 1 } },
            "required": ["server_id"]
        }),
        ToolAnnotations::write_idempotent(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let look = async { c.get(&format!("/servers/{sid}"), None).await.ok() };
                let server = old_value(look).await;
                set_protection(&c, "enable_server_protection", sid, &server, true).await
            })
        },
    );

    // 20. disable_server_protection
    register_tool(
        reg,
        client,
        "disable_server_protection",
        "Switch off Hetzner Cloud delete and rebuild protection on a server. Requires the exact case-sensitive confirm_server_name, as delete_server does. Refused for servers listed in HETZNER_PROTECTED_SERVERS.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "confirm_server_name": { "type": "string", "minLength": 1, "maxLength": 253 }
            },
            "required": ["server_id", "confirm_server_name"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let tool = "disable_server_protection";
                let server = guarded_server(&c, tool, "change_protection", &args).await?;
                set_protection(&c, tool, sid, &server, false).await
            })
        },
    );
}
