use std::sync::Arc;

use mcp_core::args::{req_bool, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::validate_no_control_chars;
use serde_json::{json, Value};

use super::{re_server_type, req_positive_u64, ALLOWED_POWER_ACTIONS};
use crate::client::HetznerClient;

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<HetznerClient>) {
    // 15. power_action_server
    register_tool(
        reg,
        client,
        "power_action_server",
        "Execute a power action (poweron, shutdown, reboot, poweroff) on a Hetzner Cloud server.",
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
                let intent = json!({
                    "object": target,
                    "server_id": sid,
                    "old": Value::Null,
                    "new": { "action": action },
                    "action": action,
                });
                let ticket = c
                    .audit()
                    .intent("power_action_server", &target, &action, &intent)?;
                match c.post_json(&path, None).await {
                    Ok(resp) => {
                        c.audit().result(
                            &ticket,
                            "ok",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "old": Value::Null,
                                "new": { "action": action },
                                "action": action,
                                "action_id": resp.pointer("/action/id"),
                                "action_status": resp.pointer("/action/status"),
                            }),
                        );
                        Ok(resp)
                    }
                    Err(err) => {
                        c.audit().result(
                            &ticket,
                            "error",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "old": Value::Null,
                                "new": { "action": action },
                                "action": action,
                                "error": err.to_string(),
                            }),
                        );
                        Err(err)
                    }
                }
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
                let confirm_raw = req_str(&args, "confirm_server_name")?;
                let confirm_name =
                    validate_no_control_chars(confirm_raw, "confirm_server_name", 253)?;
                if confirm_name.is_empty() {
                    return Err(McpError::Validation(
                        "'confirm_server_name' must not be empty".to_string(),
                    ));
                }

                let target = format!("server:{sid}");
                let server_resp = c.get(&format!("/servers/{sid}"), None).await?;
                let real_name = server_resp
                    .pointer("/server/name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| McpError::Upstream {
                        status: 502,
                        message: format!(
                            "Hetzner Cloud API did not return a valid server name for server {sid}"
                        ),
                    })?
                    .to_string();

                if c.is_server_protected(sid, &real_name) {
                    c.audit().log(
                        "delete_server",
                        &target,
                        "delete_server",
                        "blocked",
                        &json!({
                            "server_id": sid,
                            "server_name": real_name,
                            "reason": "server is protected by HETZNER_PROTECTED_SERVERS",
                        }),
                    );
                    return Err(McpError::Forbidden(format!(
                        "Refusing to delete protected server '{real_name}' (id={sid}): matched HETZNER_PROTECTED_SERVERS"
                    )));
                }

                if confirm_name != real_name {
                    c.audit().log(
                        "delete_server",
                        &target,
                        "delete_server",
                        "blocked",
                        &json!({
                            "server_id": sid,
                            "server_name": real_name,
                            "confirm_server_name": confirm_name,
                            "reason": "confirm_server_name mismatch",
                        }),
                    );
                    return Err(McpError::Validation(format!(
                        "confirm_server_name '{confirm_name}' does not match actual server name '{real_name}' for server {sid}"
                    )));
                }

                let intent = json!({
                    "object": target,
                    "server_id": sid,
                    "server_name": real_name,
                    "old": { "id": sid, "name": real_name },
                    "new": Value::Null,
                });
                let ticket = c.audit().intent("delete_server", &target, "delete_server", &intent)?;
                match c.delete(&format!("/servers/{sid}")).await {
                    Ok(resp) => {
                        c.audit().result(
                            &ticket,
                            "ok",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "server_name": real_name,
                                "old": { "id": sid, "name": real_name },
                                "new": Value::Null,
                                "action_id": resp.pointer("/action/id"),
                                "action_status": resp.pointer("/action/status"),
                            }),
                        );
                        Ok(resp)
                    }
                    Err(err) => {
                        c.audit().result(
                            &ticket,
                            "error",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "server_name": real_name,
                                "old": { "id": sid, "name": real_name },
                                "new": Value::Null,
                                "error": err.to_string(),
                            }),
                        );
                        Err(err)
                    }
                }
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
                let confirm_raw = req_str(&args, "confirm_server_name")?;
                let confirm_name =
                    validate_no_control_chars(confirm_raw, "confirm_server_name", 253)?;
                if confirm_name.is_empty() {
                    return Err(McpError::Validation(
                        "'confirm_server_name' must not be empty".to_string(),
                    ));
                }

                let target = format!("server:{sid}");
                let server_resp = c.get(&format!("/servers/{sid}"), None).await?;
                let real_name = server_resp
                    .pointer("/server/name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| McpError::Upstream {
                        status: 502,
                        message: format!(
                            "Hetzner Cloud API did not return a valid server name for server {sid}"
                        ),
                    })?
                    .to_string();

                if confirm_name != real_name {
                    c.audit().log(
                        "change_server_type",
                        &target,
                        "change_server_type",
                        "blocked",
                        &json!({
                            "server_id": sid,
                            "server_name": real_name,
                            "confirm_server_name": confirm_name,
                            "server_type": server_type,
                            "upgrade_disk": upgrade_disk,
                            "reason": "confirm_server_name mismatch",
                        }),
                    );
                    return Err(McpError::Validation(format!(
                        "confirm_server_name '{confirm_name}' does not match actual server name '{real_name}' for server {sid}"
                    )));
                }

                let body = json!({
                    "server_type": server_type,
                    "upgrade_disk": upgrade_disk,
                });
                let old_type = server_resp.pointer("/server/server_type/name").cloned().unwrap_or(Value::Null);
                let intent = json!({
                    "object": target,
                    "server_id": sid,
                    "server_name": real_name,
                    "old": { "server_type": old_type },
                    "new": { "server_type": server_type, "upgrade_disk": upgrade_disk },
                    "server_type": server_type,
                    "upgrade_disk": upgrade_disk,
                });
                let ticket = c.audit().intent(
                    "change_server_type",
                    &target,
                    "change_server_type",
                    &intent,
                )?;
                match c
                    .post_json(&format!("/servers/{sid}/actions/change_type"), Some(&body))
                    .await
                {
                    Ok(resp) => {
                        c.audit().result(
                            &ticket,
                            "ok",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "server_name": real_name,
                                "old": { "server_type": old_type },
                                "new": { "server_type": server_type, "upgrade_disk": upgrade_disk },
                                "server_type": server_type,
                                "upgrade_disk": upgrade_disk,
                                "action_id": resp.pointer("/action/id"),
                                "action_status": resp.pointer("/action/status"),
                            }),
                        );
                        Ok(resp)
                    }
                    Err(err) => {
                        c.audit().result(
                            &ticket,
                            "error",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "server_name": real_name,
                                "old": { "server_type": old_type },
                                "new": { "server_type": server_type, "upgrade_disk": upgrade_disk },
                                "server_type": server_type,
                                "upgrade_disk": upgrade_disk,
                                "error": err.to_string(),
                            }),
                        );
                        Err(err)
                    }
                }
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
                let intent = json!({
                    "object": target,
                    "server_id": sid,
                    "old": Value::Null,
                    "new": { "description": description },
                    "description": description,
                });
                let ticket = c.audit().intent(
                    "create_server_snapshot",
                    &target,
                    "create_server_snapshot",
                    &intent,
                )?;
                match c
                    .post_json(&format!("/servers/{sid}/actions/create_image"), Some(&body))
                    .await
                {
                    Ok(resp) => {
                        c.audit().result(
                            &ticket,
                            "ok",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "old": Value::Null,
                                "new": { "description": description },
                                "description": description,
                                "image_id": resp.pointer("/image/id"),
                                "action_id": resp.pointer("/action/id"),
                            }),
                        );
                        Ok(resp)
                    }
                    Err(err) => {
                        c.audit().result(
                            &ticket,
                            "error",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "old": Value::Null,
                                "new": { "description": description },
                                "description": description,
                                "error": err.to_string(),
                            }),
                        );
                        Err(err)
                    }
                }
            })
        },
    );
    // 19. change_server_protection
    register_tool(
        reg,
        client,
        "change_server_protection",
        "Enable or disable Hetzner Cloud delete/rebuild protection on a server. Hetzner requires 'delete' and 'rebuild' to have the same value. Disabling protection is refused for servers listed in HETZNER_PROTECTED_SERVERS; enabling is always allowed.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "delete": { "type": "boolean", "description": "Prevent the server from being deleted." },
                "rebuild": { "type": "boolean", "description": "Prevent the server from being rebuilt. Must equal 'delete'." }
            },
            "required": ["server_id", "delete", "rebuild"]
        }),
        ToolAnnotations::write_idempotent(),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_u64(&args, "server_id")?;
                let delete = req_bool(&args, "delete")?;
                let rebuild = req_bool(&args, "rebuild")?;
                validate_protection_flags(delete, rebuild)?;

                let target = format!("server:{sid}");
                let server_resp = c.get(&format!("/servers/{sid}"), None).await?;
                let real_name = server_resp
                    .pointer("/server/name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| McpError::Upstream {
                        status: 502,
                        message: format!(
                            "Hetzner Cloud API did not return a valid server name for server {sid}"
                        ),
                    })?
                    .to_string();

                let enabling = delete && rebuild;
                if !enabling && c.is_server_protected(sid, &real_name) {
                    c.audit().log(
                        "change_server_protection",
                        &target,
                        "change_protection",
                        "blocked",
                        &json!({
                            "server_id": sid,
                            "server_name": real_name,
                            "delete": delete,
                            "rebuild": rebuild,
                            "reason": "disabling protection on a server listed in HETZNER_PROTECTED_SERVERS",
                        }),
                    );
                    return Err(McpError::Forbidden(format!(
                        "Refusing to disable protection on protected server '{real_name}' (id={sid}): matched HETZNER_PROTECTED_SERVERS"
                    )));
                }

                let body = json!({ "delete": delete, "rebuild": rebuild });
                let path = format!("/servers/{sid}/actions/change_protection");
                let old = json!({
                    "delete": server_resp.pointer("/server/protection/delete"),
                    "rebuild": server_resp.pointer("/server/protection/rebuild"),
                });
                let intent = json!({
                    "object": target,
                    "server_id": sid,
                    "server_name": real_name,
                    "old": old,
                    "new": { "delete": delete, "rebuild": rebuild },
                    "delete": delete,
                    "rebuild": rebuild,
                });
                let ticket = c.audit().intent(
                    "change_server_protection",
                    &target,
                    "change_protection",
                    &intent,
                )?;
                match c.post_json(&path, Some(&body)).await {
                    Ok(resp) => {
                        c.audit().result(
                            &ticket,
                            "ok",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "server_name": real_name,
                                "old": old,
                                "new": { "delete": delete, "rebuild": rebuild },
                                "delete": delete,
                                "rebuild": rebuild,
                                "action_id": resp.pointer("/action/id"),
                                "action_status": resp.pointer("/action/status"),
                            }),
                        );
                        Ok(resp)
                    }
                    Err(err) => {
                        c.audit().result(
                            &ticket,
                            "error",
                            &json!({
                                "object": target,
                                "server_id": sid,
                                "server_name": real_name,
                                "old": old,
                                "new": { "delete": delete, "rebuild": rebuild },
                                "delete": delete,
                                "rebuild": rebuild,
                                "error": err.to_string(),
                            }),
                        );
                        Err(err)
                    }
                }
            })
        },
    );
}

/// Hetzner Cloud currently requires `delete` and `rebuild` protection to share
/// the same value (`delete: true` without `rebuild: true` is rejected upstream).
pub(super) fn validate_protection_flags(delete: bool, rebuild: bool) -> Result<(), McpError> {
    if delete != rebuild {
        return Err(McpError::Validation(
            "'delete' and 'rebuild' must have the same value (Hetzner Cloud requires delete protection and rebuild protection to be set together)".to_string(),
        ));
    }
    Ok(())
}
