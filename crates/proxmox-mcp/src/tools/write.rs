use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, req_i64, req_str};
use mcp_core::audit::{old_value, only_length, turn};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::{
    validate_no_control_chars, validate_node_name, validate_snapname, validate_vmid,
};
use serde_json::{json, Value};
use urlencoding::encode;

use super::{validate_guest_type, validate_power_action, validate_timeout};
use crate::client::ProxmoxClient;

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<ProxmoxClient>) {
    // 17. proxmox_vm_power (audited destructive)
    register_tool(
        reg,
        client,
        "proxmox_vm_power",
        "Control QEMU VM power state (start, shutdown, reboot, stop). Note: 'stop' is a destructive hard power-off.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "vmid": { "type": "integer", "minimum": 100 },
                "action": { "type": "string", "enum": ["start", "shutdown", "reboot", "stop"] },
                "timeout": { "type": "integer", "minimum": 1, "maximum": 3600 }
            },
            "required": ["node", "vmid", "action"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                let act = validate_power_action(req_str(&args, "action")?)?;
                let to = validate_timeout(opt_i64(&args, "timeout")?)?;
                let mut form = Vec::new();
                if let Some(t) = to {
                    if !matches!(act, "shutdown" | "reboot" | "stop") {
                        return Err(McpError::Validation(
                            "timeout is only supported for shutdown, reboot, or stop".to_string(),
                        ));
                    }
                    form.push(("timeout".to_string(), t.to_string()));
                }
                let guest = format!("/nodes/{}/qemu/{v}", encode(&n));
                let target = format!("{n}/qemu/{v}");
                let _turn = turn(&guest).await;
                c.audited_post(
                    "proxmox_vm_power",
                    &target,
                    act,
                    &format!("{guest}/status/{act}"),
                    if form.is_empty() { None } else { Some(&form) },
                    c.guest_status(&guest).await,
                    json!({ "node": n, "vmid": v, "action": act, "timeout": to }),
                )
                .await
            })
        },
    );

    // 18. proxmox_container_power (audited destructive)
    register_tool(
        reg,
        client,
        "proxmox_container_power",
        "Control LXC container power state (start, shutdown, reboot, stop). Note: 'stop' is a destructive hard stop.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "vmid": { "type": "integer", "minimum": 100 },
                "action": { "type": "string", "enum": ["start", "shutdown", "reboot", "stop"] },
                "timeout": { "type": "integer", "minimum": 1, "maximum": 3600 }
            },
            "required": ["node", "vmid", "action"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                let act = validate_power_action(req_str(&args, "action")?)?;
                let to = validate_timeout(opt_i64(&args, "timeout")?)?;
                let mut form = Vec::new();
                if let Some(t) = to {
                    if !matches!(act, "shutdown" | "reboot") {
                        return Err(McpError::Validation(
                            "timeout is only supported for shutdown or reboot on LXC containers"
                                .to_string(),
                        ));
                    }
                    form.push(("timeout".to_string(), t.to_string()));
                }
                let guest = format!("/nodes/{}/lxc/{v}", encode(&n));
                let target = format!("{n}/lxc/{v}");
                let _turn = turn(&guest).await;
                c.audited_post(
                    "proxmox_container_power",
                    &target,
                    act,
                    &format!("{guest}/status/{act}"),
                    if form.is_empty() { None } else { Some(&form) },
                    c.guest_status(&guest).await,
                    json!({ "node": n, "vmid": v, "action": act, "timeout": to }),
                )
                .await
            })
        },
    );

    // 19. proxmox_create_snapshot (audited control)
    register_tool(
        reg,
        client,
        "proxmox_create_snapshot",
        "Create a validated, audited snapshot for a QEMU VM or LXC container.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                "vmid": { "type": "integer", "minimum": 100 },
                "snapname": { "type": "string" },
                "description": { "type": "string", "default": "" },
                "vmstate": { "type": "boolean", "default": false }
            },
            "required": ["node", "guest_type", "vmid", "snapname"]
        }),
        ToolAnnotations::control(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let gt = validate_guest_type(req_str(&args, "guest_type")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                let snap = validate_snapname(req_str(&args, "snapname")?)?;
                let desc_raw = args
                    .get("description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("");
                let desc = validate_no_control_chars(desc_raw, "description", 512)?;
                let vms = opt_bool_or(&args, "vmstate", false)?;
                if gt == "lxc" && vms {
                    return Err(McpError::Validation(
                        "vmstate is only supported for QEMU VMs, not LXC containers".to_string(),
                    ));
                }
                let mut form = vec![("snapname".to_string(), snap.clone())];
                if !desc.is_empty() {
                    form.push(("description".to_string(), desc.clone()));
                }
                if gt == "qemu" {
                    form.push((
                        "vmstate".to_string(),
                        if vms { "1" } else { "0" }.to_string(),
                    ));
                }
                let path = format!("/nodes/{}/{gt}/{v}/snapshot", encode(&n));
                let target = format!("{n}/{gt}/{v}@{snap}");
                c.audited_post(
                    "proxmox_create_snapshot",
                    &target,
                    "create_snapshot",
                    &path,
                    Some(&form),
                    Value::Null,
                    json!({ "node": n, "guest_type": gt, "vmid": v, "snapname": snap, "description": desc, "vmstate": vms }),
                )
                .await
            })
        },
    );

    // 20. proxmox_rollback_snapshot (audited destructive, requires confirm=true)
    register_tool(
        reg,
        client,
        "proxmox_rollback_snapshot",
        "Roll back a QEMU VM or LXC container to a snapshot (DESTRUCTIVE: requires confirm=true).",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                "vmid": { "type": "integer", "minimum": 100 },
                "snapname": { "type": "string" },
                "confirm": { "type": "boolean", "default": false },
                "start": { "type": "boolean", "default": false }
            },
            "required": ["node", "guest_type", "vmid", "snapname"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let gt = validate_guest_type(req_str(&args, "guest_type")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                let snap = validate_snapname(req_str(&args, "snapname")?)?;
                let confirm = opt_bool_or(&args, "confirm", false)?;
                let start = opt_bool_or(&args, "start", false)?;
                let target = format!("{n}/{gt}/{v}@{snap}");
                if !confirm {
                    c.audit().log(
                        "proxmox_rollback_snapshot",
                        &target,
                        "rollback_snapshot",
                        "blocked",
                        &json!({ "reason": "confirm=true required" }),
                    );
                    return Err(McpError::Forbidden(
                        "Rollback is destructive; pass confirm=true to proceed".to_string(),
                    ));
                }
                let form = if start {
                    vec![("start".to_string(), "1".to_string())]
                } else {
                    vec![]
                };
                let guest = format!("/nodes/{}/{gt}/{v}", encode(&n));
                let _turn = turn(&guest).await;
                c.audited_post(
                    "proxmox_rollback_snapshot",
                    &target,
                    "rollback_snapshot",
                    &format!("{guest}/snapshot/{}/rollback", encode(&snap)),
                    if form.is_empty() { None } else { Some(&form) },
                    c.guest_status(&guest).await,
                    json!({ "node": n, "guest_type": gt, "vmid": v, "snapname": snap, "confirm": true, "start": start }),
                )
                .await
            })
        },
    );

    // 23. proxmox_delete_snapshot (audited destructive, requires confirm=true)
    register_tool(
        reg,
        client,
        "proxmox_delete_snapshot",
        "Delete a named snapshot of a QEMU VM or LXC container (requires confirm=true; audited).",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                "vmid": { "type": "integer", "minimum": 100 },
                "snapname": { "type": "string" },
                "force": { "type": "boolean", "default": false },
                "confirm": { "type": "boolean", "default": false }
            },
            "required": ["node", "guest_type", "vmid", "snapname"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let gt = validate_guest_type(req_str(&args, "guest_type")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                let snap = validate_snapname(req_str(&args, "snapname")?)?;
                let force = opt_bool_or(&args, "force", false)?;
                let confirm = opt_bool_or(&args, "confirm", false)?;
                let target = format!("{n}/{gt}/{v}@{snap}");
                if !confirm {
                    c.audit().log(
                        "proxmox_delete_snapshot",
                        &target,
                        "delete_snapshot",
                        "blocked",
                        &json!({ "reason": "confirm=true required" }),
                    );
                    return Err(McpError::Forbidden(
                        "Deleting a snapshot is destructive; pass confirm=true to proceed"
                            .to_string(),
                    ));
                }
                let query = if force {
                    vec![("force".to_string(), "1".to_string())]
                } else {
                    vec![]
                };
                let snapshots = format!("/nodes/{}/{gt}/{v}/snapshot", encode(&n));
                let _turn = turn(&snapshots).await;
                let mut old = old_value(async {
                    let list = c.get(&snapshots, None).await.ok()?;
                    let same = |s: &&Value| s["name"] == snap;
                    Some(json!(list.as_array()?.iter().find(same)))
                })
                .await;
                only_length(&mut old, "description");
                c.audited_delete(
                    "proxmox_delete_snapshot",
                    &target,
                    "delete_snapshot",
                    &format!("{snapshots}/{}", encode(&snap)),
                    if query.is_empty() { None } else { Some(&query) },
                    old,
                    json!({ "node": n, "guest_type": gt, "vmid": v, "snapname": snap, "force": force, "confirm": true }),
                )
                .await
            })
        },
    );
}
