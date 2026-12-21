use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{
    validate_disk_path, validate_no_control_chars, validate_node_name, validate_snapname,
    validate_upid, validate_vmid, validate_zfs_pool,
};
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::ProxmoxClient;

const ALLOWED_GUEST_TYPES: &[&str] = &["qemu", "lxc"];
const ALLOWED_POWER_ACTIONS: &[&str] = &["start", "shutdown", "reboot", "stop"];

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, McpError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Validation(format!("Missing required string parameter '{key}'")))
}

fn req_i64(args: &Value, key: &str) -> Result<i64, McpError> {
    args.get(key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| McpError::Validation(format!("Missing required integer parameter '{key}'")))
}

fn opt_bool(args: &Value, key: &str, default: bool) -> Result<bool, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a boolean"))),
    }
}

fn opt_i64(args: &Value, key: &str) -> Result<Option<i64>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| McpError::Validation(format!("'{key}' must be an integer"))),
    }
}

fn validate_guest_type(gt: &str) -> Result<&'static str, McpError> {
    match gt {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        _ => Err(McpError::Validation(format!(
            "guest_type must be one of {ALLOWED_GUEST_TYPES:?}"
        ))),
    }
}

fn validate_power_action(action: &str) -> Result<&'static str, McpError> {
    match action {
        "start" => Ok("start"),
        "shutdown" => Ok("shutdown"),
        "reboot" => Ok("reboot"),
        "stop" => Ok("stop"),
        _ => Err(McpError::Validation(format!(
            "action must be one of {ALLOWED_POWER_ACTIONS:?}"
        ))),
    }
}

fn validate_timeout(timeout: Option<i64>) -> Result<Option<u32>, McpError> {
    match timeout {
        None => Ok(None),
        Some(t) if (1..=3600).contains(&t) => Ok(Some(t as u32)),
        Some(_) => Err(McpError::Validation(
            "timeout must be between 1 and 3600 seconds".to_string(),
        )),
    }
}

type ToolFn =
    fn(
        Arc<ProxmoxClient>,
        Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, McpError>> + Send>>;

struct PveTool {
    client: Arc<ProxmoxClient>,
    def: ToolDefinition,
    handler: ToolFn,
}

#[async_trait]
impl ToolHandler for PveTool {
    fn definition(&self) -> ToolDefinition {
        self.def.clone()
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        (self.handler)(Arc::clone(&self.client), args).await
    }
}

fn register_tool(
    reg: &mut ToolRegistry,
    client: &Arc<ProxmoxClient>,
    name: &str,
    description: &str,
    input_schema: Value,
    annotations: ToolAnnotations,
    handler: ToolFn,
) {
    reg.register(PveTool {
        client: Arc::clone(client),
        def: ToolDefinition {
            name: name.to_string(),
            description: description.to_string(),
            input_schema,
            annotations,
        },
        handler,
    });
}

/// Register all 20 Proxmox VE tools (16 read-only + 4 audited control tools).
pub fn register_all(reg: &mut ToolRegistry, client: Arc<ProxmoxClient>) {
    // 1. proxmox_get_cluster_status
    register_tool(
        reg,
        &client,
        "proxmox_get_cluster_status",
        "Get Proxmox VE cluster/standalone status, quorum info, and PVE version.",
        json!({"type": "object", "properties": {}}),
        ToolAnnotations::read_only(),
        |c, _args| {
            Box::pin(async move {
                let (status, version) =
                    tokio::try_join!(c.get("/cluster/status", None), c.get("/version", None))?;
                Ok(json!({ "version": version, "status": status }))
            })
        },
    );

    // 2. proxmox_list_nodes
    register_tool(
        reg,
        &client,
        "proxmox_list_nodes",
        "List all Proxmox VE nodes with online status, CPU, memory, and uptime.",
        json!({"type": "object", "properties": {}}),
        ToolAnnotations::read_only(),
        |c, _args| Box::pin(async move { c.get("/nodes", None).await }),
    );

    // 3. proxmox_get_node_status
    register_tool(
        reg,
        &client,
        "proxmox_get_node_status",
        "Get detailed CPU, memory, swap, rootfs, kernel, and load status for a node.",
        json!({
            "type": "object",
            "properties": { "node": { "type": "string" } },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                c.get(&format!("/nodes/{}/status", encode(&n)), None).await
            })
        },
    );

    // 4. proxmox_list_vms
    register_tool(
        reg,
        &client,
        "proxmox_list_vms",
        "List all QEMU virtual machines on a Proxmox node.",
        json!({
            "type": "object",
            "properties": { "node": { "type": "string" } },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                c.get(&format!("/nodes/{}/qemu", encode(&n)), None).await
            })
        },
    );

    // 5. proxmox_get_vm_status
    register_tool(
        reg,
        &client,
        "proxmox_get_vm_status",
        "Get current runtime status and resource metrics for a QEMU VM.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "vmid": { "type": "integer", "minimum": 100 }
            },
            "required": ["node", "vmid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                c.get(
                    &format!("/nodes/{}/qemu/{v}/status/current", encode(&n)),
                    None,
                )
                .await
            })
        },
    );

    // 6. proxmox_get_vm_config
    register_tool(
        reg,
        &client,
        "proxmox_get_vm_config",
        "Get hardware and boot configuration for a QEMU VM.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "vmid": { "type": "integer", "minimum": 100 }
            },
            "required": ["node", "vmid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                c.get(&format!("/nodes/{}/qemu/{v}/config", encode(&n)), None)
                    .await
            })
        },
    );

    // 7. proxmox_list_containers
    register_tool(
        reg,
        &client,
        "proxmox_list_containers",
        "List all LXC containers on a Proxmox node.",
        json!({
            "type": "object",
            "properties": { "node": { "type": "string" } },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                c.get(&format!("/nodes/{}/lxc", encode(&n)), None).await
            })
        },
    );

    // 8. proxmox_get_container_status
    register_tool(
        reg,
        &client,
        "proxmox_get_container_status",
        "Get current runtime status and resource metrics for an LXC container.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "vmid": { "type": "integer", "minimum": 100 }
            },
            "required": ["node", "vmid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                c.get(
                    &format!("/nodes/{}/lxc/{v}/status/current", encode(&n)),
                    None,
                )
                .await
            })
        },
    );

    // 9. proxmox_list_storage
    register_tool(
        reg,
        &client,
        "proxmox_list_storage",
        "List storage pools available on a Proxmox node with capacity and usage.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "enabled_only": { "type": "boolean", "default": false }
            },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let enabled = opt_bool(&args, "enabled_only", false)?;
                let params = if enabled {
                    vec![("enabled".to_string(), "1".to_string())]
                } else {
                    vec![]
                };
                let q = if params.is_empty() {
                    None
                } else {
                    Some(params.as_slice())
                };
                c.get(&format!("/nodes/{}/storage", encode(&n)), q).await
            })
        },
    );

    // 10. proxmox_list_zfs_pools
    register_tool(
        reg,
        &client,
        "proxmox_list_zfs_pools",
        "List ZFS pools on a Proxmox node with health, size, free space, and fragmentation.",
        json!({
            "type": "object",
            "properties": { "node": { "type": "string" } },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                c.get(&format!("/nodes/{}/disks/zfs", encode(&n)), None)
                    .await
            })
        },
    );

    // 11. proxmox_get_zfs_pool_detail
    register_tool(
        reg,
        &client,
        "proxmox_get_zfs_pool_detail",
        "Get detailed ZFS pool topology, vdev state, scrub status, and error counters.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "pool": { "type": "string" }
            },
            "required": ["node", "pool"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let p = validate_zfs_pool(req_str(&args, "pool")?)?;
                c.get(
                    &format!("/nodes/{}/disks/zfs/{}", encode(&n), encode(&p)),
                    None,
                )
                .await
            })
        },
    );

    // 12. proxmox_list_disks
    register_tool(
        reg,
        &client,
        "proxmox_list_disks",
        "List physical block devices on a Proxmox node with model, serial, wearout, and health.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "include_partitions": { "type": "boolean", "default": false }
            },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let inc = opt_bool(&args, "include_partitions", false)?;
                let params = vec![(
                    "include-partitions".to_string(),
                    if inc { "1" } else { "0" }.to_string(),
                )];
                c.get(&format!("/nodes/{}/disks/list", encode(&n)), Some(&params))
                    .await
            })
        },
    );

    // 13. proxmox_get_disk_smart
    register_tool(
        reg,
        &client,
        "proxmox_get_disk_smart",
        "Get S.M.A.R.T. health status and attributes for a physical disk (e.g. /dev/sda, /dev/nvme0n1).",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "disk": { "type": "string" },
                "healthonly": { "type": "boolean", "default": false }
            },
            "required": ["node", "disk"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let d = validate_disk_path(req_str(&args, "disk")?)?;
                let ho = opt_bool(&args, "healthonly", false)?;
                let params = vec![
                    ("disk".to_string(), d),
                    ("healthonly".to_string(), if ho { "1" } else { "0" }.to_string()),
                ];
                c.get(
                    &format!("/nodes/{}/disks/smart", encode(&n)),
                    Some(&params),
                )
                .await
            })
        },
    );

    // 14. proxmox_list_snapshots
    register_tool(
        reg,
        &client,
        "proxmox_list_snapshots",
        "List snapshots for a QEMU VM or LXC container.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                "vmid": { "type": "integer", "minimum": 100 }
            },
            "required": ["node", "guest_type", "vmid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let gt = validate_guest_type(req_str(&args, "guest_type")?)?;
                let v = validate_vmid(req_i64(&args, "vmid")?)?;
                c.get(&format!("/nodes/{}/{gt}/{v}/snapshot", encode(&n)), None)
                    .await
            })
        },
    );

    // 15. proxmox_list_tasks
    register_tool(
        reg,
        &client,
        "proxmox_list_tasks",
        "List recent Proxmox tasks on a node (optionally filtered by vmid or errors_only).",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 500 },
                "vmid": { "type": "integer", "minimum": 100 },
                "errors_only": { "type": "boolean", "default": false }
            },
            "required": ["node"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let limit = opt_i64(&args, "limit")?.unwrap_or(50);
                if !(1..=500).contains(&limit) {
                    return Err(McpError::Validation(
                        "limit must be between 1 and 500".to_string(),
                    ));
                }
                let errors_only = opt_bool(&args, "errors_only", false)?;
                let mut params = vec![("limit".to_string(), limit.to_string())];
                if let Some(v_raw) = opt_i64(&args, "vmid")? {
                    let v = validate_vmid(v_raw)?;
                    params.push(("vmid".to_string(), v.to_string()));
                }
                if errors_only {
                    params.push(("errors".to_string(), "1".to_string()));
                }
                c.get(&format!("/nodes/{}/tasks", encode(&n)), Some(&params))
                    .await
            })
        },
    );

    // 16. proxmox_get_task_status
    register_tool(
        reg,
        &client,
        "proxmox_get_task_status",
        "Get execution status and exit status for a Proxmox task by UPID.",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "upid": { "type": "string" }
            },
            "required": ["node", "upid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let u = validate_upid(req_str(&args, "upid")?)?;
                c.get(
                    &format!("/nodes/{}/tasks/{}/status", encode(&n), encode(&u)),
                    None,
                )
                .await
            })
        },
    );

    // 17. proxmox_vm_power (audited destructive)
    register_tool(
        reg,
        &client,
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
                let path = format!("/nodes/{}/qemu/{v}/status/{act}", encode(&n));
                let target = format!("{n}/qemu/{v}");
                c.audited_post(
                    "proxmox_vm_power",
                    &target,
                    act,
                    &path,
                    if form.is_empty() { None } else { Some(&form) },
                    json!({ "node": n, "vmid": v, "action": act, "timeout": to }),
                )
                .await
            })
        },
    );

    // 18. proxmox_container_power (audited destructive)
    register_tool(
        reg,
        &client,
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
                let path = format!("/nodes/{}/lxc/{v}/status/{act}", encode(&n));
                let target = format!("{n}/lxc/{v}");
                c.audited_post(
                    "proxmox_container_power",
                    &target,
                    act,
                    &path,
                    if form.is_empty() { None } else { Some(&form) },
                    json!({ "node": n, "vmid": v, "action": act, "timeout": to }),
                )
                .await
            })
        },
    );

    // 19. proxmox_create_snapshot (audited control)
    register_tool(
        reg,
        &client,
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
                let vms = opt_bool(&args, "vmstate", false)?;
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
                    json!({ "node": n, "guest_type": gt, "vmid": v, "snapname": snap, "vmstate": vms }),
                )
                .await
            })
        },
    );

    // 20. proxmox_rollback_snapshot (audited destructive, requires confirm=true)
    register_tool(
        reg,
        &client,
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
                let confirm = opt_bool(&args, "confirm", false)?;
                let start = opt_bool(&args, "start", false)?;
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
                let path = format!(
                    "/nodes/{}/{gt}/{v}/snapshot/{}/rollback",
                    encode(&n),
                    encode(&snap)
                );
                c.audited_post(
                    "proxmox_rollback_snapshot",
                    &target,
                    "rollback_snapshot",
                    &path,
                    if form.is_empty() { None } else { Some(&form) },
                    json!({ "node": n, "guest_type": gt, "vmid": v, "snapname": snap, "confirm": true, "start": start }),
                )
                .await
            })
        },
    );
}
