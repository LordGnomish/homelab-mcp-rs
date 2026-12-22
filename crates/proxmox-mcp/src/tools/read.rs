use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::{
    validate_disk_path, validate_node_name, validate_upid, validate_vmid, validate_zfs_pool,
};
use serde_json::json;
use urlencoding::encode;

use super::validate_guest_type;
use crate::client::ProxmoxClient;

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<ProxmoxClient>) {
    // 1. proxmox_get_cluster_status
    register_tool(
        reg,
        client,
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
        client,
        "proxmox_list_nodes",
        "List all Proxmox VE nodes with online status, CPU, memory, and uptime.",
        json!({"type": "object", "properties": {}}),
        ToolAnnotations::read_only(),
        |c, _args| Box::pin(async move { c.get("/nodes", None).await }),
    );

    // 3. proxmox_get_node_status
    register_tool(
        reg,
        client,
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
        client,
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
        client,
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
        client,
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
        client,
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
        client,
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

    // 8b. proxmox_get_container_config
    register_tool(
        reg,
        client,
        "proxmox_get_container_config",
        "Get detailed configuration of an LXC container (CPU, RAM, rootfs, mount points, network, features).",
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
                c.get(&format!("/nodes/{}/lxc/{v}/config", encode(&n)), None)
                    .await
            })
        },
    );

    // 9. proxmox_list_storage
    register_tool(
        reg,
        client,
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
                let enabled = opt_bool_or(&args, "enabled_only", false)?;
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
        client,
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
        client,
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
        client,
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
                let inc = opt_bool_or(&args, "include_partitions", false)?;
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
        client,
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
                let ho = opt_bool_or(&args, "healthonly", false)?;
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
        client,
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
        client,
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
                let errors_only = opt_bool_or(&args, "errors_only", false)?;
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
        client,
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

    // 17. proxmox_get_task_log
    register_tool(
        reg,
        client,
        "proxmox_get_task_log",
        "Read log output lines for a Proxmox task by UPID with optional pagination (start, limit).",
        json!({
            "type": "object",
            "properties": {
                "node": { "type": "string" },
                "upid": { "type": "string" },
                "start": { "type": "integer", "default": 0, "minimum": 0, "maximum": 1000000 },
                "limit": { "type": "integer", "default": 100, "minimum": 1, "maximum": 500 }
            },
            "required": ["node", "upid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let n = validate_node_name(req_str(&args, "node")?)?;
                let u = validate_upid(req_str(&args, "upid")?)?;
                let start = opt_i64(&args, "start")?.unwrap_or(0);
                if !(0..=1_000_000).contains(&start) {
                    return Err(McpError::Validation(
                        "start must be between 0 and 1000000".to_string(),
                    ));
                }
                let limit = opt_i64(&args, "limit")?.unwrap_or(100);
                if !(1..=500).contains(&limit) {
                    return Err(McpError::Validation(
                        "limit must be between 1 and 500".to_string(),
                    ));
                }
                let params = vec![
                    ("start".to_string(), start.to_string()),
                    ("limit".to_string(), limit.to_string()),
                ];
                c.get(
                    &format!("/nodes/{}/tasks/{}/log", encode(&n), encode(&u)),
                    Some(&params),
                )
                .await
            })
        },
    );
}
