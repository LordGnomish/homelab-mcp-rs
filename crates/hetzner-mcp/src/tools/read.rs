use std::sync::Arc;

use mcp_core::args::opt_i64;
use mcp_core::error::McpError;
use mcp_core::project::{project, project_named_list, unpack};
use mcp_core::protocol::ToolRegistry;
use mcp_core::validate::validate_positive_i64;
use serde_json::{json, Value};

use super::{
    opt_filter, pagination_params, push_opt, re_sort, register_ro, req_positive_id,
    ALLOWED_ACTION_STATUSES, ALLOWED_IMAGE_TYPES, ALLOWED_METRIC_TYPES,
};
use crate::client::HetznerClient;

const META_FIELDS: &[&str] =
    &["meta.pagination.{page,per_page,previous_page,next_page,last_page,total_entries}"];
const SERVER_FIELDS: &[&str] = &[
    "id",
    "name",
    "status",
    "created",
    "volumes",
    "load_balancers",
    "locked",
    "backup_window",
    "outgoing_traffic",
    "ingoing_traffic",
    "included_traffic",
    "primary_disk_size",
    "rescue_enabled",
    "public_net.floating_ips",
    "public_net.{ipv4,ipv6}.{id,ip,blocked,dns_ptr}",
    "public_net.ipv6.dns_ptr.{ip,dns_ptr}",
    "public_net.firewalls.{id,status}",
    "private_net.{network,ip,alias_ips,mac_address}",
    "server_type.{id,name,description,cores,memory,disk,architecture}",
    "datacenter.{id,name,description}",
    "location.{id,name,description,city,country,network_zone}",
    "image.{id,name,type,description,os_flavor,os_version}",
    "iso.{id,name,description}",
    "placement_group.{id,name,type}",
    "protection.{delete,rebuild}",
    "labels.*",
];
const FIREWALL_FIELDS: &[&str] = &["id", "name", "created", "{rules,applied_to}.**", "labels.*"];
const NETWORK_FIELDS: &[&str] = &[
    "id",
    "name",
    "ip_range",
    "servers",
    "created",
    "expose_routes_to_vswitch",
    "load_balancers",
    "subnets.{type,ip_range,network_zone,gateway,vswitch_id}",
    "routes.{destination,gateway}",
    "protection.delete",
    "labels.*",
];
const VOLUME_FIELDS: &[&str] = &[
    "id",
    "name",
    "status",
    "size",
    "server",
    "linux_device",
    "format",
    "created",
    "location.{id,name,description,city,country,network_zone}",
    "protection.delete",
    "labels.*",
];
const IP_FIELDS: &[&str] = &[
    "id",
    "name",
    "ip",
    "type",
    "assignee_id",
    "assignee_type",
    "auto_delete",
    "blocked",
    "created",
    "description",
    "server",
    "dns_ptr.{ip,dns_ptr}",
    "{location,home_location}.{id,name,description,city,country,network_zone}",
    "datacenter.{id,name,description}",
    "protection.delete",
    "labels.*",
];
const IMAGE_FIELDS: &[&str] = &[
    "id",
    "name",
    "description",
    "type",
    "status",
    "image_size",
    "disk_size",
    "created",
    "bound_to",
    "os_flavor",
    "os_version",
    "architecture",
    "rapid_deploy",
    "deprecated",
    "deleted",
    "created_from.{id,name}",
    "protection.delete",
    "labels.*",
];
const SSH_FIELDS: &[&str] = &["id", "name", "fingerprint", "created", "labels.*"];
const ACTION_FIELDS: &[&str] = &[
    "id",
    "command",
    "status",
    "progress",
    "started",
    "finished",
    "resources.{id,type}",
    "error.{code,message}",
];
const LOCATION_FIELDS: &[&str] = &[
    "id",
    "name",
    "description",
    "country",
    "city",
    "latitude",
    "longitude",
    "network_zone",
];
const METRICS_FIELDS: &[&str] = &["start", "end", "step", "time_series.*.values"];
const PRICING_FIELDS: &[&str] = &[
    "currency",
    "vat_rate",
    "{server_types,load_balancer_types}.{id,name}",
    "{primary_ips,floating_ips}.type",
    "{server_types,load_balancer_types,primary_ips,floating_ips}.prices.{location,included_traffic}",
    "{server_types,load_balancer_types}.prices.price_per_tb_traffic.{net,gross}",
    "{server_types,load_balancer_types}.prices.{price_hourly,price_monthly}.{net,gross}",
    "{primary_ips,floating_ips}.prices.{price_hourly,price_monthly}.{net,gross}",
    "{volume,image}.price_per_gb_month.{net,gross}",
    "floating_ip.price_monthly.{net,gross}",
    "traffic.price_per_tb.{net,gross}",
    "server_backup.percentage",
];

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<HetznerClient>) {
    // 1. list_servers
    register_ro(
        reg,
        client,
        "list_servers",
        "List Hetzner Cloud servers with optional name, label_selector, and status filters.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "status": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "status", opt_filter(&args, "status", 64)?);
                let raw = c.get("/servers", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "servers",
                    SERVER_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 2. get_server
    register_ro(
        reg,
        client,
        "get_server",
        "Get detailed information for a specific Hetzner Cloud server by ID.",
        json!({
            "type": "object",
            "properties": { "server_id": { "type": "integer", "minimum": 1 } },
            "required": ["server_id"]
        }),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_id(&args, "server_id")?;
                let raw = c.get(&format!("/servers/{sid}"), None).await?;
                let server = project(unpack(raw, "server"), SERVER_FIELDS);
                Ok(Value::from_iter([("server", server)]))
            })
        },
    );

    // 3. get_server_metrics
    register_ro(
        reg,
        client,
        "get_server_metrics",
        "Get CPU, disk, and/or network metrics for a Hetzner Cloud server.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "metric_type": { "type": "string", "enum": ["cpu", "disk", "network", "cpu,disk,network"], "default": "cpu,disk,network" },
                "start": { "type": "string", "description": "ISO-8601, e.g. 2026-12-24T00:00:00Z" },
                "end": { "type": "string", "description": "ISO-8601, e.g. 2026-12-24T01:00:00Z" },
                "step": { "type": "integer", "minimum": 1 }
            },
            "required": ["server_id", "start", "end"]
        }),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_id(&args, "server_id")?;
                let mtype = opt_filter(&args, "metric_type", 32)?
                    .unwrap_or_else(|| "cpu,disk,network".to_string());
                if !ALLOWED_METRIC_TYPES.contains(&mtype.as_str()) {
                    return Err(McpError::Validation(format!(
                        "metric_type must be one of {ALLOWED_METRIC_TYPES:?}"
                    )));
                }
                let mut params = vec![("type".to_string(), mtype)];
                push_opt(&mut params, "start", opt_filter(&args, "start", 64)?);
                push_opt(&mut params, "end", opt_filter(&args, "end", 64)?);
                if let Some(step) = opt_i64(&args, "step")? {
                    let s = validate_positive_i64(step, "step")?;
                    params.push(("step".to_string(), s.to_string()));
                }
                let raw = c
                    .get(&format!("/servers/{sid}/metrics"), Some(&params))
                    .await?;
                let metrics = project(unpack(raw, "metrics"), METRICS_FIELDS);
                Ok(Value::from_iter([("metrics", metrics)]))
            })
        },
    );

    // 4. list_firewalls
    register_ro(
        reg,
        client,
        "list_firewalls",
        "List Hetzner Cloud firewalls and their rules.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                let raw = c.get("/firewalls", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "firewalls",
                    FIREWALL_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 5. get_firewall
    register_ro(
        reg,
        client,
        "get_firewall",
        "Get detailed rules and applied resources for a specific Hetzner Cloud firewall.",
        json!({
            "type": "object",
            "properties": { "firewall_id": { "type": "integer", "minimum": 1 } },
            "required": ["firewall_id"]
        }),
        |c, args| {
            Box::pin(async move {
                let fid = req_positive_id(&args, "firewall_id")?;
                let raw = c.get(&format!("/firewalls/{fid}"), None).await?;
                let firewall = project(unpack(raw, "firewall"), FIREWALL_FIELDS);
                Ok(Value::from_iter([("firewall", firewall)]))
            })
        },
    );

    // 6. list_networks
    register_ro(
        reg,
        client,
        "list_networks",
        "List Hetzner Cloud private networks.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                let raw = c.get("/networks", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "networks",
                    NETWORK_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 7. list_volumes
    register_ro(
        reg,
        client,
        "list_volumes",
        "List Hetzner Cloud block storage volumes.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "status": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "status", opt_filter(&args, "status", 64)?);
                let raw = c.get("/volumes", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "volumes",
                    VOLUME_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 8. list_floating_ips
    register_ro(
        reg,
        client,
        "list_floating_ips",
        "List Hetzner Cloud floating IPs.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                let raw = c.get("/floating_ips", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "floating_ips",
                    IP_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 9. list_primary_ips
    register_ro(
        reg,
        client,
        "list_primary_ips",
        "List Hetzner Cloud primary IPs.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "ip": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "ip", opt_filter(&args, "ip", 64)?);
                let raw = c.get("/primary_ips", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "primary_ips",
                    IP_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 10. list_images
    register_ro(
        reg,
        client,
        "list_images",
        "List Hetzner Cloud images, snapshots, and backups.",
        json!({
            "type": "object",
            "properties": {
                "image_type": { "type": "string", "enum": ["system", "app", "snapshot", "backup"] },
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "status": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                if let Some(it) = opt_filter(&args, "image_type", 32)? {
                    if !ALLOWED_IMAGE_TYPES.contains(&it.as_str()) {
                        return Err(McpError::Validation(format!(
                            "image_type must be one of {ALLOWED_IMAGE_TYPES:?}"
                        )));
                    }
                    params.push(("type".to_string(), it));
                }
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "status", opt_filter(&args, "status", 64)?);
                let raw = c.get("/images", Some(&params)).await?;
                Ok(project_named_list(raw, "images", IMAGE_FIELDS, META_FIELDS))
            })
        },
    );

    // 11. list_ssh_keys
    register_ro(
        reg,
        client,
        "list_ssh_keys",
        "List SSH keys registered in Hetzner Cloud.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "fingerprint": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "fingerprint",
                    opt_filter(&args, "fingerprint", 128)?,
                );
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                let raw = c.get("/ssh_keys", Some(&params)).await?;
                Ok(project_named_list(raw, "ssh_keys", SSH_FIELDS, META_FIELDS))
            })
        },
    );

    // 12. list_actions
    register_ro(
        reg,
        client,
        "list_actions",
        "List recent actions of Hetzner Cloud servers (operations log). Actions of volumes, networks and other resources are not in it.",
        json!({
            "type": "object",
            "properties": {
                "status": { "type": "string", "enum": ["running", "success", "error"] },
                "sort": { "type": "string", "default": "started:desc" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                if let Some(st) = opt_filter(&args, "status", 32)? {
                    if !ALLOWED_ACTION_STATUSES.contains(&st.as_str()) {
                        return Err(McpError::Validation(format!(
                            "status must be one of {ALLOWED_ACTION_STATUSES:?}"
                        )));
                    }
                    params.push(("status".to_string(), st));
                }
                let sort =
                    opt_filter(&args, "sort", 64)?.unwrap_or_else(|| "started:desc".to_string());
                if !re_sort().is_match(&sort) {
                    return Err(McpError::Validation(
                        "Invalid sort parameter: expected '<field>:<asc|desc>'".to_string(),
                    ));
                }
                params.push(("sort".to_string(), sort));
                let raw = c.get("/servers/actions", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "actions",
                    ACTION_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 13. list_locations
    register_ro(
        reg,
        client,
        "list_locations",
        "List Hetzner Cloud datacenter locations.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                let raw = c.get("/locations", Some(&params)).await?;
                Ok(project_named_list(
                    raw,
                    "locations",
                    LOCATION_FIELDS,
                    META_FIELDS,
                ))
            })
        },
    );

    // 14. get_pricing
    register_ro(
        reg,
        client,
        "get_pricing",
        "Get current Hetzner Cloud pricing for servers, traffic, volumes, IPs, and snapshots.",
        json!({"type": "object", "properties": {}}),
        |c, _args| {
            Box::pin(async move {
                let raw = c.get("/pricing", None).await?;
                let pricing = project(unpack(raw, "pricing"), PRICING_FIELDS);
                Ok(Value::from_iter([("pricing", pricing)]))
            })
        },
    );
}
