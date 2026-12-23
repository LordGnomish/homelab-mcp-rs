use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::{validate_id, validate_ipv4, validate_mac, validate_no_control_chars};
use reqwest::Method;
use serde_json::{json, Map, Value};
use tokio::time::{timeout, timeout_at, Instant};
use urlencoding::encode;

use super::{find_device, site_ref_param};
use crate::client::UniFiClient;
use crate::firewall;

/// Each firewall write reads, compares and replaces a whole policy, so they run one after the other.
static FIREWALL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Before the server cuts a request off with an empty answer, after 30 seconds by default.
const ANSWER_WITHIN: Duration = Duration::from_secs(27);

/// Runs a firewall write to its end, with its audit line, also if the request behind it is cut off.
/// The request itself waits for the turn, so a write whose caller is gone never starts.
async fn to_the_end<F>(write: F) -> Result<Value, McpError>
where
    F: Future<Output = Result<Value, McpError>> + Send + 'static,
{
    let late = |message: &str| McpError::Upstream {
        status: 504,
        message: message.to_string(),
    };
    let end = Instant::now() + ANSWER_WITHIN;
    let Ok(turn) = timeout_at(end, FIREWALL.lock()).await else {
        return Err(late(
            "other firewall writes are still running. Nothing was sent, repeat the call later.",
        ));
    };
    let work = tokio::spawn(async move {
        let _turn = turn;
        write.await
    });
    match timeout_at(end, work).await {
        Ok(done) => done.map_err(|e| McpError::Internal(format!("firewall write stopped: {e}")))?,
        Err(_) => Err(late("the gateway is slow. The write goes on, its result will be in the audit log. Look at the policy before you repeat the call.")),
    }
}

/// Lets a running firewall write end, with its audit line, before the server stops.
pub async fn finish_writes() {
    let _ = timeout(Duration::from_secs(8), FIREWALL.lock()).await;
}

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<UniFiClient>) {
    // 21. create_firewall_policy (v2 audited write)
    register_tool(
        reg,
        client,
        "create_firewall_policy",
        "Create a firewall policy. It is stored switched off, compared with the request, and only then switched on. The name must be new for these two zones. Ports need ip_protocol TCP, UDP or TCP_UDP.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "action_type": { "type": "string", "enum": ["ALLOW", "BLOCK", "REJECT"] },
                "source_zone_id": { "type": "string" },
                "destination_zone_id": { "type": "string" },
                "source_ips": { "type": "array", "items": { "type": "string" } },
                "destination_ips": { "type": "array", "items": { "type": "string" } },
                "source_network_ids": { "type": "array", "items": { "type": "string" } },
                "destination_network_ids": { "type": "array", "items": { "type": "string" } },
                "source_ports": { "type": "array", "items": { "type": ["string", "integer"] } },
                "destination_ports": { "type": "array", "items": { "type": ["string", "integer"] } },
                "ip_protocol": { "type": "string", "enum": ["ALL", "TCP", "UDP", "TCP_UDP", "ICMP"], "default": "ALL" },
                "ip_version": { "type": "string", "enum": ["IPV4", "IPV6", "IPV4_AND_IPV6"], "default": "IPV4" },
                "allow_return_traffic": { "type": "boolean", "default": true },
                "enabled": { "type": "boolean", "default": true },
                "logging_enabled": { "type": "boolean", "default": true },
                "description": { "type": "string", "default": "" },
                "site_id": { "type": "string" },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["name", "action_type", "source_zone_id", "destination_zone_id"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                c.require_local("create_firewall_policy")?;
                to_the_end(firewall::create(c, args)).await
            })
        },
    );

    // 22. update_firewall_policy (v2 audited write, SYSTEM_DEFINED + protected guards)
    register_tool(
        reg,
        client,
        "update_firewall_policy",
        "Change or switch a USER_DEFINED firewall policy. The gateway replaces the whole policy, so a change that somebody else makes at the same moment is lost. allow_return_traffic is required when a policy becomes ALLOW.",
        json!({
            "type": "object",
            "properties": {
                "policy_id": { "type": "string" },
                "enabled": { "type": "boolean" },
                "name": { "type": "string" },
                "description": { "type": "string" },
                "logging_enabled": { "type": "boolean" },
                "action_type": { "type": "string", "enum": ["ALLOW", "BLOCK", "REJECT"] },
                "allow_return_traffic": { "type": "boolean" },
                "site_id": { "type": "string" },
                "confirm_protected": { "type": "boolean", "default": false },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["policy_id"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                c.require_local("update_firewall_policy")?;
                to_the_end(firewall::update(c, args)).await
            })
        },
    );

    // 23. delete_firewall_policy (v2 audited destructive, SYSTEM_DEFINED + protected guards)
    register_tool(
        reg,
        client,
        "delete_firewall_policy",
        "Delete a USER_DEFINED firewall policy by ID (audited, blocks SYSTEM_DEFINED and protects core policies).",
        json!({
            "type": "object",
            "properties": {
                "policy_id": { "type": "string" },
                "site_id": { "type": "string" },
                "confirm_protected": { "type": "boolean", "default": false },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["policy_id"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                c.require_local("delete_firewall_policy")?;
                to_the_end(firewall::delete(c, args)).await
            })
        },
    );

    // 24. update_switch_port (v2 audited write, uplink-protected)
    register_tool(
        reg,
        client,
        "update_switch_port",
        "Update a switch port's native VLAN, port profile, name, tagged VLAN mode, or PoE (audited, uplink-protected).",
        json!({
            "type": "object",
            "properties": {
                "device_name_or_mac": { "type": "string" },
                "port_idx": { "type": "integer", "minimum": 1, "maximum": 64 },
                "native_network_id": { "type": "string" },
                "native_vlan_id": { "type": "integer", "minimum": 1, "maximum": 4094 },
                "port_profile_id": { "type": "string" },
                "port_name": { "type": "string" },
                "tagged_vlan_mgmt": { "type": "string", "enum": ["allow_all", "block_all", "custom"] },
                "forward": { "type": "string", "enum": ["native", "all", "customize", "disabled"] },
                "poe_mode": { "type": "string", "enum": ["auto", "off", "pasv24", "passthrough"] },
                "confirm_uplink": { "type": "boolean", "default": false },
                "site_ref": { "type": "string" },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["device_name_or_mac", "port_idx"]
        }),
        ToolAnnotations::write_idempotent(),
        |c, args| {
            Box::pin(async move {
                c.require_local("update_switch_port")?;
                let target_dev = validate_no_control_chars(
                    req_str(&args, "device_name_or_mac")?,
                    "device_name_or_mac",
                    128,
                )?;
                let port_idx = opt_i64(&args, "port_idx")?
                    .ok_or_else(|| McpError::Validation("port_idx is required".to_string()))?;
                if !(1..=64).contains(&port_idx) {
                    return Err(McpError::Validation("port_idx must be 1..=64".to_string()));
                }
                let confirm_uplink = opt_bool_or(&args, "confirm_uplink", false)?;
                let reason = validate_no_control_chars(opt_str(&args, "reason")?.unwrap_or(""), "reason", 256)?;
                let sref = site_ref_param(&c, &args)?;
                let s = encode(&sref);

                let devices_res = c
                    .local_request(Method::GET, &format!("/proxy/network/api/s/{s}/stat/device"), None, None)
                    .await?;
                let empty = Vec::new();
                let devices = devices_res.get("data").and_then(|v| v.as_array()).unwrap_or(&empty);
                let Some(dev) = find_device(devices, &target_dev) else {
                    return Err(McpError::NotFound(format!("Switch not found: {target_dev}")));
                };
                let dev_id = dev
                    .get("_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| McpError::Internal("Switch record missing _id".to_string()))?;

                let port_entry = dev
                    .get("port_table")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter()
                            .find(|p| p.get("port_idx").and_then(|i| i.as_i64()) == Some(port_idx))
                    });
                let is_uplink = port_entry
                    .map(|p| {
                        p.get("is_uplink").and_then(|b| b.as_bool()).unwrap_or(false)
                            || p.get("stp_uplink").and_then(|b| b.as_bool()).unwrap_or(false)
                    })
                    .unwrap_or(false);

                let target_label = format!("{target_dev}:port{port_idx}");
                if is_uplink && !confirm_uplink {
                    c.audit().log(
                        "update_switch_port",
                        &target_label,
                        "update_port",
                        "blocked",
                        &json!({ "reason": "uplink port requires confirm_uplink=true" }),
                    );
                    return Err(McpError::Forbidden(
                        "Refused to modify uplink port without confirm_uplink=true".to_string(),
                    ));
                }

                let mut overrides = dev
                    .get("port_overrides")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();

                let mut entry = overrides
                    .iter()
                    .position(|o| o.get("port_idx").and_then(|i| i.as_i64()) == Some(port_idx))
                    .map(|idx| overrides.remove(idx))
                    .unwrap_or_else(|| json!({ "port_idx": port_idx }));

                if let Some(vlan_id) = opt_i64(&args, "native_vlan_id")? {
                    if !(1..=4094).contains(&vlan_id) {
                        return Err(McpError::Validation(
                            "native_vlan_id must be 1..=4094".to_string(),
                        ));
                    }
                }
                if let Some(net_id) = opt_str(&args, "native_network_id")? {
                    entry["native_networkconf_id"] = json!(validate_id(net_id, "native_network_id")?);
                }
                if let Some(prof_id) = opt_str(&args, "port_profile_id")? {
                    entry["portconf_id"] = json!(validate_id(prof_id, "port_profile_id")?);
                }
                if let Some(pname) = opt_str(&args, "port_name")? {
                    entry["name"] = json!(validate_no_control_chars(pname, "port_name", 128)?);
                }
                if let Some(tvm) = opt_str(&args, "tagged_vlan_mgmt")? {
                    if !matches!(tvm, "allow_all" | "block_all" | "custom") {
                        return Err(McpError::Validation("Invalid tagged_vlan_mgmt".to_string()));
                    }
                    entry["tagged_vlan_mgmt"] = json!(tvm);
                }
                if let Some(fwd) = opt_str(&args, "forward")? {
                    if !matches!(fwd, "native" | "all" | "customize" | "disabled") {
                        return Err(McpError::Validation("Invalid forward mode".to_string()));
                    }
                    entry["forward"] = json!(fwd);
                }
                if let Some(poe) = opt_str(&args, "poe_mode")? {
                    if !matches!(poe, "auto" | "off" | "pasv24" | "passthrough") {
                        return Err(McpError::Validation("Invalid poe_mode".to_string()));
                    }
                    entry["poe_mode"] = json!(poe);
                }
                let new_entry = entry.clone();
                overrides.push(entry);

                let old_entry = port_entry.cloned().unwrap_or(Value::Null);
                let intent = json!({
                    "object": target_label,
                    "old": old_entry,
                    "new": new_entry,
                    "confirm_uplink": confirm_uplink,
                    "reason": reason,
                });
                let ticket = c.audit().intent(
                    "update_switch_port",
                    &target_label,
                    "update_port",
                    &intent,
                )?;
                let put_path = format!("/proxy/network/api/s/{s}/rest/device/{}", encode(dev_id));
                let res = c
                    .local_request(
                        Method::PUT,
                        &put_path,
                        None,
                        Some(&json!({ "port_overrides": overrides })),
                    )
                    .await;
                let outcome = if res.is_ok() { "ok" } else { "error" };
                c.audit().result(
                    &ticket,
                    outcome,
                    &json!({
                        "object": target_label,
                        "old": old_entry,
                        "new": new_entry,
                        "confirm_uplink": confirm_uplink,
                        "reason": reason,
                        "error": res.as_ref().err().map(McpError::to_string),
                    }),
                );
                res
            })
        },
    );

    // 25. set_client_fixed_ip (v2 audited write)
    register_tool(
        reg,
        client,
        "set_client_fixed_ip",
        "Set or clear a DHCP fixed IP reservation (and optional local DNS record) for a client by MAC (audited).",
        json!({
            "type": "object",
            "properties": {
                "mac_address": { "type": "string" },
                "fixed_ip": { "type": "string" },
                "clear": { "type": "boolean", "default": false },
                "network_id": { "type": "string" },
                "name": { "type": "string" },
                "local_dns_record": { "type": "string" },
                "site_ref": { "type": "string" },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["mac_address"]
        }),
        ToolAnnotations::write_idempotent(),
        |c, args| {
            Box::pin(async move {
                c.require_local("set_client_fixed_ip")?;
                let mac = validate_mac(req_str(&args, "mac_address")?)?;
                let clear = opt_bool_or(&args, "clear", false)?;
                let fixed_ip_opt = opt_str(&args, "fixed_ip")?;
                if clear && fixed_ip_opt.is_some() {
                    return Err(McpError::Validation(
                        "Do not provide fixed_ip when clear=true".to_string(),
                    ));
                }
                if !clear && fixed_ip_opt.is_none() {
                    return Err(McpError::Validation(
                        "fixed_ip is required when clear=false".to_string(),
                    ));
                }
                let reason = validate_no_control_chars(opt_str(&args, "reason")?.unwrap_or(""), "reason", 256)?;
                let sref = site_ref_param(&c, &args)?;
                let s = encode(&sref);

                let users_res = c
                    .local_request(Method::GET, &format!("/proxy/network/api/s/{s}/rest/user"), None, None)
                    .await?;
                let empty = Vec::new();
                let users = users_res.get("data").and_then(|v| v.as_array()).unwrap_or(&empty);
                let Some(user) = users.iter().find(|u| {
                    u.get("mac")
                        .and_then(|m| m.as_str())
                        .map(|m| m.eq_ignore_ascii_case(&mac))
                        .unwrap_or(false)
                }) else {
                    return Err(McpError::NotFound(format!("Client MAC not found: {mac}")));
                };
                let user_id = user
                    .get("_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| McpError::Internal("Client record missing _id".to_string()))?;

                let mut payload = Map::new();
                if clear {
                    payload.insert("use_fixedip".to_string(), json!(false));
                    payload.insert("fixed_ip".to_string(), json!(""));
                } else if let Some(ip_raw) = fixed_ip_opt {
                    let ip = validate_ipv4(ip_raw, "fixed_ip")?;
                    payload.insert("use_fixedip".to_string(), json!(true));
                    payload.insert("fixed_ip".to_string(), json!(ip));
                }
                if let Some(net_id) = opt_str(&args, "network_id")? {
                    payload.insert("network_id".to_string(), json!(validate_id(net_id, "network_id")?));
                }
                if let Some(n) = opt_str(&args, "name")? {
                    payload.insert("name".to_string(), json!(validate_no_control_chars(n, "name", 128)?));
                }
                if let Some(dns) = opt_str(&args, "local_dns_record")? {
                    let d = validate_no_control_chars(dns, "local_dns_record", 128)?;
                    payload.insert("local_dns_record".to_string(), json!(d));
                    payload.insert("local_dns_record_enabled".to_string(), json!(!d.is_empty()));
                }

                let put_path = format!("/proxy/network/api/s/{s}/rest/user/{}", encode(user_id));
                let body = Value::Object(payload);
                let old = json!({
                    "use_fixedip": user.get("use_fixedip"),
                    "fixed_ip": user.get("fixed_ip"),
                    "network_id": user.get("network_id"),
                    "name": user.get("name"),
                    "local_dns_record": user.get("local_dns_record"),
                });
                let action = if clear { "clear_fixed_ip" } else { "set_fixed_ip" };
                let intent = json!({
                    "object": mac,
                    "old": old,
                    "new": body,
                    "clear": clear,
                    "reason": reason,
                });
                let ticket = c.audit().intent("set_client_fixed_ip", &mac, action, &intent)?;
                let res = c.local_request(Method::PUT, &put_path, None, Some(&body)).await;
                let outcome = if res.is_ok() { "ok" } else { "error" };
                c.audit().result(
                    &ticket,
                    outcome,
                    &json!({
                        "object": mac,
                        "old": old,
                        "new": body,
                        "clear": clear,
                        "reason": reason,
                        "error": res.as_ref().err().map(McpError::to_string),
                    }),
                );
                res
            })
        },
    );
}
