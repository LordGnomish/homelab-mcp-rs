use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::{validate_id, validate_no_control_chars};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use super::{find_device, page_params, paged_site_schema, site_ref_param};
use crate::client::UniFiClient;
use crate::firewall::all_policies;

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<UniFiClient>) {
    // 1. list_consoles
    register_tool(
        reg,
        client,
        "list_consoles",
        "List all UniFi consoles and hosts (Site Manager or local gateway info).",
        json!({"type": "object", "properties": {}}),
        ToolAnnotations::read_only(),
        |c, _args| {
            Box::pin(async move {
                if c.has_cloud() {
                    let payload = c.cloud_get("/hosts", None).await?;
                    return Ok(payload);
                }
                let info = c.integration_get("/info", None).await?;
                Ok(json!({ "mode": "local", "info": info }))
            })
        },
    );

    // 2. list_sites
    register_tool(
        reg,
        client,
        "list_sites",
        "List UniFi Network sites and application version on a console.",
        json!({"type": "object", "properties": { "console_id": { "type": "string" } }}),
        ToolAnnotations::read_only(),
        |c, _args| {
            Box::pin(async move {
                let (sites, info) = tokio::try_join!(
                    c.integration_get("/sites", None),
                    c.integration_get("/info", None)
                )?;
                Ok(json!({
                    "applicationVersion": info.get("applicationVersion"),
                    "sites": sites.get("data").cloned().unwrap_or(sites)
                }))
            })
        },
    );

    // 3. list_devices
    register_tool(
        reg,
        client,
        "list_devices",
        "List adopted UniFi devices (gateways, switches, APs) for a site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(&format!("/sites/{}/devices", encode(&sid)), Some(&params))
                    .await
            })
        },
    );

    // 4. get_device_details
    register_tool(
        reg,
        client,
        "get_device_details",
        "Get detailed information for a specific UniFi device.",
        json!({
            "type": "object",
            "properties": {
                "device_id": { "type": "string" },
                "console_id": { "type": "string" },
                "site_id": { "type": "string" }
            },
            "required": ["device_id"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let did = validate_id(req_str(&args, "device_id")?, "device_id")?;
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                c.integration_get(
                    &format!("/sites/{}/devices/{}", encode(&sid), encode(&did)),
                    None,
                )
                .await
            })
        },
    );

    // 5. get_device_stats
    register_tool(
        reg,
        client,
        "get_device_stats",
        "Get latest telemetry/statistics (CPU, memory, uptime, uplink) for a device.",
        json!({
            "type": "object",
            "properties": {
                "device_id": { "type": "string" },
                "console_id": { "type": "string" },
                "site_id": { "type": "string" }
            },
            "required": ["device_id"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let did = validate_id(req_str(&args, "device_id")?, "device_id")?;
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                c.integration_get(
                    &format!(
                        "/sites/{}/devices/{}/statistics/latest",
                        encode(&sid),
                        encode(&did)
                    ),
                    None,
                )
                .await
            })
        },
    );

    // 6. list_clients
    register_tool(
        reg,
        client,
        "list_clients",
        "List active network clients connected to a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(&format!("/sites/{}/clients", encode(&sid)), Some(&params))
                    .await
            })
        },
    );

    // 7. get_client_details
    register_tool(
        reg,
        client,
        "get_client_details",
        "Get detailed information for a specific active UniFi client.",
        json!({
            "type": "object",
            "properties": {
                "client_id": { "type": "string" },
                "console_id": { "type": "string" },
                "site_id": { "type": "string" }
            },
            "required": ["client_id"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let clid = validate_id(req_str(&args, "client_id")?, "client_id")?;
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                c.integration_get(
                    &format!("/sites/{}/clients/{}", encode(&sid), encode(&clid)),
                    None,
                )
                .await
            })
        },
    );

    // 8. list_networks
    register_tool(
        reg,
        client,
        "list_networks",
        "List VLANs and networks configured on a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(&format!("/sites/{}/networks", encode(&sid)), Some(&params))
                    .await
            })
        },
    );

    // 9. list_wifi_broadcasts
    register_tool(
        reg,
        client,
        "list_wifi_broadcasts",
        "List WiFi SSIDs/broadcasts configured on a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(
                    &format!("/sites/{}/wifi/broadcasts", encode(&sid)),
                    Some(&params),
                )
                .await
            })
        },
    );

    // 10. list_firewall_zones
    register_tool(
        reg,
        client,
        "list_firewall_zones",
        "List zone-based firewall zones configured on a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(
                    &format!("/sites/{}/firewall/zones", encode(&sid)),
                    Some(&params),
                )
                .await
            })
        },
    );

    // 11. list_firewall_policies
    register_tool(
        reg,
        client,
        "list_firewall_policies",
        "List zone-based firewall policies (optionally filtered to USER_DEFINED policies).",
        json!({
            "type": "object",
            "properties": {
                "console_id": { "type": "string" },
                "site_id": { "type": "string" },
                "limit": { "type": "integer", "default": 100, "minimum": 1, "maximum": 500 },
                "offset": { "type": "integer", "default": 0, "minimum": 0 },
                "user_defined_only": { "type": "boolean", "default": false }
            }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                if !opt_bool_or(&args, "user_defined_only", false)? {
                    return c
                        .integration_get(
                            &format!("/sites/{}/firewall/policies", encode(&sid)),
                            Some(&params),
                        )
                        .await;
                }
                // Filter first, then cut the page. Otherwise a policy on a later page looks missing.
                let own = |p: &Value| p["metadata"]["origin"] == "USER_DEFINED";
                let all = all_policies(&c, &sid, own).await?;
                let number = |key: &str, default: i64| -> Result<usize, McpError> {
                    Ok(opt_i64(&args, key)?.unwrap_or(default) as usize)
                };
                let (offset, limit) = (number("offset", 0)?, number("limit", 100)?);
                let data: Vec<&Value> = all.iter().skip(offset).take(limit).collect();
                Ok(json!({
                    "offset": offset,
                    "limit": limit,
                    "count": data.len(),
                    "totalCount": all.len(),
                    "data": data
                }))
            })
        },
    );

    // 12. get_firewall_policy
    register_tool(
        reg,
        client,
        "get_firewall_policy",
        "Get a single UniFi firewall policy by ID.",
        json!({
            "type": "object",
            "properties": {
                "policy_id": { "type": "string" },
                "console_id": { "type": "string" },
                "site_id": { "type": "string" }
            },
            "required": ["policy_id"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let pid = validate_id(req_str(&args, "policy_id")?, "policy_id")?;
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                c.integration_get(
                    &format!("/sites/{}/firewall/policies/{}", encode(&sid), encode(&pid)),
                    None,
                )
                .await
            })
        },
    );

    // 13. list_acl_rules
    register_tool(
        reg,
        client,
        "list_acl_rules",
        "List Layer-2/Layer-3 ACL rules on a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(&format!("/sites/{}/acl-rules", encode(&sid)), Some(&params))
                    .await
            })
        },
    );

    // 14. list_dns_policies
    register_tool(
        reg,
        client,
        "list_dns_policies",
        "List local DNS policies configured on a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(
                    &format!("/sites/{}/dns/policies", encode(&sid)),
                    Some(&params),
                )
                .await
            })
        },
    );

    // 15. list_traffic_matching_lists
    register_tool(
        reg,
        client,
        "list_traffic_matching_lists",
        "List IP/port traffic matching lists on a UniFi site.",
        paged_site_schema(),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let params = page_params(&args)?;
                c.integration_get(
                    &format!("/sites/{}/traffic-matching-lists", encode(&sid)),
                    Some(&params),
                )
                .await
            })
        },
    );

    // 16. list_vpn_and_wans
    register_tool(
        reg,
        client,
        "list_vpn_and_wans",
        "List WAN interfaces, VPN servers, and site-to-site VPN tunnels on a UniFi site.",
        json!({
            "type": "object",
            "properties": {
                "console_id": { "type": "string" },
                "site_id": { "type": "string" }
            }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let s = encode(&sid);
                let p_wans = format!("/sites/{s}/wans");
                let p_srv = format!("/sites/{s}/vpn/servers");
                let p_tun = format!("/sites/{s}/vpn/site-to-site-tunnels");
                let (wans, servers, tunnels) = tokio::try_join!(
                    c.integration_get(&p_wans, None),
                    c.integration_get(&p_srv, None),
                    c.integration_get(&p_tun, None)
                )?;
                Ok(json!({ "wans": wans, "vpnServers": servers, "siteToSiteTunnels": tunnels }))
            })
        },
    );

    // 17. get_isp_metrics
    register_tool(
        reg,
        client,
        "get_isp_metrics",
        "Get WAN/ISP latency and throughput metrics from UniFi Site Manager.",
        json!({
            "type": "object",
            "properties": {
                "metric_type": { "type": "string", "enum": ["5m", "1h"], "default": "5m" },
                "begin_timestamp": { "type": "string" },
                "end_timestamp": { "type": "string" },
                "duration": { "type": "string" }
            }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let mt = opt_str(&args, "metric_type")?.unwrap_or("5m");
                if !matches!(mt, "5m" | "1h") {
                    return Err(McpError::Validation(
                        "metric_type must be '5m' or '1h'".to_string(),
                    ));
                }
                let mut params = Vec::new();
                if let Some(b) = opt_str(&args, "begin_timestamp")? {
                    params.push((
                        "beginTimestamp".to_string(),
                        validate_no_control_chars(b, "begin_timestamp", 64)?,
                    ));
                }
                if let Some(e) = opt_str(&args, "end_timestamp")? {
                    params.push((
                        "endTimestamp".to_string(),
                        validate_no_control_chars(e, "end_timestamp", 64)?,
                    ));
                }
                if let Some(d) = opt_str(&args, "duration")? {
                    params.push((
                        "duration".to_string(),
                        validate_no_control_chars(d, "duration", 32)?,
                    ));
                }
                let q = if params.is_empty() {
                    None
                } else {
                    Some(params.as_slice())
                };
                c.cloud_get(&format!("/ea/isp-metrics/{mt}"), q).await
            })
        },
    );

    // 18. list_switch_ports (v2 RO)
    register_tool(
        reg,
        client,
        "list_switch_ports",
        "List switch ports, link state, native VLAN, PoE, and uplink flags for a UniFi switch.",
        json!({
            "type": "object",
            "properties": {
                "device_name_or_mac": { "type": "string" },
                "site_ref": { "type": "string" }
            },
            "required": ["device_name_or_mac"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let target = validate_no_control_chars(
                    req_str(&args, "device_name_or_mac")?,
                    "device_name_or_mac",
                    128,
                )?;
                let sref = site_ref_param(&c, &args)?;
                let devices_res = c
                    .local_request(
                        Method::GET,
                        &format!("/proxy/network/api/s/{}/stat/device", encode(&sref)),
                        None,
                        None,
                    )
                    .await?;
                let empty = Vec::new();
                let devices = devices_res
                    .get("data")
                    .and_then(|v| v.as_array())
                    .unwrap_or(&empty);
                let Some(dev) = find_device(devices, &target) else {
                    return Err(McpError::NotFound(format!("Switch not found: {target}")));
                };
                Ok(json!({
                    "device": dev.get("name"),
                    "mac": dev.get("mac"),
                    "model": dev.get("model"),
                    "port_table": dev.get("port_table").cloned().unwrap_or(json!([])),
                    "port_overrides": dev.get("port_overrides").cloned().unwrap_or(json!([]))
                }))
            })
        },
    );

    // 19. list_port_profiles (v2 RO)
    register_tool(
        reg,
        client,
        "list_port_profiles",
        "List switch port profiles and network configurations for a UniFi site.",
        json!({
            "type": "object",
            "properties": { "site_ref": { "type": "string" } }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let sref = site_ref_param(&c, &args)?;
                let s = encode(&sref);
                let p_prof = format!("/proxy/network/api/s/{s}/rest/portconf");
                let p_net = format!("/proxy/network/api/s/{s}/rest/networkconf");
                let (profiles, networks) = tokio::try_join!(
                    c.local_request(Method::GET, &p_prof, None, None),
                    c.local_request(Method::GET, &p_net, None, None)
                )?;
                Ok(json!({
                    "port_profiles": profiles.get("data").cloned().unwrap_or(profiles),
                    "networks": networks.get("data").cloned().unwrap_or(networks)
                }))
            })
        },
    );

    // 20. list_known_clients (v2 RO)
    register_tool(
        reg,
        client,
        "list_known_clients",
        "List known/configured clients and DHCP fixed-IP reservations on a UniFi site.",
        json!({
            "type": "object",
            "properties": {
                "fixed_ip_only": { "type": "boolean", "default": false },
                "site_ref": { "type": "string" }
            }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let fixed_only = opt_bool_or(&args, "fixed_ip_only", false)?;
                let sref = site_ref_param(&c, &args)?;
                let users = c
                    .local_request(
                        Method::GET,
                        &format!("/proxy/network/api/s/{}/rest/user", encode(&sref)),
                        None,
                        None,
                    )
                    .await?;
                let empty = Vec::new();
                let list = users
                    .get("data")
                    .and_then(|v| v.as_array())
                    .unwrap_or(&empty);
                let filtered: Vec<Value> = if fixed_only {
                    list.iter()
                        .filter(|u| u.get("use_fixedip").and_then(|b| b.as_bool()) == Some(true))
                        .cloned()
                        .collect()
                } else {
                    list.clone()
                };
                Ok(json!({ "count": filtered.len(), "clients": filtered }))
            })
        },
    );
}
