use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{
    validate_id, validate_ipv4, validate_ipv4_or_cidr, validate_mac, validate_no_control_chars,
    validate_port_spec,
};
use reqwest::Method;
use serde_json::{json, Map, Value};
use urlencoding::encode;

use crate::client::UniFiClient;

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, McpError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Validation(format!("Missing required string '{key}'")))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a string"))),
    }
}

fn opt_bool(args: &Value, key: &str, default: bool) -> Result<bool, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a boolean"))),
    }
}

fn opt_bool_some(args: &Value, key: &str) -> Result<Option<bool>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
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

fn page_params(args: &Value) -> Result<Vec<(String, String)>, McpError> {
    let limit = opt_i64(args, "limit")?.unwrap_or(100);
    let offset = opt_i64(args, "offset")?.unwrap_or(0);
    if !(1..=500).contains(&limit) {
        return Err(McpError::Validation("limit must be 1..=500".to_string()));
    }
    if !(0..=100_000).contains(&offset) {
        return Err(McpError::Validation(
            "offset must be 0..=100000".to_string(),
        ));
    }
    Ok(vec![
        ("limit".to_string(), limit.to_string()),
        ("offset".to_string(), offset.to_string()),
    ])
}

fn site_ref_param(c: &UniFiClient, args: &Value) -> Result<String, McpError> {
    match opt_str(args, "site_ref")? {
        Some(s) if !s.trim().is_empty() => validate_id(s, "site_ref"),
        _ => Ok(c.default_site_ref().to_string()),
    }
}

fn validate_action_type(val: &str) -> Result<&'static str, McpError> {
    match val {
        "ALLOW" => Ok("ALLOW"),
        "BLOCK" => Ok("BLOCK"),
        "REJECT" => Ok("REJECT"),
        _ => Err(McpError::Validation(
            "action_type must be ALLOW, BLOCK, or REJECT".to_string(),
        )),
    }
}

fn validate_ip_protocol(val: &str) -> Result<&'static str, McpError> {
    match val {
        "ALL" => Ok("ALL"),
        "TCP" => Ok("TCP"),
        "UDP" => Ok("UDP"),
        "TCP_UDP" => Ok("TCP_UDP"),
        "ICMP" => Ok("ICMP"),
        _ => Err(McpError::Validation(
            "ip_protocol must be ALL, TCP, UDP, TCP_UDP, or ICMP".to_string(),
        )),
    }
}

fn validate_ip_version(val: &str) -> Result<&'static str, McpError> {
    match val {
        "IPV4" => Ok("IPV4"),
        "IPV6" => Ok("IPV6"),
        "IPV4_AND_IPV6" => Ok("IPV4_AND_IPV6"),
        _ => Err(McpError::Validation(
            "ip_version must be IPV4, IPV6, or IPV4_AND_IPV6".to_string(),
        )),
    }
}

fn opt_str_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => {
                        return Err(McpError::Validation(format!(
                            "'{key}' items must be strings or integers"
                        )));
                    }
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(McpError::Validation(format!("'{key}' must be an array"))),
    }
}

fn find_device<'a>(devices: &'a [Value], query: &str) -> Option<&'a Value> {
    let q_lower = query.trim().to_ascii_lowercase();
    let q_mac = q_lower.replace('-', ":");
    devices.iter().find(|d| {
        let name = d
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let mac = d
            .get("mac")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        name == q_lower || mac == q_mac
    })
}

type ToolFn =
    fn(
        Arc<UniFiClient>,
        Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, McpError>> + Send>>;

struct UniFiTool {
    client: Arc<UniFiClient>,
    def: ToolDefinition,
    handler: ToolFn,
}

#[async_trait]
impl ToolHandler for UniFiTool {
    fn definition(&self) -> ToolDefinition {
        self.def.clone()
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        (self.handler)(Arc::clone(&self.client), args).await
    }
}

fn register_tool(
    reg: &mut ToolRegistry,
    client: &Arc<UniFiClient>,
    name: &str,
    description: &str,
    input_schema: Value,
    annotations: ToolAnnotations,
    handler: ToolFn,
) {
    reg.register(UniFiTool {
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

fn paged_site_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "console_id": { "type": "string" },
            "site_id": { "type": "string" },
            "limit": { "type": "integer", "default": 100, "minimum": 1, "maximum": 500 },
            "offset": { "type": "integer", "default": 0, "minimum": 0 }
        }
    })
}

/// Register all 25 UniFi Network tools (20 read-only + 5 audited write tools).
pub fn register_all(reg: &mut ToolRegistry, client: Arc<UniFiClient>) {
    // 1. list_consoles
    register_tool(
        reg,
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
                let user_only = opt_bool(&args, "user_defined_only", false)?;
                let mut data = c
                    .integration_get(
                        &format!("/sites/{}/firewall/policies", encode(&sid)),
                        Some(&params),
                    )
                    .await?;
                if user_only {
                    if let Some(arr) = data.get("data").and_then(|v| v.as_array()) {
                        let filtered: Vec<Value> = arr
                            .iter()
                            .filter(|p| {
                                p.get("metadata")
                                    .and_then(|m| m.get("origin"))
                                    .and_then(|o| o.as_str())
                                    == Some("USER_DEFINED")
                            })
                            .cloned()
                            .collect();
                        data["data"] = Value::Array(filtered);
                    }
                }
                Ok(data)
            })
        },
    );

    // 12. get_firewall_policy
    register_tool(
        reg,
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
        &client,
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
                let fixed_only = opt_bool(&args, "fixed_ip_only", false)?;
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

    // 21. create_firewall_policy (v2 audited write)
    register_tool(
        reg,
        &client,
        "create_firewall_policy",
        "Create a validated, audited USER_DEFINED firewall policy on the local UniFi gateway.",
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
                "source_ports": { "type": "array" },
                "destination_ports": { "type": "array" },
                "ip_protocol": { "type": "string", "enum": ["ALL", "TCP", "UDP", "TCP_UDP", "ICMP"], "default": "ALL" },
                "ip_version": { "type": "string", "enum": ["IPV4", "IPV6", "IPV4_AND_IPV6"], "default": "IPV4" },
                "allow_return_traffic": { "type": "boolean", "default": true },
                "enabled": { "type": "boolean", "default": true },
                "logging_enabled": { "type": "boolean", "default": true },
                "description": { "type": "string", "default": "" },
                "index": { "type": "integer" },
                "site_id": { "type": "string" },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["name", "action_type", "source_zone_id", "destination_zone_id"]
        }),
        ToolAnnotations::control(),
        |c, args| {
            Box::pin(async move {
                c.require_local("create_firewall_policy")?;
                let name = validate_no_control_chars(req_str(&args, "name")?, "name", 128)?;
                if name.is_empty() {
                    return Err(McpError::Validation("name must not be empty".to_string()));
                }
                let action_type = validate_action_type(req_str(&args, "action_type")?)?;
                let src_zone = validate_id(req_str(&args, "source_zone_id")?, "source_zone_id")?;
                let dst_zone = validate_id(
                    req_str(&args, "destination_zone_id")?,
                    "destination_zone_id",
                )?;
                let ip_proto =
                    validate_ip_protocol(opt_str(&args, "ip_protocol")?.unwrap_or("ALL"))?;
                let ip_ver = validate_ip_version(opt_str(&args, "ip_version")?.unwrap_or("IPV4"))?;
                let allow_return = opt_bool(&args, "allow_return_traffic", true)?;
                let enabled = opt_bool(&args, "enabled", true)?;
                let logging = opt_bool(&args, "logging_enabled", true)?;
                let desc = validate_no_control_chars(
                    opt_str(&args, "description")?.unwrap_or(""),
                    "description",
                    512,
                )?;
                let reason = validate_no_control_chars(
                    opt_str(&args, "reason")?.unwrap_or(""),
                    "reason",
                    256,
                )?;

                let mut src_obj = json!({ "zoneId": src_zone });
                if let Some(ips) = opt_str_list(&args, "source_ips")? {
                    let validated: Result<Vec<String>, McpError> = ips
                        .iter()
                        .map(|i| validate_ipv4_or_cidr(i, "source_ips"))
                        .collect();
                    src_obj["trafficFilter"] = json!({ "type": "IP_ADDRESS", "ipAddressFilter": { "type": "IP_ADDRESSES", "items": validated? } });
                }
                let mut dst_obj = json!({ "zoneId": dst_zone });
                if let Some(ips) = opt_str_list(&args, "destination_ips")? {
                    let validated: Result<Vec<String>, McpError> = ips
                        .iter()
                        .map(|i| validate_ipv4_or_cidr(i, "destination_ips"))
                        .collect();
                    dst_obj["trafficFilter"] = json!({ "type": "IP_ADDRESS", "ipAddressFilter": { "type": "IP_ADDRESSES", "items": validated? } });
                }
                if let Some(ports) = opt_str_list(&args, "destination_ports")? {
                    let validated: Result<Vec<String>, McpError> =
                        ports.iter().map(|p| validate_port_spec(p)).collect();
                    dst_obj["portFilter"] = json!({ "items": validated? });
                }

                let mut payload = json!({
                    "name": name,
                    "enabled": enabled,
                    "description": desc,
                    "loggingEnabled": logging,
                    "action": { "type": action_type, "allowReturnTraffic": allow_return },
                    "source": src_obj,
                    "destination": dst_obj,
                    "ipProtocolScope": { "ipVersion": ip_ver, "protocolFilter": { "type": ip_proto } }
                });
                if let Some(idx) = opt_i64(&args, "index")? {
                    payload["index"] = json!(idx);
                }

                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let path = format!(
                    "/proxy/network/integration/v1/sites/{}/firewall/policies",
                    encode(&sid)
                );
                let res = c
                    .local_request(Method::POST, &path, None, Some(&payload))
                    .await;
                let outcome = if res.is_ok() { "ok" } else { "error" };
                c.audit().log(
                    "create_firewall_policy",
                    &name,
                    "create",
                    outcome,
                    &json!({ "site_id": sid, "action_type": action_type, "reason": reason }),
                );
                res
            })
        },
    );

    // 22. update_firewall_policy (v2 audited write, SYSTEM_DEFINED + protected guards)
    register_tool(
        reg,
        &client,
        "update_firewall_policy",
        "Update or toggle an existing USER_DEFINED firewall policy (audited, blocks SYSTEM_DEFINED and protects core policies).",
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
                "index": { "type": "integer" },
                "site_id": { "type": "string" },
                "confirm_protected": { "type": "boolean", "default": false },
                "reason": { "type": "string", "default": "" }
            },
            "required": ["policy_id"]
        }),
        ToolAnnotations::write_idempotent(),
        |c, args| {
            Box::pin(async move {
                c.require_local("update_firewall_policy")?;
                let pid = validate_id(req_str(&args, "policy_id")?, "policy_id")?;
                let confirm_protected = opt_bool(&args, "confirm_protected", false)?;
                let reason = validate_no_control_chars(opt_str(&args, "reason")?.unwrap_or(""), "reason", 256)?;
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let path = format!(
                    "/proxy/network/integration/v1/sites/{}/firewall/policies/{}",
                    encode(&sid),
                    encode(&pid)
                );

                let mut current = c.local_request(Method::GET, &path, None, None).await?;
                let origin = current
                    .get("metadata")
                    .and_then(|m| m.get("origin"))
                    .and_then(|o| o.as_str())
                    .unwrap_or("");
                if origin == "SYSTEM_DEFINED" {
                    c.audit().log(
                        "update_firewall_policy",
                        &pid,
                        "update",
                        "blocked",
                        &json!({ "reason": "SYSTEM_DEFINED policy cannot be modified" }),
                    );
                    return Err(McpError::Forbidden(
                        "Refused to modify SYSTEM_DEFINED firewall policy".to_string(),
                    ));
                }

                let cur_name = current
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if c.is_protected_policy_name(&cur_name) && !confirm_protected {
                    c.audit().log(
                        "update_firewall_policy",
                        &pid,
                        "update",
                        "blocked",
                        &json!({ "policy_name": cur_name, "reason": "confirm_protected=true required" }),
                    );
                    return Err(McpError::Forbidden(format!(
                        "Protected core policy '{cur_name}' requires confirm_protected=true"
                    )));
                }

                if let Some(en) = opt_bool_some(&args, "enabled")? {
                    current["enabled"] = json!(en);
                }
                if let Some(n) = opt_str(&args, "name")? {
                    current["name"] = json!(validate_no_control_chars(n, "name", 128)?);
                }
                if let Some(d) = opt_str(&args, "description")? {
                    current["description"] = json!(validate_no_control_chars(d, "description", 512)?);
                }
                if let Some(log_en) = opt_bool_some(&args, "logging_enabled")? {
                    current["loggingEnabled"] = json!(log_en);
                }
                if let Some(at) = opt_str(&args, "action_type")? {
                    current["action"]["type"] = json!(validate_action_type(at)?);
                }
                if let Some(ret) = opt_bool_some(&args, "allow_return_traffic")? {
                    current["action"]["allowReturnTraffic"] = json!(ret);
                }
                if let Some(idx) = opt_i64(&args, "index")? {
                    current["index"] = json!(idx);
                }

                let res = c.local_request(Method::PUT, &path, None, Some(&current)).await;
                let outcome = if res.is_ok() { "ok" } else { "error" };
                c.audit().log(
                    "update_firewall_policy",
                    &pid,
                    "update",
                    outcome,
                    &json!({ "policy_name": cur_name, "confirm_protected": confirm_protected, "reason": reason }),
                );
                res
            })
        },
    );

    // 23. delete_firewall_policy (v2 audited destructive, SYSTEM_DEFINED + protected guards)
    register_tool(
        reg,
        &client,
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
                let pid = validate_id(req_str(&args, "policy_id")?, "policy_id")?;
                let confirm_protected = opt_bool(&args, "confirm_protected", false)?;
                let reason = validate_no_control_chars(opt_str(&args, "reason")?.unwrap_or(""), "reason", 256)?;
                let sid = c.resolve_site_id(opt_str(&args, "site_id")?).await?;
                let path = format!(
                    "/proxy/network/integration/v1/sites/{}/firewall/policies/{}",
                    encode(&sid),
                    encode(&pid)
                );

                let current = c.local_request(Method::GET, &path, None, None).await?;
                let origin = current
                    .get("metadata")
                    .and_then(|m| m.get("origin"))
                    .and_then(|o| o.as_str())
                    .unwrap_or("");
                if origin == "SYSTEM_DEFINED" {
                    c.audit().log(
                        "delete_firewall_policy",
                        &pid,
                        "delete",
                        "blocked",
                        &json!({ "reason": "SYSTEM_DEFINED policy cannot be deleted" }),
                    );
                    return Err(McpError::Forbidden(
                        "Refused to delete SYSTEM_DEFINED firewall policy".to_string(),
                    ));
                }

                let cur_name = current
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if c.is_protected_policy_name(&cur_name) && !confirm_protected {
                    c.audit().log(
                        "delete_firewall_policy",
                        &pid,
                        "delete",
                        "blocked",
                        &json!({ "policy_name": cur_name, "reason": "confirm_protected=true required" }),
                    );
                    return Err(McpError::Forbidden(format!(
                        "Protected core policy '{cur_name}' requires confirm_protected=true"
                    )));
                }

                let res = c.local_request(Method::DELETE, &path, None, None).await;
                let outcome = if res.is_ok() { "ok" } else { "error" };
                c.audit().log(
                    "delete_firewall_policy",
                    &pid,
                    "delete",
                    outcome,
                    &json!({ "policy_name": cur_name, "confirm_protected": confirm_protected, "reason": reason }),
                );
                res
            })
        },
    );

    // 24. update_switch_port (v2 audited write, uplink-protected)
    register_tool(
        reg,
        &client,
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
                let confirm_uplink = opt_bool(&args, "confirm_uplink", false)?;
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
                overrides.push(entry);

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
                c.audit().log(
                    "update_switch_port",
                    &target_label,
                    "update_port",
                    outcome,
                    &json!({ "confirm_uplink": confirm_uplink, "reason": reason }),
                );
                res
            })
        },
    );

    // 25. set_client_fixed_ip (v2 audited write)
    register_tool(
        reg,
        &client,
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
                let clear = opt_bool(&args, "clear", false)?;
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
                let res = c.local_request(Method::PUT, &put_path, None, Some(&body)).await;
                let outcome = if res.is_ok() { "ok" } else { "error" };
                c.audit().log(
                    "set_client_fixed_ip",
                    &mac,
                    if clear { "clear_fixed_ip" } else { "set_fixed_ip" },
                    outcome,
                    &json!({ "clear": clear, "reason": reason }),
                );
                res
            })
        },
    );
}
