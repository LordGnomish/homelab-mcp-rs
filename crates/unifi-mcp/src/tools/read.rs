use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{project, project_page};
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use mcp_core::validate::{validate_id, validate_no_control_chars};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use super::{find_device, page_params, paged_site_schema, site_ref_param};
use crate::client::UniFiClient;
use crate::firewall::all_policies;

// The lists of the Integration API follow its published answers, see `openapi/`.
const INFO_FIELDS: &[&str] = &["applicationVersion"];
const SITE_FIELDS: &[&str] = &["id", "name", "internalReference"];
const DEVICE_FIELDS: &[&str] = &[
    "id",
    "name",
    "model",
    "macAddress",
    "ipAddress",
    "state",
    "firmwareVersion",
    "firmwareUpdatable",
    "supported",
    "features",
    "interfaces",
    "adoptedAt",
    "provisionedAt",
    "configurationId",
    "features.{accessPoint,switching}",
    "features.switching.lags.{id,portIdxs}",
    "features.switching.lags.metadata.{origin,source}",
    "interfaces.ports.{idx,state,connector,speedMbps,maxSpeedMbps}",
    "interfaces.ports.poe.{enabled,state,standard,type}",
    "interfaces.radios.{frequencyGHz,channel,channelWidthMHz}",
    "interfaces.radios.{wlanStandard,txPowerMode}",
    "uplink.deviceId",
];
const DEVICE_STATS_FIELDS: &[&str] = &[
    "cpuUtilizationPct",
    "memoryUtilizationPct",
    "uptimeSec",
    "loadAverage1Min",
    "loadAverage5Min",
    "loadAverage15Min",
    "lastHeartbeatAt",
    "nextHeartbeatAt",
    "uplink.{txRateBps,rxRateBps}",
    "interfaces.radios.{frequencyGHz,txRetriesPct}",
];
const CLIENT_FIELDS: &[&str] = &[
    "id",
    "name",
    "macAddress",
    "ipAddress",
    "type",
    "uplinkDeviceId",
    "connectedAt",
    "access.{type,authorized}",
    "access.authorization.{authorizationMethod,authorizedAt,expiresAt,voucherId}",
    "access.authorization.{dataUsageLimitMBytes,rxRateLimitKbps,txRateLimitKbps}",
    "access.authorization.usage.{durationSec,bytes,rxBytes,txBytes}",
];
const NETWORK_FIELDS: &[&str] = &[
    "id",
    "name",
    "enabled",
    "vlanId",
    "default",
    "management",
    "zoneId",
    "deviceId",
    "metadata.{origin,source}",
];
const WIFI_FIELDS: &[&str] = &[
    "id",
    "name",
    "enabled",
    "type",
    "broadcastingFrequenciesGHz",
    "broadcastingDeviceFilter.{type,deviceIds,deviceTagIds}",
    "network.{type,networkId}",
    "securityConfiguration.type",
    "hotspotConfiguration.type",
    "metadata.{origin,source}",
];
const ZONE_FIELDS: &[&str] = &["id", "name", "networkIds", "metadata.{origin,source}"];
// A rule passes with all its parts. Without one of its limits it reads as a wider rule.
const POLICY_FIELDS: &[&str] = &[
    "id",
    "index",
    "name",
    "description",
    "enabled",
    "loggingEnabled",
    "reportFlowEnabled",
    "{action,source,destination,ipProtocolScope,schedule}.**",
    "connectionStateFilter",
    "ipsecFilter",
    "metadata.{origin,source}",
];
const ACL_FIELDS: &[&str] = &[
    "id",
    "name",
    "enabled",
    "type",
    "action",
    "index",
    "description",
    "{sourceFilter,destinationFilter,enforcingDeviceFilter}.**",
    "networkIdFilter",
    "protocolFilter",
    "metadata.{origin,source}",
];
const DNS_FIELDS: &[&str] = &[
    "id",
    "enabled",
    "type",
    "domain",
    "ipv4Address",
    "ipv6Address",
    "ttlSeconds",
    "ipAddress",
    "targetDomain",
    "mailServerDomain",
    "serverDomain",
    "service",
    "protocol",
    "port",
    "priority",
    "weight",
    "text",
    "metadata.{origin,source}",
];
const TRAFFIC_LIST_FIELDS: &[&str] = &["id", "name", "type", "items.{type,value,start,stop}"];
const WAN_FIELDS: &[&str] = &["id", "name"];
const VPN_SERVER_FIELDS: &[&str] = &["id", "name", "enabled", "type", "metadata.{origin,source}"];
const VPN_TUNNEL_FIELDS: &[&str] = &["id", "name", "type", "metadata.{origin,source}"];
// The older API has no published format.
const PORT_FIELDS: &[&str] = &[
    "port_idx",
    "name",
    "media",
    "speed",
    "full_duplex",
    "up",
    "enable",
    "poe_mode",
    "poe_enable",
    "poe_power",
    "portconf_id",
    "is_uplink",
    "rx_bytes",
    "tx_bytes",
    "rx_errors",
    "tx_errors",
    "stp_state",
    "native_networkconf_id",
    "tagged_vlan_mgmt",
    "forward",
    "excluded_networkconf_ids",
    "network_name",
    "op_mode",
    "isolation",
    "port_security_enabled",
    "port_security_mac_address",
    "last_connection.{mac,ip,connected,last_seen}",
];
const PORT_OVERRIDE_FIELDS: &[&str] = &[
    "port_idx",
    "name",
    "portconf_id",
    "poe_mode",
    "forward",
    "native_networkconf_id",
    "tagged_networkconf_ids",
    "tagged_vlan_mgmt",
    "excluded_networkconf_ids",
    "op_mode",
    "mirror_port_idx",
    "isolation",
    "autoneg",
    "speed",
    "full_duplex",
    "port_security_enabled",
    "port_security_mac_address",
];
const PORT_PROFILE_FIELDS: &[&str] = &[
    "_id",
    "name",
    "forward",
    "native_networkconf_id",
    "tagged_networkconf_ids",
    "poe_mode",
    "isolation",
    "stormctrl_bcast_enabled",
    "stormctrl_mcast_enabled",
    "stormctrl_ucast_enabled",
    "tagged_vlan_mgmt",
    "excluded_networkconf_ids",
    "op_mode",
    "autoneg",
    "speed",
    "full_duplex",
    "dot1x_ctrl",
    "port_security_enabled",
    "port_security_mac_address",
];
const NETWORKCONF_FIELDS: &[&str] = &[
    "_id",
    "name",
    "purpose",
    "vlan",
    "vlan_enabled",
    "enabled",
    "ip_subnet",
    "dhcpd_enabled",
    "networkgroup",
    "is_nat",
    "vpn_type",
    "domain_name",
    "firewall_zone_id",
    "internet_access_enabled",
    "network_isolation_enabled",
];
const KNOWN_CLIENT_FIELDS: &[&str] = &[
    "_id",
    "mac",
    "name",
    "hostname",
    "use_fixedip",
    "fixed_ip",
    "network_id",
    "local_dns_record",
    "noted",
    "last_seen",
    "oui",
    "note",
    "blocked",
    "is_wired",
    "is_guest",
    "virtual_network_override_enabled",
    "virtual_network_override_id",
    "local_dns_record_enabled",
    "last_ip",
];
const HOST_FIELDS: &[&str] = &[
    "id",
    "hardwareId",
    "type",
    "ipAddress",
    "owner",
    "isBlocked",
    "registrationTime",
    "lastConnectionStateChange",
    "latestBackupTime",
    "reportedState.{hostname,name,state,version,ip}",
];
const ISP_FIELDS: &[&str] = &[
    "metricType",
    "hostId",
    "siteId",
    "periods.{metricTime,version}",
    "periods.data.wan.*",
];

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
                    return Ok(project_page(payload, HOST_FIELDS));
                }
                let info = c.integration_get("/info", None).await?;
                Ok(json!({ "mode": "local", "info": project(info, INFO_FIELDS) }))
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
                let site_list = sites.get("data").cloned().unwrap_or(sites);
                Ok(json!({
                    "applicationVersion": info.get("applicationVersion"),
                    "sites": project(site_list, SITE_FIELDS)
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
                let raw = c
                    .integration_get(&format!("/sites/{}/devices", encode(&sid)), Some(&params))
                    .await?;
                Ok(project_page(raw, DEVICE_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/devices/{}", encode(&sid), encode(&did)),
                        None,
                    )
                    .await?;
                Ok(project_page(raw, DEVICE_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!(
                            "/sites/{}/devices/{}/statistics/latest",
                            encode(&sid),
                            encode(&did)
                        ),
                        None,
                    )
                    .await?;
                Ok(project_page(raw, DEVICE_STATS_FIELDS))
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
                let raw = c
                    .integration_get(&format!("/sites/{}/clients", encode(&sid)), Some(&params))
                    .await?;
                Ok(project_page(raw, CLIENT_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/clients/{}", encode(&sid), encode(&clid)),
                        None,
                    )
                    .await?;
                Ok(project_page(raw, CLIENT_FIELDS))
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
                let raw = c
                    .integration_get(&format!("/sites/{}/networks", encode(&sid)), Some(&params))
                    .await?;
                Ok(project_page(raw, NETWORK_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/wifi/broadcasts", encode(&sid)),
                        Some(&params),
                    )
                    .await?;
                Ok(project_page(raw, WIFI_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/firewall/zones", encode(&sid)),
                        Some(&params),
                    )
                    .await?;
                Ok(project_page(raw, ZONE_FIELDS))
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
                    let raw = c
                        .integration_get(
                            &format!("/sites/{}/firewall/policies", encode(&sid)),
                            Some(&params),
                        )
                        .await?;
                    return Ok(project_page(raw, POLICY_FIELDS));
                }
                // Filter first, then cut the page. Otherwise a policy on a later page looks missing.
                let own = |p: &Value| p["metadata"]["origin"] == "USER_DEFINED";
                let all = all_policies(&c, &sid, own).await?;
                let number = |key: &str, default: i64| -> Result<usize, McpError> {
                    Ok(opt_i64(&args, key)?.unwrap_or(default) as usize)
                };
                let (offset, limit) = (number("offset", 0)?, number("limit", 100)?);
                let data: Vec<Value> = all
                    .iter()
                    .skip(offset)
                    .take(limit)
                    .map(|p| project(p.clone(), POLICY_FIELDS))
                    .collect();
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/firewall/policies/{}", encode(&sid), encode(&pid)),
                        None,
                    )
                    .await?;
                Ok(project_page(raw, POLICY_FIELDS))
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
                let raw = c
                    .integration_get(&format!("/sites/{}/acl-rules", encode(&sid)), Some(&params))
                    .await?;
                Ok(project_page(raw, ACL_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/dns/policies", encode(&sid)),
                        Some(&params),
                    )
                    .await?;
                Ok(project_page(raw, DNS_FIELDS))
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
                let raw = c
                    .integration_get(
                        &format!("/sites/{}/traffic-matching-lists", encode(&sid)),
                        Some(&params),
                    )
                    .await?;
                Ok(project_page(raw, TRAFFIC_LIST_FIELDS))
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
                Ok(json!({
                    "wans": project_page(wans, WAN_FIELDS),
                    "vpnServers": project_page(servers, VPN_SERVER_FIELDS),
                    "siteToSiteTunnels": project_page(tunnels, VPN_TUNNEL_FIELDS)
                }))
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
                let raw = c.cloud_get(&format!("/ea/isp-metrics/{mt}"), q).await?;
                Ok(project_page(raw, ISP_FIELDS))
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
                let ports = dev.get("port_table").cloned().unwrap_or(json!([]));
                let overrides = dev.get("port_overrides").cloned().unwrap_or(json!([]));
                Ok(json!({
                    "device": dev.get("name"),
                    "mac": dev.get("mac"),
                    "model": dev.get("model"),
                    "port_table": project(ports, PORT_FIELDS),
                    "port_overrides": project(overrides, PORT_OVERRIDE_FIELDS)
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
                let profile_list = profiles.get("data").cloned().unwrap_or(profiles);
                let network_list = networks.get("data").cloned().unwrap_or(networks);
                Ok(json!({
                    "port_profiles": project(profile_list, PORT_PROFILE_FIELDS),
                    "networks": project(network_list, NETWORKCONF_FIELDS)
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
                        .map(|u| project(u.clone(), KNOWN_CLIENT_FIELDS))
                        .collect()
                } else {
                    list.iter()
                        .map(|u| project(u.clone(), KNOWN_CLIENT_FIELDS))
                        .collect()
                };
                Ok(json!({ "count": filtered.len(), "clients": filtered }))
            })
        },
    );
}
