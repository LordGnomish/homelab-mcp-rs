//! UniFi Network 10.2+ firewall policy bodies, version gate, and read-back checks.

use std::net::{Ipv4Addr, Ipv6Addr};

use mcp_core::args::{opt_bool, opt_bool_or, opt_i64, opt_str, opt_str_list, req_str};
use mcp_core::error::McpError;
use mcp_core::validate::{validate_id, validate_no_control_chars, validate_port_spec};
use reqwest::Method;
use serde_json::{json, Map, Value};
use urlencoding::encode;

use crate::client::UniFiClient;
use crate::tools::{validate_action_type, validate_ip_protocol, validate_ip_version};

const MIN_NETWORK_MAJOR: u32 = 10;
const MIN_NETWORK_MINOR: u32 = 2;

/// Refuse firewall writes on UniFi Network older than 10.2.
pub async fn require_supported_network_version(client: &UniFiClient) -> Result<String, McpError> {
    let info = client.integration_get("/info", None).await?;
    let version = info
        .get("applicationVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::Validation(
                "UniFi Network applicationVersion is missing; firewall writes require Network 10.2 or later"
                    .to_string(),
            )
        })?;
    if !network_version_supported(version) {
        return Err(McpError::Validation(format!(
            "UniFi Network {version} is older than 10.2; firewall policy writes require Network 10.2 or later"
        )));
    }
    Ok(version.to_string())
}

pub fn network_version_supported(version: &str) -> bool {
    let Some((major, minor, _)) = parse_network_version(version) else {
        return false;
    };
    major > MIN_NETWORK_MAJOR || (major == MIN_NETWORK_MAJOR && minor >= MIN_NETWORK_MINOR)
}

fn parse_network_version(version: &str) -> Option<(u32, u32, u32)> {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor, patch))
}

pub fn require_user_defined_origin(policy: &Value, action: &str) -> Result<(), McpError> {
    match policy
        .get("metadata")
        .and_then(|m| m.get("origin"))
        .and_then(Value::as_str)
    {
        Some("USER_DEFINED") => Ok(()),
        Some(other) => Err(McpError::Forbidden(format!(
            "Refused to {action} firewall policy whose origin is {other}; only USER_DEFINED policies can be changed"
        ))),
        None => Err(McpError::Forbidden(format!(
            "Refused to {action} firewall policy with missing origin; only USER_DEFINED policies can be changed"
        ))),
    }
}

pub fn refuse_index_if_present(args: &Value) -> Result<(), McpError> {
    if opt_i64(args, "index")?.is_some() {
        return Err(McpError::Validation(
            "index cannot be sent in the Network 10.2 firewall policy body; refuse rather than create or update a rule in a different place than asked"
                .to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CreatePolicyRequest {
    pub name: String,
    pub action_type: &'static str,
    pub source_zone_id: String,
    pub destination_zone_id: String,
    pub source_ips: Option<Vec<String>>,
    pub destination_ips: Option<Vec<String>>,
    pub source_network_ids: Option<Vec<String>>,
    pub destination_network_ids: Option<Vec<String>>,
    pub source_ports: Option<Vec<String>>,
    pub destination_ports: Option<Vec<String>>,
    pub ip_protocol: &'static str,
    pub ip_version: &'static str,
    pub allow_return_traffic: bool,
    pub enabled: bool,
    pub logging_enabled: bool,
    pub description: String,
}

pub fn parse_create_request(args: &Value) -> Result<CreatePolicyRequest, McpError> {
    refuse_index_if_present(args)?;
    let name = validate_no_control_chars(req_str(args, "name")?, "name", 128)?;
    if name.is_empty() {
        return Err(McpError::Validation("name must not be empty".to_string()));
    }
    let action_type = validate_action_type(req_str(args, "action_type")?)?;
    let source_zone_id = validate_id(req_str(args, "source_zone_id")?, "source_zone_id")?;
    let destination_zone_id =
        validate_id(req_str(args, "destination_zone_id")?, "destination_zone_id")?;
    let ip_protocol = validate_ip_protocol(opt_str(args, "ip_protocol")?.unwrap_or("ALL"))?;
    let ip_version = validate_ip_version(opt_str(args, "ip_version")?.unwrap_or("IPV4"))?;
    let allow_return_traffic_set = opt_bool(args, "allow_return_traffic")?.is_some();
    let allow_return_traffic = opt_bool_or(args, "allow_return_traffic", true)?;
    if action_type != "ALLOW" && allow_return_traffic_set {
        return Err(McpError::Validation(
            "allow_return_traffic can be sent only for ALLOW policies".to_string(),
        ));
    }
    Ok(CreatePolicyRequest {
        name,
        action_type,
        source_zone_id,
        destination_zone_id,
        source_ips: parse_ip_list(args, "source_ips", ip_version)?,
        destination_ips: parse_ip_list(args, "destination_ips", ip_version)?,
        source_network_ids: parse_id_list(args, "source_network_ids")?,
        destination_network_ids: parse_id_list(args, "destination_network_ids")?,
        source_ports: parse_port_list(args, "source_ports")?,
        destination_ports: parse_port_list(args, "destination_ports")?,
        ip_protocol,
        ip_version,
        allow_return_traffic,
        enabled: opt_bool_or(args, "enabled", true)?,
        logging_enabled: opt_bool_or(args, "logging_enabled", true)?,
        description: validate_no_control_chars(
            opt_str(args, "description")?.unwrap_or(""),
            "description",
            512,
        )?,
    })
}

pub fn build_create_body(req: &CreatePolicyRequest) -> Result<Value, McpError> {
    refuse_unsendable_combinations(req)?;
    let source = build_endpoint(
        &req.source_zone_id,
        req.source_ips.as_deref(),
        req.source_network_ids.as_deref(),
        req.source_ports.as_deref(),
    )?;
    let destination = build_endpoint(
        &req.destination_zone_id,
        req.destination_ips.as_deref(),
        req.destination_network_ids.as_deref(),
        req.destination_ports.as_deref(),
    )?;
    let mut body = json!({
        "name": req.name,
        "enabled": req.enabled,
        "loggingEnabled": req.logging_enabled,
        "action": build_action(req.action_type, req.allow_return_traffic),
        "source": source,
        "destination": destination,
        "ipProtocolScope": build_ip_protocol_scope(req.ip_version, req.ip_protocol)?,
    });
    if !req.description.is_empty() {
        body["description"] = json!(req.description);
    }
    Ok(body)
}

fn refuse_unsendable_combinations(req: &CreatePolicyRequest) -> Result<(), McpError> {
    if req.source_ips.is_some() && req.source_network_ids.is_some() {
        return Err(McpError::Validation(
            "source_ips and source_network_ids cannot both be sent; refuse rather than create a wider rule"
                .to_string(),
        ));
    }
    if req.destination_ips.is_some() && req.destination_network_ids.is_some() {
        return Err(McpError::Validation(
            "destination_ips and destination_network_ids cannot both be sent; refuse rather than create a wider rule"
                .to_string(),
        ));
    }
    if req.ip_protocol == "ICMP" && (req.source_ports.is_some() || req.destination_ports.is_some())
    {
        return Err(McpError::Validation(
            "port restrictions cannot be sent with ICMP; refuse rather than create a wider rule"
                .to_string(),
        ));
    }
    if req.ip_protocol == "ICMP" && req.ip_version == "IPV4_AND_IPV6" {
        return Err(McpError::Validation(
            "ICMP cannot be sent for IPV4_AND_IPV6 in the Network 10.2 schema; refuse rather than create a wider rule"
                .to_string(),
        ));
    }
    Ok(())
}

fn build_action(action_type: &str, allow_return_traffic: bool) -> Value {
    if action_type == "ALLOW" {
        json!({ "type": "ALLOW", "allowReturnTraffic": allow_return_traffic })
    } else {
        json!({ "type": action_type })
    }
}

fn build_ip_protocol_scope(ip_version: &str, ip_protocol: &str) -> Result<Value, McpError> {
    let mut scope = json!({ "ipVersion": ip_version });
    if ip_protocol == "ALL" {
        return Ok(scope);
    }
    let filter = match ip_protocol {
        "TCP" => named_protocol("tcp"),
        "UDP" => named_protocol("udp"),
        "TCP_UDP" => json!({
            "type": "PRESET",
            "preset": { "name": "TCP_UDP" }
        }),
        "ICMP" => {
            let name = if ip_version == "IPV6" {
                "icmpv6"
            } else {
                "icmp"
            };
            named_protocol(name)
        }
        other => {
            return Err(McpError::Validation(format!(
                "ip_protocol {other} cannot be sent in the Network 10.2 schema"
            )));
        }
    };
    scope["protocolFilter"] = filter;
    Ok(scope)
}

fn named_protocol(name: &str) -> Value {
    json!({
        "type": "NAMED_PROTOCOL",
        "matchOpposite": false,
        "protocol": { "name": name }
    })
}

fn build_endpoint(
    zone_id: &str,
    ips: Option<&[String]>,
    network_ids: Option<&[String]>,
    ports: Option<&[String]>,
) -> Result<Value, McpError> {
    let mut endpoint = json!({ "zoneId": zone_id });
    let port_filter = match ports {
        Some(list) => Some(build_port_filter(list)?),
        None => None,
    };
    let traffic = if let Some(list) = ips {
        let mut filter = json!({
            "type": "IP_ADDRESS",
            "ipAddressFilter": {
                "type": "IP_ADDRESSES",
                "matchOpposite": false,
                "items": ip_match_items(list)?
            }
        });
        if let Some(pf) = port_filter {
            filter["portFilter"] = pf;
        }
        Some(filter)
    } else if let Some(list) = network_ids {
        let mut filter = json!({
            "type": "NETWORK",
            "networkFilter": {
                "matchOpposite": false,
                "networkIds": list
            }
        });
        if let Some(pf) = port_filter {
            filter["portFilter"] = pf;
        }
        Some(filter)
    } else {
        port_filter.map(|pf| {
            json!({
                "type": "PORT",
                "portFilter": pf
            })
        })
    };
    if let Some(filter) = traffic {
        endpoint["trafficFilter"] = filter;
    }
    Ok(endpoint)
}

fn ip_match_items(list: &[String]) -> Result<Vec<Value>, McpError> {
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        if entry.contains('/') {
            items.push(json!({ "type": "SUBNET", "value": entry }));
        } else {
            items.push(json!({ "type": "IP_ADDRESS", "value": entry }));
        }
    }
    Ok(items)
}

fn build_port_filter(list: &[String]) -> Result<Value, McpError> {
    let mut items = Vec::with_capacity(list.len());
    for spec in list {
        if let Some((start, stop)) = spec.split_once('-') {
            let start: u16 = start
                .parse()
                .map_err(|_| McpError::Validation("Invalid port range start".to_string()))?;
            let stop: u16 = stop
                .parse()
                .map_err(|_| McpError::Validation("Invalid port range end".to_string()))?;
            items.push(json!({
                "type": "PORT_NUMBER_RANGE",
                "start": start,
                "stop": stop
            }));
        } else {
            let value: u16 = spec
                .parse()
                .map_err(|_| McpError::Validation("Invalid port number".to_string()))?;
            items.push(json!({ "type": "PORT_NUMBER", "value": value }));
        }
    }
    Ok(json!({
        "type": "PORTS",
        "matchOpposite": false,
        "items": items
    }))
}

fn parse_ip_list(
    args: &Value,
    key: &str,
    ip_version: &str,
) -> Result<Option<Vec<String>>, McpError> {
    let Some(list) = opt_str_list(args, key)? else {
        return Ok(None);
    };
    if list.is_empty() {
        return Err(McpError::Validation(format!(
            "{key} was given as an empty list; refuse rather than create a wider rule"
        )));
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(validate_ip_or_cidr(&item, key, ip_version)?);
    }
    Ok(Some(out))
}

fn parse_id_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, McpError> {
    let Some(list) = opt_str_list(args, key)? else {
        return Ok(None);
    };
    if list.is_empty() {
        return Err(McpError::Validation(format!(
            "{key} was given as an empty list; refuse rather than create a wider rule"
        )));
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(validate_id(&item, key)?);
    }
    Ok(Some(out))
}

fn parse_port_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, McpError> {
    let Some(list) = opt_str_list(args, key)? else {
        return Ok(None);
    };
    if list.is_empty() {
        return Err(McpError::Validation(format!(
            "{key} was given as an empty list; refuse rather than create a wider rule"
        )));
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(validate_port_spec(&item)?);
    }
    Ok(Some(out))
}

fn validate_ip_or_cidr(value: &str, field: &str, ip_version: &str) -> Result<String, McpError> {
    let trimmed = value.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let prefix: u8 = prefix_part.parse().map_err(|_| {
            McpError::Validation(format!("Invalid CIDR prefix in {field}: {trimmed}"))
        })?;
        if ip_part.parse::<Ipv4Addr>().is_ok() {
            if ip_version == "IPV6" {
                return Err(McpError::Validation(format!(
                    "{field} must be IPv6 when ip_version is IPV6"
                )));
            }
            if prefix > 32 {
                return Err(McpError::Validation(format!(
                    "CIDR prefix out of range (0..=32) in {field}"
                )));
            }
            let ip: Ipv4Addr = ip_part.parse().map_err(|_| {
                McpError::Validation(format!("Invalid IP CIDR in {field}: {trimmed}"))
            })?;
            return Ok(format!("{ip}/{prefix}"));
        }
        if ip_part.parse::<Ipv6Addr>().is_ok() {
            if ip_version == "IPV4" {
                return Err(McpError::Validation(format!(
                    "{field} must be IPv4 when ip_version is IPV4"
                )));
            }
            if prefix > 128 {
                return Err(McpError::Validation(format!(
                    "CIDR prefix out of range (0..=128) in {field}"
                )));
            }
            let ip: Ipv6Addr = ip_part.parse().map_err(|_| {
                McpError::Validation(format!("Invalid IP CIDR in {field}: {trimmed}"))
            })?;
            return Ok(format!("{ip}/{prefix}"));
        }
        return Err(McpError::Validation(format!(
            "Invalid IP CIDR in {field}: {trimmed}"
        )));
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        if ip_version == "IPV6" {
            return Err(McpError::Validation(format!(
                "{field} must be IPv6 when ip_version is IPV6"
            )));
        }
        return Ok(ip.to_string());
    }
    if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
        if ip_version == "IPV4" {
            return Err(McpError::Validation(format!(
                "{field} must be IPv4 when ip_version is IPV4"
            )));
        }
        return Ok(ip.to_string());
    }
    Err(McpError::Validation(format!(
        "Invalid IP address in {field}"
    )))
}

/// Build a PUT body from a GET policy, keeping only writable published fields.
pub fn policy_to_write_body(current: &Value) -> Result<Value, McpError> {
    let mut body = Map::new();
    for key in [
        "name",
        "enabled",
        "loggingEnabled",
        "action",
        "source",
        "destination",
        "ipProtocolScope",
    ] {
        let Some(value) = current.get(key) else {
            return Err(McpError::Validation(format!(
                "current firewall policy is missing {key}; refuse rather than write a wider rule"
            )));
        };
        body.insert(key.to_string(), value.clone());
    }
    for key in [
        "description",
        "connectionStateFilter",
        "ipsecFilter",
        "schedule",
    ] {
        if let Some(value) = current.get(key) {
            if !value.is_null() {
                body.insert(key.to_string(), value.clone());
            }
        }
    }
    Ok(Value::Object(body))
}

pub fn apply_update_fields(body: &mut Value, args: &Value) -> Result<(), McpError> {
    refuse_index_if_present(args)?;
    if let Some(en) = opt_bool(args, "enabled")? {
        body["enabled"] = json!(en);
    }
    if let Some(n) = opt_str(args, "name")? {
        let name = validate_no_control_chars(n, "name", 128)?;
        if name.is_empty() {
            return Err(McpError::Validation("name must not be empty".to_string()));
        }
        body["name"] = json!(name);
    }
    if let Some(d) = opt_str(args, "description")? {
        body["description"] = json!(validate_no_control_chars(d, "description", 512)?);
    }
    if let Some(log_en) = opt_bool(args, "logging_enabled")? {
        body["loggingEnabled"] = json!(log_en);
    }
    if let Some(at) = opt_str(args, "action_type")? {
        let action_type = validate_action_type(at)?;
        let allow = body
            .get("action")
            .and_then(|a| a.get("allowReturnTraffic"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        body["action"] = build_action(action_type, allow);
    }
    if let Some(ret) = opt_bool(args, "allow_return_traffic")? {
        let action_type = body
            .get("action")
            .and_then(|a| a.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if action_type != "ALLOW" {
            return Err(McpError::Validation(
                "allow_return_traffic can be sent only for ALLOW policies".to_string(),
            ));
        }
        body["action"]["allowReturnTraffic"] = json!(ret);
    }
    Ok(())
}

pub fn compare_policy_to_request(expected: &Value, actual: &Value) -> Result<(), McpError> {
    let mut diffs = Vec::new();
    for key in [
        "name",
        "enabled",
        "loggingEnabled",
        "description",
        "action",
        "source",
        "destination",
        "ipProtocolScope",
        "connectionStateFilter",
        "ipsecFilter",
        "schedule",
    ] {
        match (expected.get(key), actual.get(key)) {
            (None, _) => {}
            (Some(exp), Some(act)) if values_match(exp, act) => {}
            (Some(exp), Some(act)) => diffs.push(format!("{key}: sent {exp}, stored {act}")),
            (Some(exp), None) => diffs.push(format!("{key}: sent {exp}, stored missing")),
        }
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(McpError::Upstream {
            status: 502,
            message: format!(
                "UniFi stored a firewall policy that differs from the request: {}",
                diffs.join("; ")
            ),
        })
    }
}

fn values_match(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Object(exp), Value::Object(act)) => exp.iter().all(|(k, v)| {
            act.get(k)
                .map(|av| values_match(v, av))
                .unwrap_or(v.is_null())
        }),
        (Value::Array(exp), Value::Array(act)) => {
            exp.len() == act.len() && exp.iter().zip(act.iter()).all(|(e, a)| values_match(e, a))
        }
        _ => expected == actual,
    }
}

pub fn ipv4_only_block_note(policy: &Value) -> Option<&'static str> {
    let action = policy
        .pointer("/action/type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let version = policy
        .pointer("/ipProtocolScope/ipVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    if action == "BLOCK" && version == "IPV4" {
        Some("This BLOCK rule covers IPv4 only.")
    } else {
        None
    }
}

pub fn with_block_note(mut policy: Value) -> Value {
    if let Some(note) = ipv4_only_block_note(&policy) {
        if let Some(obj) = policy.as_object_mut() {
            obj.insert("coverageNote".to_string(), json!(note));
        }
    }
    policy
}

pub fn policy_path(site_id: &str, policy_id: Option<&str>) -> String {
    match policy_id {
        Some(pid) => format!(
            "/proxy/network/integration/v1/sites/{}/firewall/policies/{}",
            encode(site_id),
            encode(pid)
        ),
        None => format!(
            "/proxy/network/integration/v1/sites/{}/firewall/policies",
            encode(site_id)
        ),
    }
}

pub async fn read_policy(
    client: &UniFiClient,
    site_id: &str,
    policy_id: &str,
) -> Result<Value, McpError> {
    client
        .local_request(
            Method::GET,
            &policy_path(site_id, Some(policy_id)),
            None,
            None,
        )
        .await
}

pub fn created_policy_id(created: &Value) -> Result<String, McpError> {
    created
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| McpError::Upstream {
            status: 502,
            message: "UniFi create response did not include a policy id".to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_gate_accepts_10_2_and_later() {
        assert!(!network_version_supported("10.1.99"));
        assert!(!network_version_supported("9.5.0"));
        assert!(!network_version_supported(""));
        assert!(network_version_supported("10.2.0"));
        assert!(network_version_supported("10.2.105"));
        assert!(network_version_supported("11.1.65"));
    }

    #[test]
    fn create_body_sends_network_ids_and_source_ports_in_published_place() {
        let req = parse_create_request(&json!({
            "name": "Allow lab net",
            "action_type": "ALLOW",
            "source_zone_id": "zone-a",
            "destination_zone_id": "zone-b",
            "source_network_ids": ["net-1"],
            "destination_network_ids": ["net-2"],
            "source_ports": ["443"],
            "destination_ports": ["80-81"],
            "ip_protocol": "TCP",
            "ip_version": "IPV4"
        }))
        .unwrap();
        let body = build_create_body(&req).unwrap();
        assert_eq!(body["source"]["trafficFilter"]["type"], "NETWORK");
        assert_eq!(
            body["source"]["trafficFilter"]["networkFilter"]["networkIds"][0],
            "net-1"
        );
        assert_eq!(
            body["source"]["trafficFilter"]["networkFilter"]["matchOpposite"],
            false
        );
        assert_eq!(
            body["source"]["trafficFilter"]["portFilter"]["items"][0]["type"],
            "PORT_NUMBER"
        );
        assert_eq!(
            body["destination"]["trafficFilter"]["networkFilter"]["networkIds"][0],
            "net-2"
        );
        assert_eq!(
            body["destination"]["trafficFilter"]["portFilter"]["items"][0]["type"],
            "PORT_NUMBER_RANGE"
        );
        assert_eq!(
            body["ipProtocolScope"]["protocolFilter"]["protocol"]["name"],
            "tcp"
        );
        assert!(body.get("index").is_none());
        assert!(body.get("id").is_none());
        assert!(body.get("metadata").is_none());
    }

    #[test]
    fn refuses_ip_and_network_together() {
        let req = parse_create_request(&json!({
            "name": "Too wide",
            "action_type": "ALLOW",
            "source_zone_id": "zone-a",
            "destination_zone_id": "zone-b",
            "source_ips": ["192.0.2.10"],
            "source_network_ids": ["net-1"]
        }))
        .unwrap();
        assert!(build_create_body(&req).is_err());
    }
}
