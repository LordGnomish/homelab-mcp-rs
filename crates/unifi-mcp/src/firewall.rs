//! Firewall policies of UniFi Network 10.2 and later.
//!
//! The policy that is read back decides, not the answer to the write. A new policy is stored switched
//! off, compared, and only then switched on, so a policy that differs from the request does not stay active.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use mcp_core::args::{opt_bool, opt_bool_or, opt_i64, opt_str, opt_str_list, req_str};
use mcp_core::audit::only_length;
use mcp_core::error::McpError;
use mcp_core::validate::{validate_id, validate_no_control_chars, validate_port_spec};
use reqwest::Method;
use serde_json::{json, Map, Value};
use urlencoding::encode;

use crate::client::UniFiClient;
use crate::tools::{validate_action_type, validate_ip_protocol, validate_ip_version};

const MIN_NETWORK_MAJOR: u32 = 10;
const MIN_NETWORK_MINOR: u32 = 2;
/// The gateway sets these itself. They are never sent and never compared.
const SET_BY_GATEWAY: [&str; 3] = ["id", "index", "metadata"];
/// Published maximum of the list endpoint.
const PAGE: usize = 200;

/// Refuse firewall writes on UniFi Network older than 10.2.
pub async fn require_supported_network_version(client: &UniFiClient) -> Result<(), McpError> {
    let info = client.integration_get("/info", None).await?;
    let version = info
        .get("applicationVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if parse_network_version(version).is_none() {
        return Err(McpError::Validation(format!(
            "The UniFi Network version could not be read ({version:?}); firewall writes require Network 10.2 or later"
        )));
    }
    if !network_version_supported(version) {
        return Err(McpError::Validation(format!(
            "UniFi Network {version} is older than 10.2; firewall writes require Network 10.2 or later"
        )));
    }
    Ok(())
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
    let source_zone_id = validate_uuid(req_str(args, "source_zone_id")?, "source_zone_id")?;
    let destination_zone_id =
        validate_uuid(req_str(args, "destination_zone_id")?, "destination_zone_id")?;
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
        source_ips: parse_list(args, "source_ips", |v| {
            validate_ip_or_cidr(v, "source_ips", ip_version)
        })?,
        destination_ips: parse_list(args, "destination_ips", |v| {
            validate_ip_or_cidr(v, "destination_ips", ip_version)
        })?,
        source_network_ids: parse_list(args, "source_network_ids", |v| {
            validate_uuid(v, "source_network_ids")
        })?,
        destination_network_ids: parse_list(args, "destination_network_ids", |v| {
            validate_uuid(v, "destination_network_ids")
        })?,
        source_ports: parse_list(args, "source_ports", validate_port_spec)?,
        destination_ports: parse_list(args, "destination_ports", validate_port_spec)?,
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
    if ip_versions(&body) == (false, false) {
        return Err(McpError::Validation(
            "source, destination and ip_version have no IP version in common; this policy could never match"
                .to_string(),
        ));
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
    if (req.source_ports.is_some() || req.destination_ports.is_some())
        && !matches!(req.ip_protocol, "TCP" | "UDP" | "TCP_UDP")
    {
        return Err(McpError::Validation(
            "ports need ip_protocol TCP, UDP or TCP_UDP".to_string(),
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
        "TCP" | "UDP" => named_protocol(ip_protocol),
        "TCP_UDP" => json!({
            "type": "PRESET",
            "preset": { "name": "TCP_UDP" }
        }),
        "ICMP" if ip_version == "IPV6" => named_protocol("ICMPV6"),
        "ICMP" => named_protocol("ICMP"),
        other => {
            return Err(McpError::Validation(format!(
                "ip_protocol {other} cannot be sent in the Network 10.2 schema"
            )));
        }
    };
    scope["protocolFilter"] = filter;
    Ok(scope)
}

/// The names are the keys of the published mapping, in upper case. The enum next to it in the same
/// file has them in lower case, but gateways refuse that and answer in upper case.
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

/// A list that was given has at least one entry. The published format wants every entry once.
fn parse_list(
    args: &Value,
    key: &str,
    check: impl Fn(&str) -> Result<String, McpError>,
) -> Result<Option<Vec<String>>, McpError> {
    let Some(list) = opt_str_list(args, key)? else {
        return Ok(None);
    };
    if list.is_empty() {
        return Err(McpError::Validation(format!(
            "{key} was given as an empty list; refuse rather than create a wider rule"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for item in &list {
        let item = check(item)?;
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Ok(Some(out))
}

fn validate_uuid(value: &str, field: &str) -> Result<String, McpError> {
    let id = value.trim().to_ascii_lowercase();
    let well_formed = id.len() == 36
        && id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if !well_formed {
        return Err(McpError::Validation(format!(
            "{field} must be an id from the gateway (a UUID)"
        )));
    }
    Ok(id)
}

/// The network of `ip`/`prefix`, or nothing if the prefix is too long for this kind of address.
fn network(ip: IpAddr, prefix: u32) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            Some(IpAddr::from((u32::from(ip) & mask).to_be_bytes()))
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            Some(IpAddr::from((u128::from(ip) & mask).to_be_bytes()))
        }
        _ => None,
    }
}

fn validate_ip_or_cidr(value: &str, field: &str, ip_version: &str) -> Result<String, McpError> {
    let bad = |why: String| Err(McpError::Validation(format!("{field}: {why}")));
    let text = value.trim();
    let (ip, prefix) = match text.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (text, None),
    };
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return bad(format!("{text} is not an IP address or a network"));
    };
    if matches!(ip, IpAddr::V6(six) if six.to_ipv4_mapped().is_some()) {
        return bad(format!("{text} is an IPv4 address, write it as one"));
    }
    if (ip.is_ipv4() && ip_version == "IPV6") || (ip.is_ipv6() && ip_version == "IPV4") {
        return bad(format!("{text} does not fit ip_version {ip_version}"));
    }
    let Some(prefix) = prefix else {
        return Ok(ip.to_string());
    };
    let Some((prefix, net)) = prefix
        .parse::<u32>()
        .ok()
        .and_then(|p| Some((p, network(ip, p)?)))
    else {
        return bad(format!("{text} has no valid prefix length"));
    };
    if net != ip {
        return bad(format!(
            "{text} can mean the address {ip} or the network {net}/{prefix}; send one of the two"
        ));
    }
    Ok(format!("{ip}/{prefix}"))
}

/// The body that writes a stored policy back unchanged. A PUT replaces the whole policy, so fields
/// that this code does not know stay in. A newer gateway may use them to restrict the policy.
pub fn writable(stored: &Value) -> Result<Value, McpError> {
    let mut body = stored.as_object().cloned().unwrap_or_default();
    body.retain(|key, value| !SET_BY_GATEWAY.contains(&key.as_str()) && !value.is_null());
    for key in [
        "name",
        "enabled",
        "loggingEnabled",
        "action",
        "source",
        "destination",
        "ipProtocolScope",
    ] {
        if !body.contains_key(key) {
            return Err(McpError::Validation(format!(
                "current firewall policy is missing {key}; refuse rather than write a wider rule"
            )));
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
    let now = body.pointer("/action/type").cloned();
    if let Some(at) = opt_str(args, "action_type")?.filter(|at| now != Some(json!(at))) {
        let action_type = validate_action_type(at)?;
        let allow = body
            .pointer("/action/allowReturnTraffic")
            .and_then(Value::as_bool)
            .or(opt_bool(args, "allow_return_traffic")?);
        if action_type == "ALLOW" && allow.is_none() {
            return Err(McpError::Validation(
                "allow_return_traffic is required when a policy becomes ALLOW".to_string(),
            ));
        }
        body["action"] = build_action(action_type, allow.unwrap_or(false));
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

/// Every field that is not the same in both policies. Fields that only the stored one has count too:
/// a BLOCK policy that the gateway limits to one address does not block what was asked.
pub fn differences(sent: &Value, stored: &Value) -> Vec<String> {
    let (a, b) = (comparable(sent), comparable(stored));
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let show = |policy: &Value, key: &str| {
        policy
            .get(key)
            .map_or("nothing".to_string(), Value::to_string)
    };
    keys.into_iter()
        .filter(|key| a.get(*key) != b.get(*key))
        .map(|key| {
            format!(
                "{key}: sent {}, stored {}",
                show(sent, key),
                show(stored, key)
            )
        })
        .collect()
}

/// The policy in one spelling, so that only real differences are left.
fn comparable(policy: &Value) -> Map<String, Value> {
    let mut fields = match one_spelling("", policy) {
        Value::Object(fields) => fields,
        _ => Map::new(),
    };
    fields.retain(|key, _| !SET_BY_GATEWAY.contains(&key.as_str()));
    // The published format names these two values as the same as a missing field.
    for (key, unset) in [
        ("description", json!("")),
        ("reportFlowEnabled", json!(true)),
    ] {
        if fields.get(key) == Some(&unset) {
            fields.remove(key);
        }
    }
    fields
}

/// No nulls. Lists sorted and without duplicates. Addresses, ports and ids by value. Protocol names
/// in upper case.
fn one_spelling(key: &str, value: &Value) -> Value {
    match value {
        Value::Object(fields) => {
            let mut out: Map<String, Value> = fields
                .iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.clone(), one_spelling(k, v)))
                .collect();
            if let ("protocol" | "preset", Some(Value::String(name))) = (key, out.get_mut("name")) {
                *name = name.to_ascii_uppercase();
            }
            let kind = out.get("type").and_then(Value::as_str).unwrap_or("");
            // Only these two fields. Anything next to them has to stay visible in the comparison.
            match (kind, out.get("value"), out.len()) {
                ("IP_ADDRESS" | "SUBNET", Some(Value::String(text)), 2) => {
                    if let Some(net) = as_network(text) {
                        return json!({ "type": "SUBNET", "value": net });
                    }
                }
                ("PORT_NUMBER", Some(port), 2) => {
                    return json!({ "type": "PORT_NUMBER_RANGE", "start": port, "stop": port });
                }
                _ => {}
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            let mut out: Vec<Value> = items.iter().map(|v| one_spelling(key, v)).collect();
            out.sort_by_key(Value::to_string);
            out.dedup();
            Value::Array(out)
        }
        Value::String(id) if key == "zoneId" || key == "networkIds" => {
            json!(id.to_ascii_lowercase())
        }
        other => other.clone(),
    }
}

/// `192.0.2.10` and `192.0.2.10/32` are the same network.
fn as_network(text: &str) -> Option<String> {
    let (ip, prefix) = match text.split_once('/') {
        Some((ip, prefix)) => (ip.parse::<IpAddr>().ok()?, prefix.parse().ok()?),
        None => {
            let ip = text.parse::<IpAddr>().ok()?;
            (ip, if ip.is_ipv4() { 32 } else { 128 })
        }
    };
    Some(format!("{}/{prefix}", network(ip, prefix)?))
}

/// (IPv4, IPv6): what the policy can match, from `ipVersion` and the addresses on both sides.
fn ip_versions(policy: &Value) -> (bool, bool) {
    let version = policy
        .pointer("/ipProtocolScope/ipVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (mut v4, mut v6) = (version != "IPV6", version != "IPV4");
    for side in ["source", "destination"] {
        let filter = policy.pointer(&format!("/{side}/trafficFilter/ipAddressFilter"));
        let Some(filter) = filter.filter(|f| f.get("matchOpposite") != Some(&json!(true))) else {
            continue;
        };
        let Some(items) = filter.get("items").and_then(Value::as_array) else {
            continue; // a list that is kept somewhere else on the gateway
        };
        let texts: Vec<&str> = items
            .iter()
            .filter_map(|i| i.get("value").or(i.get("start"))?.as_str())
            .collect();
        v4 &= texts.iter().any(|t| !t.contains(':'));
        v6 &= texts.iter().any(|t| t.contains(':'));
    }
    (v4, v6)
}

/// What the owner should know about a policy that is stored as asked.
fn notes(policy: &Value, same_zones: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    let action = policy.pointer("/action/type").and_then(Value::as_str);
    let covered = match ip_versions(policy) {
        (true, false) => Some("IPv4"),
        (false, true) => Some("IPv6"),
        _ => None,
    };
    if let Some(action @ ("BLOCK" | "REJECT")) = action {
        if let Some(version) = covered {
            out.push(format!("This {action} policy covers {version} only."));
        }
        if policy
            .get("connectionStateFilter")
            .is_none_or(Value::is_null)
        {
            out.push(format!(
                "This {action} policy covers every connection state, so it can also stop replies to connections that the other side opened."
            ));
        }
    }
    let index = policy.get("index").and_then(Value::as_i64);
    let earlier: Vec<String> = same_zones
        .iter()
        .filter(|p| p.get("enabled") == Some(&json!(true)))
        .filter(|p| p.get("index").and_then(Value::as_i64) < index && index.is_some())
        .map(|p| format!("{} {}", show_action(p), show_name(p)))
        .collect();
    if !earlier.is_empty() {
        out.push(format!(
            "{} enabled policies for these zones have a lower index and are checked first: {}.",
            earlier.len(),
            earlier
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

fn show_action(policy: &Value) -> &str {
    policy
        .pointer("/action/type")
        .and_then(Value::as_str)
        .unwrap_or("?")
}

fn show_name(policy: &Value) -> String {
    policy.get("name").map_or("?".to_string(), Value::to_string)
}

fn with_notes(mut policy: Value, notes: Vec<String>) -> Value {
    if !notes.is_empty() {
        policy["notes"] = json!(notes);
    }
    policy
}

fn policy_path(site_id: &str, policy_id: Option<&str>) -> String {
    let base = format!(
        "/proxy/network/integration/v1/sites/{}/firewall/policies",
        encode(site_id)
    );
    match policy_id {
        Some(id) => format!("{base}/{}", encode(id)),
        None => base,
    }
}

/// The policy as it is stored. An empty, cut or foreign answer is an error, not a policy.
async fn read_policy(client: &UniFiClient, site: &str, id: &str) -> Result<Value, McpError> {
    let policy = client
        .local_request(Method::GET, &policy_path(site, Some(id)), None, None)
        .await?;
    let found = policy.get("id").and_then(Value::as_str).unwrap_or("");
    if found.eq_ignore_ascii_case(id) && policy.get("enabled").is_some_and(Value::is_boolean) {
        return Ok(policy);
    }
    Err(upstream("the answer is not this policy".to_string()))
}

/// The policies that `wanted` picks, from every page of the list.
pub async fn all_policies(
    client: &UniFiClient,
    site: &str,
    wanted: impl Fn(&Value) -> bool,
) -> Result<Vec<Value>, McpError> {
    let mut found = Vec::new();
    let mut ids = BTreeSet::new();
    let mut expected = None;
    let mut offset = 0;
    loop {
        let query = [
            ("offset".to_string(), offset.to_string()),
            ("limit".to_string(), PAGE.to_string()),
        ];
        let page = client
            .local_request(Method::GET, &policy_path(site, None), Some(&query), None)
            .await?;
        let (Some(rows), Some(total)) = (
            page.get("data").and_then(Value::as_array),
            page.get("totalCount").and_then(Value::as_u64),
        ) else {
            return Err(upstream("the list of policies is incomplete".to_string()));
        };
        found.extend(rows.iter().filter(|p| wanted(p)).cloned());
        offset += rows.len();
        ids.extend(rows.iter().map(|p| p["id"].to_string()));
        let done = offset as u64 >= total;
        // A page that is empty too early, comes twice or belongs to another state can hide a policy.
        if (rows.is_empty() && !done)
            || ids.len() != offset
            || *expected.get_or_insert(total) != total
        {
            return Err(upstream("the list of policies changed while it was read, or it is incomplete. Nothing was sent, try again".to_string()));
        }
        if done {
            return Ok(found);
        }
    }
}

async fn policies_for_zones(
    client: &UniFiClient,
    site: &str,
    body: &Value,
) -> Result<Vec<Value>, McpError> {
    let zones = |p: &Value| {
        ["source", "destination"].map(|side| {
            let id = p
                .pointer(&format!("/{side}/zoneId"))
                .and_then(Value::as_str);
            id.unwrap_or("").to_ascii_lowercase()
        })
    };
    let wanted = zones(body);
    all_policies(client, site, |p| zones(p) == wanted).await
}

fn same_name<'a>(policies: &'a [Value], body: &Value) -> Option<(&'a str, &'a Value)> {
    let twin = policies
        .iter()
        .find(|p| p.get("name") == body.get("name"))?;
    Some((twin.get("id")?.as_str()?, twin))
}

/// After a write this means that nobody knows what the gateway has made of it.
pub(crate) fn upstream(message: String) -> McpError {
    McpError::Upstream {
        status: 502,
        message,
    }
}

/// What is stored was read back, so the message says what is there.
pub(crate) fn known(message: String) -> McpError {
    McpError::Upstream {
        status: 200,
        message,
    }
}

/// What is stored was read back and shows no effect. Whether that is final depends on the write.
pub(crate) fn without_effect(write: &Result<Value, McpError>, message: String) -> McpError {
    match write {
        Ok(_) => upstream(message),
        Err(McpError::Upstream { status, .. }) => McpError::Upstream {
            status: *status,
            message,
        },
        Err(_) => known(message),
    }
}

/// The error of a write, or what to say if the gateway called it a success.
pub(crate) fn answer_of(write: &Result<Value, McpError>) -> String {
    match write {
        Ok(answer) => match answer.get("message").and_then(Value::as_str) {
            Some(error) => format!("the gateway answered with an error: {error}"),
            None => "the gateway answered without an error".to_string(),
        },
        Err(e) => e.to_string(),
    }
}

/// Why a write shows no effect. Only a clear refusal is final, after anything else it can still come.
pub(crate) fn no_effect(write: &Result<Value, McpError>) -> String {
    let said = answer_of(write);
    match write {
        Err(e) if e.is_final() => said,
        _ => format!("{said}. It can still arrive, so look again before you repeat the call"),
    }
}

fn check_stored(sent: &Value, stored: &Value, id: &str) -> Result<(), McpError> {
    let differs = differences(sent, stored);
    if differs.is_empty() {
        return Ok(());
    }
    let state = if stored.get("enabled") == Some(&json!(false)) {
        "It is switched off and has no effect."
    } else {
        "It is active."
    };
    Err(known(format!(
        "policy {id} is stored, but differs from the request: {}. {state} Do not repeat the call. Change this policy or delete it instead.",
        differs.join("; ")
    )))
}

pub(crate) fn reason(args: &Value) -> Result<String, McpError> {
    validate_no_control_chars(opt_str(args, "reason")?.unwrap_or(""), "reason", 256)
}

pub async fn create(client: Arc<UniFiClient>, args: Value) -> Result<Value, McpError> {
    let request = parse_create_request(&args)?;
    let wanted = build_create_body(&request)?;
    let reason = reason(&args)?;
    require_supported_network_version(&client).await?;
    let site = client.resolve_site_id(opt_str(&args, "site_id")?).await?;
    let same_zones = policies_for_zones(&client, &site, &wanted).await?;
    if let Some((id, twin)) = same_name(&same_zones, &wanted) {
        let differs = differences(&wanted, twin);
        let state = if differs.is_empty() {
            "is as asked. Nothing was sent.".to_string()
        } else {
            format!(
                "differs from this request: {}. Change or delete it, or choose another name.",
                differs.join("; ")
            )
        };
        return Err(McpError::Validation(format!(
            "policy {id} already has this name for these zones and {state}"
        )));
    }
    let mut id = None;
    let change = json!({
        "site_id": site,
        "old": Value::Null,
        "new": wanted,
        "reason": reason,
    });
    let ticket = client
        .audit()
        .intent("create_firewall_policy", &request.name, "create", change)
        .await?;
    let res = store_then_enable(&client, &site, &wanted, &mut id).await;
    ticket.done(&res, json!({ "policy_id": id })).await;
    res.map(|stored| {
        let notes = notes(&stored, &same_zones);
        with_notes(stored, notes)
    })
}

/// Stores the policy switched off, compares it, and only then switches it on.
async fn store_then_enable(
    client: &UniFiClient,
    site: &str,
    wanted: &Value,
    policy_id: &mut Option<String>,
) -> Result<Value, McpError> {
    let mut off = wanted.clone();
    off["enabled"] = json!(false);
    let write = client
        .local_request(Method::POST, &policy_path(site, None), None, Some(&off))
        .await;
    let answered = write.as_ref().ok().and_then(|p| p.get("id")?.as_str());
    let id = match answered {
        Some(id) => id.to_string(),
        // Without an id the policy may still be there, so look before saying anything.
        None => {
            let found = policies_for_zones(client, site, wanted).await.map_err(|e| {
                upstream(format!(
                    "not certain whether the policy is stored ({}), and the list could not be read ({e}). If it is there, it is switched off. Look with list_firewall_policies before you repeat the call.",
                    answer_of(&write)
                ))
            })?;
            same_name(&found, wanted)
                .map(|(id, _)| id.to_string())
                .ok_or_else(|| {
                    let so_far = format!("nothing was stored so far: {}", no_effect(&write));
                    without_effect(&write, so_far)
                })?
        }
    };
    *policy_id = Some(id.clone());
    let unread = |state: &str, e: McpError| {
        upstream(format!(
            "policy {id} is stored, but could not be read back ({e}). {state} Read it with get_firewall_policy, do not repeat the call."
        ))
    };
    let stored = read_policy(client, site, &id)
        .await
        .map_err(|e| unread("It was sent switched off.", e))?;
    check_stored(&off, &stored, &id)?;
    if wanted["enabled"] == json!(false) {
        return Ok(stored);
    }
    let write = client
        .local_request(
            Method::PUT,
            &policy_path(site, Some(&id)),
            None,
            Some(wanted),
        )
        .await;
    let stored = read_policy(client, site, &id)
        .await
        .map_err(|e| unread("It may be active already.", e))?;
    if differences(&off, &stored).is_empty() {
        let so_far = format!(
            "policy {id} is stored as asked, but still switched off: {}. If it stays off, switch it on with update_firewall_policy.",
            no_effect(&write)
        );
        return Err(without_effect(&write, so_far));
    }
    let differs = differences(wanted, &stored);
    if differs.is_empty() {
        return Ok(stored);
    }
    // Switched off it was as asked, so back to that.
    let _ = client
        .local_request(Method::PUT, &policy_path(site, Some(&id)), None, Some(&off))
        .await;
    let said = |state: &str| {
        format!(
            "policy {id} differed from the request as soon as it was switched on: {}. {state} Do not repeat the call. Change this policy or delete it instead.",
            differs.join("; ")
        )
    };
    Err(match read_policy(client, site, &id).await {
        Ok(now) if now["enabled"] == json!(false) => known(said("It was switched off again.")),
        _ => upstream(said(
            "It could not be switched off again and may be active.",
        )),
    })
}

/// Reads the policy that is about to change, and refuses what this tool must not touch.
async fn guarded(
    client: &UniFiClient,
    args: &Value,
    site: &str,
    id: &str,
    action: &str,
) -> Result<Value, McpError> {
    let current = read_policy(client, site, id).await?;
    let name = current.get("name").and_then(Value::as_str).unwrap_or("");
    let refused = match require_user_defined_origin(&current, action) {
        Err(e) => Some(e),
        Ok(())
            if client.is_protected_policy_name(name)
                && !opt_bool_or(args, "confirm_protected", false)? =>
        {
            Some(McpError::Forbidden(format!(
                "Protected core policy '{name}' requires confirm_protected=true"
            )))
        }
        Ok(()) => None,
    };
    let Some(refused) = refused else {
        return Ok(current);
    };
    client.audit().log(
        &format!("{action}_firewall_policy"),
        id,
        action,
        "blocked",
        &json!({ "site_id": site, "policy_name": name, "error": refused.to_string() }),
    );
    Err(refused)
}

pub async fn update(client: Arc<UniFiClient>, args: Value) -> Result<Value, McpError> {
    let id = validate_id(req_str(&args, "policy_id")?, "policy_id")?;
    let reason = reason(&args)?;
    require_supported_network_version(&client).await?;
    let site = client.resolve_site_id(opt_str(&args, "site_id")?).await?;
    let before = writable(&guarded(&client, &args, &site, &id, "update").await?)?;
    let mut wanted = before.clone();
    apply_update_fields(&mut wanted, &args)?;
    if differences(&before, &wanted).is_empty() {
        return Err(McpError::Validation(format!(
            "nothing to change: policy {id} already is as asked"
        )));
    }
    // Only what changes, so the note of the policy stays out of the log.
    let mut new = wanted.as_object().cloned().unwrap_or_default();
    new.retain(|key, value| before.get(key.as_str()) != Some(value));
    let old = new.keys().map(|key| (key.clone(), json!(before.get(key))));
    let change = json!({
        "site_id": site,
        "policy_name": before["name"],
        "old": old.collect::<Map<String, Value>>(),
        "new": new,
        "reason": reason,
    });
    let ticket = client
        .audit()
        .intent("update_firewall_policy", &id, "update", change)
        .await?;
    let res = replace(&client, &site, &id, &before, &wanted).await;
    ticket.done(&res, Value::Null).await;
    res.map(|stored| {
        let notes = notes(&stored, &[]);
        with_notes(stored, notes)
    })
}

async fn replace(
    client: &UniFiClient,
    site: &str,
    id: &str,
    before: &Value,
    wanted: &Value,
) -> Result<Value, McpError> {
    let write = client
        .local_request(
            Method::PUT,
            &policy_path(site, Some(id)),
            None,
            Some(wanted),
        )
        .await;
    let stored = read_policy(client, site, id).await.map_err(|e| {
        upstream(format!(
            "not certain whether policy {id} was changed ({}), it could not be read back ({e}). Read it with get_firewall_policy before you repeat the call.",
            answer_of(&write)
        ))
    })?;
    if differences(before, &stored).is_empty() {
        let so_far = format!("policy {id} was not changed so far: {}", no_effect(&write));
        return Err(without_effect(&write, so_far));
    }
    check_stored(wanted, &stored, id)?;
    Ok(stored)
}

pub async fn delete(client: Arc<UniFiClient>, args: Value) -> Result<Value, McpError> {
    let id = validate_id(req_str(&args, "policy_id")?, "policy_id")?;
    let reason = reason(&args)?;
    require_supported_network_version(&client).await?;
    let site = client.resolve_site_id(opt_str(&args, "site_id")?).await?;
    let mut before = guarded(&client, &args, &site, &id, "delete").await?;
    only_length(&mut before, "description");
    let change = json!({
        "site_id": site,
        "old": before,
        "new": Value::Null,
        "reason": reason,
    });
    let ticket = client
        .audit()
        .intent("delete_firewall_policy", &id, "delete", change)
        .await?;
    let write = client
        .local_request(Method::DELETE, &policy_path(&site, Some(&id)), None, None)
        .await;
    let mut left = read_policy(&client, &site, &id).await;
    if let (Err(_), Err(McpError::Upstream { status: 404, .. })) = (&write, &left) {
        // Something in front of the application can answer 404 too. The list settles it.
        let same = |p: &Value| {
            p["id"]
                .as_str()
                .is_some_and(|i| i.eq_ignore_ascii_case(&id))
        };
        match all_policies(&client, &site, same).await {
            Ok(rows) if rows.is_empty() => {}
            Ok(mut rows) => left = Ok(rows.remove(0)),
            Err(e) => left = Err(upstream(format!("the list could not be read either: {e}"))),
        }
    }
    let res = match left {
        Err(McpError::Upstream { status: 404, .. }) => Ok(json!({ "deleted": true, "id": id })),
        Ok(_) => {
            let so_far = format!("policy {id} is still there: {}", no_effect(&write));
            Err(without_effect(&write, so_far))
        }
        Err(e) => Err(upstream(format!(
            "not certain whether policy {id} was deleted ({}), it could not be read back ({e})",
            answer_of(&write)
        ))),
    };
    ticket.done(&res, Value::Null).await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The policy is stored, only the request that switches it on did not go out.
    #[test]
    fn a_step_that_was_not_sent_does_not_say_that_nothing_was() {
        let write = Err(McpError::NotSent("example".into()));
        let error = without_effect(&write, "policy a is stored".into());
        assert!(error.is_final() && !error.to_string().contains("nothing was sent"));
    }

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
    fn one_policy_in_two_spellings_has_no_differences() {
        let id = "AAAAAAAA-0000-4000-8000-000000000001";
        let side = |zone: &str, items: Value, ports: Value| {
            json!({ "zoneId": zone, "trafficFilter": {
                "type": "IP_ADDRESS",
                "ipAddressFilter": { "type": "IP_ADDRESSES", "matchOpposite": false, "items": items },
                "portFilter": { "type": "PORTS", "matchOpposite": false, "items": ports }
            }})
        };
        let sent = json!({
            "description": "",
            "connectionStateFilter": ["NEW", "INVALID"],
            "ipProtocolScope": { "protocolFilter": { "protocol": { "name": "TCP" } } },
            "source": side(
                &id.to_lowercase(),
                json!([{ "type": "IP_ADDRESS", "value": "2001:db8::1" }, { "type": "SUBNET", "value": "192.0.2.0/24" }]),
                json!([{ "type": "PORT_NUMBER", "value": 443 }]),
            )
        });
        let stored = json!({
            "id": "x", "index": 7, "metadata": { "origin": "USER_DEFINED" },
            "schedule": null, "reportFlowEnabled": true,
            "connectionStateFilter": ["INVALID", "NEW"],
            "ipProtocolScope": { "protocolFilter": { "protocol": { "name": "tcp" } } },
            "source": side(
                id,
                json!([{ "type": "SUBNET", "value": "192.0.2.10/24" }, { "type": "SUBNET", "value": "2001:0db8:0:0:0:0:0:1/128" }]),
                json!([{ "type": "PORT_NUMBER_RANGE", "start": 443, "stop": 443 }]),
            )
        });
        assert_eq!(differences(&sent, &stored), Vec::<String>::new());
        let mut other = stored.clone();
        other["source"]["trafficFilter"]["ipAddressFilter"]["items"][0]["value"] =
            json!("192.0.2.0/25");
        assert_eq!(differences(&sent, &other).len(), 1);
        let mut other = stored;
        other["reportFlowEnabled"] = json!(false);
        assert_eq!(
            differences(&sent, &other),
            ["reportFlowEnabled: sent nothing, stored false"]
        );
    }

    #[test]
    fn a_field_of_a_newer_gateway_stays_in_the_body() {
        let mut stored = json!({
            "id": "x", "index": 7, "metadata": { "origin": "USER_DEFINED" },
            "name": "n", "enabled": true, "loggingEnabled": true, "action": {}, "source": {},
            "destination": {}, "ipProtocolScope": {}, "schedule": null, "somethingNew": { "limit": 1 }
        });
        let body = writable(&stored).unwrap();
        assert_eq!(body["somethingNew"]["limit"], 1);
        for key in ["id", "index", "metadata", "schedule"] {
            assert!(body.get(key).is_none(), "{key}");
        }
        stored.as_object_mut().unwrap().remove("source");
        assert!(writable(&stored).is_err());
    }
}
