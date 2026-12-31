mod read;
mod write;

use std::sync::Arc;

pub(crate) use read::PORT_OVERRIDE_FIELDS;
pub use write::finish_writes;

use mcp_core::args::{opt_i64, opt_str};
use mcp_core::error::McpError;
use mcp_core::project::take_list;
use mcp_core::protocol::ToolRegistry;
use mcp_core::validate::{validate_id, validate_no_control_chars};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::UniFiClient;

pub(super) fn page_params(args: &Value) -> Result<Vec<(String, String)>, McpError> {
    let limit = opt_i64(args, "limit")?.unwrap_or(100);
    let offset = opt_i64(args, "offset")?.unwrap_or(0);
    if !(1..=200).contains(&limit) {
        return Err(McpError::Validation("limit must be 1..=200".to_string()));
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

pub(crate) fn site_ref_param(c: &UniFiClient, args: &Value) -> Result<String, McpError> {
    match opt_str(args, "site_ref")? {
        Some(s) if !s.trim().is_empty() => validate_id(s, "site_ref"),
        _ => Ok(c.default_site_ref().to_string()),
    }
}

pub(crate) fn validate_action_type(val: &str) -> Result<&'static str, McpError> {
    match val {
        "ALLOW" => Ok("ALLOW"),
        "BLOCK" => Ok("BLOCK"),
        "REJECT" => Ok("REJECT"),
        _ => Err(McpError::Validation(
            "action_type must be ALLOW, BLOCK, or REJECT".to_string(),
        )),
    }
}

pub(crate) fn validate_ip_protocol(val: &str) -> Result<&'static str, McpError> {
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

pub(crate) fn validate_ip_version(val: &str) -> Result<&'static str, McpError> {
    match val {
        "IPV4" => Ok("IPV4"),
        "IPV6" => Ok("IPV6"),
        "IPV4_AND_IPV6" => Ok("IPV4_AND_IPV6"),
        _ => Err(McpError::Validation(
            "ip_version must be IPV4, IPV6, or IPV4_AND_IPV6".to_string(),
        )),
    }
}

/// A list of the older API, for example `rest/networkconf`.
pub(crate) async fn older_list(
    client: &UniFiClient,
    site: &str,
    path: &str,
    what: &str,
) -> Result<Vec<Value>, McpError> {
    let path = format!("/proxy/network/api/s/{}/{path}", encode(site));
    let answer = client.local_request(Method::GET, &path, None, None).await?;
    take_list(answer, "/data", what)
}

/// Every device of the site, as `stat/device` lists them.
pub(crate) async fn list_devices(client: &UniFiClient, site: &str) -> Result<Vec<Value>, McpError> {
    older_list(client, site, "stat/device", "devices").await
}

/// The one device with this name, MAC address or `_id`. Of two with the same name none is taken.
pub(crate) fn pick_device(mut devices: Vec<Value>, wanted: &str) -> Result<Value, McpError> {
    let wanted = validate_no_control_chars(wanted, "device_name_or_mac", 128)?;
    let mac = wanted.replace('-', ":");
    devices.retain(|device| {
        let is = |field: &str, text: &str| {
            let value = device[field].as_str().unwrap_or("");
            !value.is_empty() && value.eq_ignore_ascii_case(text)
        };
        is("name", &wanted) || is("mac", &mac) || is("_id", &wanted)
    });
    if devices.len() > 1 {
        let macs: Vec<&str> = devices.iter().filter_map(|d| d["mac"].as_str()).collect();
        return Err(McpError::Validation(format!(
            "{} devices have the name {wanted}, use the MAC address of one: {}",
            devices.len(),
            macs.join(", ")
        )));
    }
    let device = devices.pop();
    device.ok_or_else(|| McpError::NotFound(format!("Switch not found: {wanted}")))
}

/// The one device with this name, MAC address or `_id`. Of two with the same name none is taken.
pub(crate) async fn read_device(
    client: &UniFiClient,
    site: &str,
    wanted: &str,
) -> Result<Value, McpError> {
    pick_device(list_devices(client, site).await?, wanted)
}

pub(super) fn paged_site_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "site_id": { "type": "string" },
            "limit": { "type": "integer", "default": 100, "minimum": 1, "maximum": 200 },
            "offset": { "type": "integer", "default": 0, "minimum": 0 }
        }
    })
}

/// Register all 25 UniFi Network tools (20 read-only + 5 audited write tools).
pub fn register_all(reg: &mut ToolRegistry, client: Arc<UniFiClient>) {
    read::register(reg, &client);
    write::register(reg, &client);
}
