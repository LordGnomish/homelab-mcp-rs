mod read;
mod write;

use std::sync::Arc;

pub use write::finish_writes;

use mcp_core::args::{opt_i64, opt_str};
use mcp_core::error::McpError;
use mcp_core::protocol::ToolRegistry;
use mcp_core::validate::validate_id;
use serde_json::{json, Value};

use crate::client::UniFiClient;

pub(super) fn page_params(args: &Value) -> Result<Vec<(String, String)>, McpError> {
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

pub(super) fn find_device<'a>(devices: &'a [Value], query: &str) -> Option<&'a Value> {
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

pub(super) fn paged_site_schema() -> Value {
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
    read::register(reg, &client);
    write::register(reg, &client);
}
