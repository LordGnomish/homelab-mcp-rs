mod read;
mod write;

use std::sync::Arc;

use mcp_core::error::McpError;
use mcp_core::protocol::ToolRegistry;

use crate::client::ProxmoxClient;

const ALLOWED_GUEST_TYPES: &[&str] = &["qemu", "lxc"];
const ALLOWED_POWER_ACTIONS: &[&str] = &["start", "shutdown", "reboot", "stop"];

pub(super) fn validate_guest_type(gt: &str) -> Result<&'static str, McpError> {
    match gt {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        _ => Err(McpError::Validation(format!(
            "guest_type must be one of {ALLOWED_GUEST_TYPES:?}"
        ))),
    }
}

pub(super) fn validate_power_action(action: &str) -> Result<&'static str, McpError> {
    match action {
        "start" => Ok("start"),
        "shutdown" => Ok("shutdown"),
        "reboot" => Ok("reboot"),
        "stop" => Ok("stop"),
        _ => Err(McpError::Validation(format!(
            "action must be one of {ALLOWED_POWER_ACTIONS:?}"
        ))),
    }
}

pub(super) fn validate_timeout(timeout: Option<i64>) -> Result<Option<u32>, McpError> {
    match timeout {
        None => Ok(None),
        Some(t) if (1..=3600).contains(&t) => Ok(Some(t as u32)),
        Some(_) => Err(McpError::Validation(
            "timeout must be between 1 and 3600 seconds".to_string(),
        )),
    }
}

/// Register all 23 Proxmox VE tools (18 read-only + 5 audited control tools;
/// 18 read-only tools while the server is read-only).
pub fn register_all(reg: &mut ToolRegistry, client: Arc<ProxmoxClient>) {
    read::register(reg, &client);
    if !client.is_read_only() {
        write::register(reg, &client);
    }
}
