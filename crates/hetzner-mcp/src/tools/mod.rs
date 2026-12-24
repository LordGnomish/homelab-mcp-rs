mod read;
mod write;

use std::sync::{Arc, OnceLock};

use mcp_core::args::opt_i64;
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolFn, ToolRegistry};
use mcp_core::validate::{clamp_pagination, validate_no_control_chars, validate_positive_i64};
use regex::Regex;
use serde_json::Value;

use crate::client::HetznerClient;

pub(super) const ALLOWED_METRIC_TYPES: &[&str] = &["cpu", "disk", "network", "cpu,disk,network"];
pub(super) const ALLOWED_IMAGE_TYPES: &[&str] = &["system", "app", "snapshot", "backup"];
pub(super) const ALLOWED_ACTION_STATUSES: &[&str] = &["running", "success", "error"];
pub(super) const ALLOWED_POWER_ACTIONS: &[&str] = &["poweron", "shutdown", "reboot", "poweroff"];

pub(super) fn re_server_type() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9-]+$").expect("valid regex"))
}

pub(super) fn re_sort() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z_]+:(asc|desc)$").expect("valid regex"))
}

pub(super) fn opt_filter(
    args: &Value,
    key: &str,
    max_len: usize,
) -> Result<Option<String>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let v = validate_no_control_chars(s, key, max_len)?;
            if v.is_empty() {
                Ok(None)
            } else {
                Ok(Some(v))
            }
        }
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a string"))),
    }
}

pub(super) fn req_positive_u64(args: &Value, key: &str) -> Result<u64, McpError> {
    let raw = args.get(key).and_then(|v| v.as_u64()).ok_or_else(|| {
        McpError::Validation(format!("Missing or invalid positive integer '{key}'"))
    })?;
    if raw == 0 {
        return Err(McpError::Validation(format!("'{key}' must be >= 1")));
    }
    Ok(raw)
}

pub(super) fn req_positive_id(args: &Value, key: &str) -> Result<i64, McpError> {
    let raw = args
        .get(key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| McpError::Validation(format!("Missing required integer '{key}'")))?;
    validate_positive_i64(raw, key)
}

pub(super) fn pagination_params(args: &Value) -> Result<Vec<(String, String)>, McpError> {
    let page = opt_i64(args, "page")?.unwrap_or(1);
    let per_page = opt_i64(args, "per_page")?.unwrap_or(25);
    let (p, pp) = clamp_pagination(page, per_page, 50)?;
    Ok(vec![
        ("page".to_string(), p.to_string()),
        ("per_page".to_string(), pp.to_string()),
    ])
}

pub(super) fn push_opt(params: &mut Vec<(String, String)>, key: &str, val: Option<String>) {
    if let Some(v) = val {
        params.push((key.to_string(), v));
    }
}

pub(super) fn register_ro(
    reg: &mut ToolRegistry,
    client: &Arc<HetznerClient>,
    name: &str,
    description: &str,
    input_schema: Value,
    handler: ToolFn<HetznerClient>,
) {
    register_tool(
        reg,
        client,
        name,
        description,
        input_schema,
        ToolAnnotations::read_only(),
        handler,
    );
}

/// Register all 20 Hetzner Cloud tools (14 read-only + 6 audited write tools). The core hides and
/// refuses the write tools while the server is read-only.
pub fn register_all(reg: &mut ToolRegistry, client: Arc<HetznerClient>) {
    read::register(reg, &client);
    write::register(reg, &client);
}
