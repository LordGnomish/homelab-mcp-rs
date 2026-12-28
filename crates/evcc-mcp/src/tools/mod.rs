mod read;
mod write;

use mcp_core::args::opt_bool_or;
use mcp_core::audit::{old_value, AuditLogger};
use mcp_core::error::McpError;
use mcp_core::protocol::ToolRegistry;
use reqwest::Method;
use serde_json::{json, Map, Value};

use crate::client::EvccClient;

pub const TOOL_COUNT: usize = 21;

/// Register all 21 evcc MCP tools (7 read-only + 14 validated, audited control tools).
pub fn register_tools(registry: &mut ToolRegistry, client: EvccClient, audit: AuditLogger) {
    read::register(registry, &client);
    write::register(registry, &client, &audit);
}

pub(super) fn require_f64(args: &Value, field: &str) -> Result<f64, McpError> {
    let val = args
        .get(field)
        .ok_or_else(|| McpError::Validation(format!("{field} is required")))?;
    val.as_f64()
        .ok_or_else(|| McpError::Validation(format!("{field} must be a number")))
}

/// Whether the call clears this value. A call that has just forgotten it must not clear anything.
pub(super) fn clears(args: &Value, field: &str) -> Result<bool, McpError> {
    let clear = opt_bool_or(args, "clear", false)?;
    let is_given = args.get(field).is_some_and(|value| !value.is_null());
    if clear == is_given {
        let why = format!("give either {field}, or clear=true to have none");
        return Err(McpError::Validation(why));
    }
    Ok(clear)
}

/// `old_at` is the place of the setting in `/api/state`, as a JSON pointer.
#[allow(clippy::too_many_arguments)]
pub(super) async fn audited_control(
    client: &EvccClient,
    audit: &AuditLogger,
    tool: &str,
    target: &str,
    method: Method,
    path: &str,
    old_at: &str,
    args_summary: Value,
) -> Result<Value, McpError> {
    audited_control_with_body(
        client,
        audit,
        tool,
        target,
        method,
        path,
        old_at,
        None,
        args_summary,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn audited_control_with_body(
    client: &EvccClient,
    audit: &AuditLogger,
    tool: &str,
    target: &str,
    method: Method,
    path: &str,
    old_at: &str,
    body: Option<&Value>,
    args_summary: Value,
) -> Result<Value, McpError> {
    let action = format!("{} {}", method.as_str(), path);
    if client.is_read_only() {
        let err = McpError::Forbidden("evcc-mcp is running in read-only mode".to_string());
        let err_details = json!({
            "args": args_summary,
            "error": err.to_string(),
        });
        audit.log(tool, target, &action, "denied", &err_details);
        return Err(err);
    }

    let old = old_value(async {
        let state = client.request(Method::GET, "/api/state", &[], false).await;
        setting(&state.ok()??, old_at)
    })
    .await;
    let new = match method {
        Method::DELETE => &Value::Null,
        _ => &args_summary,
    };
    let change = json!({ "old": old, "new": new });
    let ticket = audit.intent(tool, target, &action, change).await?;
    let res = client
        .request_with_json(method, path, &[], body, false)
        .await;
    ticket.done(&res, Value::Null).await;
    Ok(json!({
        "status": "ok",
        "tool": tool,
        "args": args_summary,
        "result": res?.unwrap_or_else(|| json!({ "ok": true })),
    }))
}

/// One setting from `/api/state`. evcc leaves out the plan of a vehicle and the limit for charging
/// from the grid if there is none.
fn setting(state: &Value, at: &str) -> Option<Value> {
    let found = state.pointer(at).cloned();
    let without = match at {
        "/batteryGridChargeLimit" => state.get("loadpoints"),
        _ => at.strip_suffix("/plan").and_then(|v| state.pointer(v)),
    };
    found.or_else(|| without.map(|_| Value::Null))
}

pub(super) fn extract_pv_power(state: &Value) -> f64 {
    if let Some(p) = state.get("pvPower").and_then(|v| v.as_f64()) {
        return p;
    }
    match state.get("pv") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.get("power").and_then(|v| v.as_f64()))
            .sum(),
        Some(Value::Object(obj)) => obj.get("power").and_then(|v| v.as_f64()).unwrap_or(0.0),
        _ => 0.0,
    }
}

pub(super) fn extract_grid_power(state: &Value) -> f64 {
    if let Some(p) = state.get("gridPower").and_then(|v| v.as_f64()) {
        return p;
    }
    state
        .get("grid")
        .and_then(|g| g.get("power"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
}

pub(super) fn extract_battery_overview(state: &Value) -> Map<String, Value> {
    let mut soc = state.get("batterySoc").cloned().unwrap_or(Value::Null);
    let mut power = state.get("batteryPower").cloned().unwrap_or(Value::Null);
    let mut capacity = state.get("batteryCapacity").cloned().unwrap_or(Value::Null);
    let mut configured = false;

    match state.get("battery") {
        Some(Value::Object(bat)) => {
            configured = true;
            if soc.is_null() {
                soc = bat.get("soc").cloned().unwrap_or(Value::Null);
            }
            if power.is_null() {
                power = bat.get("power").cloned().unwrap_or(Value::Null);
            }
            if capacity.is_null() {
                capacity = bat.get("capacity").cloned().unwrap_or(Value::Null);
            }
        }
        Some(Value::Array(bats)) if !bats.is_empty() => {
            configured = true;
            let total_power: f64 = bats
                .iter()
                .filter_map(|b| b.get("power").and_then(|v| v.as_f64()))
                .sum();
            power = json!(total_power);
            let socs: Vec<f64> = bats
                .iter()
                .filter_map(|b| b.get("soc").and_then(|v| v.as_f64()))
                .collect();
            if !socs.is_empty() {
                let avg = socs.iter().sum::<f64>() / socs.len() as f64;
                soc = json!((avg * 10.0).round() / 10.0);
            }
        }
        _ => {}
    }

    let mut out = Map::new();
    out.insert("configured".to_string(), json!(configured));
    out.insert("soc_pct".to_string(), soc);
    out.insert("power_w".to_string(), power);
    out.insert("capacity_kwh".to_string(), capacity);
    out.insert(
        "mode".to_string(),
        state.get("batteryMode").cloned().unwrap_or(Value::Null),
    );
    out.insert(
        "priority_soc_pct".to_string(),
        state.get("prioritySoc").cloned().unwrap_or(Value::Null),
    );
    out.insert(
        "buffer_soc_pct".to_string(),
        state.get("bufferSoc").cloned().unwrap_or(Value::Null),
    );
    out.insert(
        "buffer_start_soc_pct".to_string(),
        state.get("bufferStartSoc").cloned().unwrap_or(Value::Null),
    );
    out.insert(
        "discharge_control".to_string(),
        state
            .get("batteryDischargeControl")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "grid_charge_active".to_string(),
        state
            .get("batteryGridChargeActive")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "grid_charge_limit".to_string(),
        state
            .get("batteryGridChargeLimit")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out
}
