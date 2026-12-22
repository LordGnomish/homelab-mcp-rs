use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use reqwest::Method;
use serde_json::{json, Map, Value};
use urlencoding::encode;

use crate::client::EvccClient;
use crate::validate::{
    format_num, validate_cost, validate_current, validate_energy_kwh, validate_iso_timestamp,
    validate_loadpoint_id, validate_mode, validate_month, validate_phases,
    validate_repeating_plans, validate_session_limit, validate_soc, validate_tariff_type,
    validate_vehicle_name, validate_year,
};

pub const TOOL_COUNT: usize = 21;

/// Register all 21 evcc MCP tools (7 read-only + 14 validated, audited control tools).
pub fn register_tools(registry: &mut ToolRegistry, client: EvccClient, audit: AuditLogger) {
    // Read-only tools (7)
    registry.register(GetStateTool {
        client: client.clone(),
    });
    registry.register(GetEnergySummaryTool {
        client: client.clone(),
    });
    registry.register(ListLoadpointsTool {
        client: client.clone(),
    });
    registry.register(ListVehiclesTool {
        client: client.clone(),
    });
    registry.register(ListSessionsTool {
        client: client.clone(),
    });
    registry.register(GetTariffsTool {
        client: client.clone(),
    });
    registry.register(GetBatterySettingsTool {
        client: client.clone(),
    });

    // Validated & audited control tools (14)
    registry.register(SetLoadpointModeTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetLoadpointLimitSocTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetLoadpointLimitEnergyTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetLoadpointMinCurrentTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetLoadpointMaxCurrentTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetLoadpointPhasesTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetLoadpointVehicleTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetVehiclePlanTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(DeleteVehiclePlanTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetVehicleRepeatingPlansTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetBatteryPrioritySocTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetBatteryBufferSocTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetBatteryGridChargeLimitTool {
        client: client.clone(),
        audit: audit.clone(),
    });
    registry.register(SetBatteryDischargeControlTool { client, audit });
}

fn require_i64(args: &Value, field: &str) -> Result<i64, McpError> {
    let val = args
        .get(field)
        .ok_or_else(|| McpError::Validation(format!("{field} is required")))?;
    val.as_i64()
        .ok_or_else(|| McpError::Validation(format!("{field} must be an integer")))
}

fn optional_i64(args: &Value, field: &str) -> Result<Option<i64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| McpError::Validation(format!("{field} must be an integer"))),
    }
}

fn require_f64(args: &Value, field: &str) -> Result<f64, McpError> {
    let val = args
        .get(field)
        .ok_or_else(|| McpError::Validation(format!("{field} is required")))?;
    val.as_f64()
        .ok_or_else(|| McpError::Validation(format!("{field} must be a number")))
}

fn optional_f64(args: &Value, field: &str) -> Result<Option<f64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .map(Some)
            .ok_or_else(|| McpError::Validation(format!("{field} must be a number"))),
    }
}

fn require_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, McpError> {
    args.get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Validation(format!("{field} must be a string")))
}

fn require_bool(args: &Value, field: &str) -> Result<bool, McpError> {
    args.get(field)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| McpError::Validation(format!("{field} must be a boolean")))
}

async fn audited_control(
    client: &EvccClient,
    audit: &AuditLogger,
    tool: &str,
    target: &str,
    method: Method,
    path: &str,
    args_summary: Value,
) -> Result<Value, McpError> {
    audited_control_with_body(
        client,
        audit,
        tool,
        target,
        method,
        path,
        None,
        args_summary,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn audited_control_with_body(
    client: &EvccClient,
    audit: &AuditLogger,
    tool: &str,
    target: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    args_summary: Value,
) -> Result<Value, McpError> {
    let action = format!("{} {}", method.as_str(), path);
    if client.is_read_only() {
        let err = McpError::Forbidden(
            "evcc-mcp is running in read-only mode (EVCC_READ_ONLY=true)".to_string(),
        );
        let err_details = json!({
            "args": args_summary,
            "error": err.to_string(),
        });
        audit.log(tool, target, &action, "denied", &err_details);
        return Err(err);
    }

    match client
        .request_with_json(method, path, &[], body, false)
        .await
    {
        Ok(result) => {
            let res_val = result.unwrap_or_else(|| json!({ "ok": true }));
            audit.log(tool, target, &action, "ok", &args_summary);
            Ok(json!({
                "status": "ok",
                "tool": tool,
                "args": args_summary,
                "result": res_val,
            }))
        }
        Err(err) => {
            let err_details = json!({
                "args": args_summary,
                "error": err.to_string(),
            });
            audit.log(tool, target, &action, "error", &err_details);
            Err(err)
        }
    }
}

fn extract_pv_power(state: &Value) -> f64 {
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

fn extract_grid_power(state: &Value) -> f64 {
    if let Some(p) = state.get("gridPower").and_then(|v| v.as_f64()) {
        return p;
    }
    state
        .get("grid")
        .and_then(|g| g.get("power"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
}

fn extract_battery_overview(state: &Value) -> Map<String, Value> {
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

// =========================================================================
// Read-only tools (7)
// =========================================================================

struct GetStateTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for GetStateTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_state".to_string(),
            description: "Get the full raw evcc state JSON from /api/state.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        Ok(self
            .client
            .request(Method::GET, "/api/state", &[], false)
            .await?
            .unwrap_or_else(|| json!({})))
    }
}

struct GetEnergySummaryTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for GetEnergySummaryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_energy_summary".to_string(),
            description: "Get a compact energy and EV charging overview (PV W, grid W, home W, battery SoC/W, loadpoints, smart cost)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let state = self
            .client
            .request(Method::GET, "/api/state", &[], false)
            .await?
            .unwrap_or_else(|| json!({}));

        let loadpoints: Vec<Value> = state
            .get("loadpoints")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .enumerate()
                    .map(|(idx, lp)| {
                        let vehicle_name = lp
                            .get("vehicleName")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| Value::String(s.to_string()))
                            .unwrap_or(Value::Null);
                        json!({
                            "id": idx + 1,
                            "title": lp.get("title").cloned().unwrap_or(Value::Null),
                            "mode": lp.get("mode").cloned().unwrap_or(Value::Null),
                            "charge_power_w": lp.get("chargePower").cloned().unwrap_or_else(|| json!(0)),
                            "connected": lp.get("connected").and_then(|v| v.as_bool()).unwrap_or(false),
                            "charging": lp.get("charging").and_then(|v| v.as_bool()).unwrap_or(false),
                            "enabled": lp.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                            "vehicle_name": vehicle_name,
                            "vehicle_soc_pct": lp.get("vehicleSoc").cloned().unwrap_or(Value::Null),
                            "vehicle_range_km": lp.get("vehicleRange").cloned().unwrap_or(Value::Null),
                            "limit_soc_pct": lp.get("limitSoc").cloned().unwrap_or(Value::Null),
                            "effective_limit_soc_pct": lp.get("effectiveLimitSoc").cloned().unwrap_or(Value::Null),
                            "limit_energy_kwh": lp.get("limitEnergy").cloned().unwrap_or(Value::Null),
                            "charged_energy_wh": lp.get("chargedEnergy").cloned().unwrap_or(Value::Null),
                            "min_current_a": lp.get("minCurrent").cloned().unwrap_or(Value::Null),
                            "max_current_a": lp.get("maxCurrent").cloned().unwrap_or(Value::Null),
                            "phases_configured": lp.get("phasesConfigured").cloned().unwrap_or(Value::Null),
                            "phases_active": lp.get("phasesActive").cloned().unwrap_or(Value::Null),
                            "plan_active": lp.get("planActive").and_then(|v| v.as_bool()).unwrap_or(false),
                            "plan_time": lp.get("planTime").cloned().unwrap_or(Value::Null),
                            "plan_soc_pct": lp.get("planSoc").cloned().unwrap_or(Value::Null),
                            "smart_cost_active": lp.get("smartCostActive").and_then(|v| v.as_bool()).unwrap_or(false),
                            "smart_cost_limit": lp.get("smartCostLimit").cloned().unwrap_or(Value::Null),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "site_title": state.get("siteTitle").cloned().unwrap_or(Value::Null),
            "evcc_version": state.get("version").cloned().unwrap_or(Value::Null),
            "currency": state.get("currency").cloned().unwrap_or(Value::Null),
            "pv_power_w": extract_pv_power(&state),
            "grid_power_w": extract_grid_power(&state),
            "home_power_w": state.get("homePower").cloned().unwrap_or_else(|| json!(0)),
            "green_share_home_pct": state.get("greenShareHome").cloned().unwrap_or(Value::Null),
            "green_share_loadpoints_pct": state.get("greenShareLoadpoints").cloned().unwrap_or(Value::Null),
            "battery": Value::Object(extract_battery_overview(&state)),
            "smart_cost_type": state.get("smartCostType").cloned().unwrap_or(Value::Null),
            "smart_cost_available": state.get("smartCostAvailable").and_then(|v| v.as_bool()).unwrap_or(false),
            "tariff_grid": state.get("tariffGrid").cloned().unwrap_or(Value::Null),
            "tariff_feedin": state.get("tariffFeedIn").cloned().unwrap_or(Value::Null),
            "tariff_co2": state.get("tariffCo2").cloned().unwrap_or(Value::Null),
            "loadpoints": loadpoints,
        }))
    }
}

struct ListLoadpointsTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for ListLoadpointsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_loadpoints".to_string(),
            description: "List all configured evcc loadpoints with 1-based IDs and full status."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let state = self
            .client
            .request(Method::GET, "/api/state", &[], false)
            .await?
            .unwrap_or_else(|| json!({}));

        let items: Vec<Value> = state
            .get("loadpoints")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .enumerate()
                    .map(|(idx, lp)| {
                        let mut map = lp.as_object().cloned().unwrap_or_default();
                        map.insert("id".to_string(), json!(idx + 1));
                        Value::Object(map)
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "count": items.len(),
            "loadpoints": items,
        }))
    }
}

struct ListVehiclesTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for ListVehiclesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_vehicles".to_string(),
            description:
                "List all configured vehicles in evcc with their capacities, limits, and plans."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let state = self
            .client
            .request(Method::GET, "/api/state", &[], false)
            .await?
            .unwrap_or_else(|| json!({}));

        let items: Vec<Value> = state
            .get("vehicles")
            .and_then(|v| v.as_object())
            .map(|obj| {
                obj.iter()
                    .map(|(name, cfg)| {
                        let mut map = cfg.as_object().cloned().unwrap_or_default();
                        map.insert("name".to_string(), Value::String(name.clone()));
                        Value::Object(map)
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "count": items.len(),
            "vehicles": items,
        }))
    }
}

struct ListSessionsTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for ListSessionsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_sessions".to_string(),
            description:
                "List charging sessions from evcc (optional year, month 1-12, limit 1-200)."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "year": { "type": "integer", "minimum": 2000, "maximum": 2100 },
                    "month": { "type": "integer", "minimum": 1, "maximum": 12 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 25 }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let year = optional_i64(&args, "year")?
            .map(validate_year)
            .transpose()?;
        let month = optional_i64(&args, "month")?
            .map(validate_month)
            .transpose()?;
        if month.is_some() && year.is_none() {
            return Err(McpError::Validation(
                "year is required when month is specified".to_string(),
            ));
        }
        let limit = match optional_i64(&args, "limit")? {
            Some(v) => validate_session_limit(v)?,
            None => 25,
        };

        let mut query = Vec::new();
        if let Some(y) = year {
            query.push(("year", y.to_string()));
        }
        if let Some(m) = month {
            query.push(("month", m.to_string()));
        }

        let raw = self
            .client
            .request(Method::GET, "/api/sessions", &query, false)
            .await?;
        let sessions: Vec<Value> = raw.and_then(|v| v.as_array().cloned()).unwrap_or_default();
        let total = sessions.len();
        let slice: Vec<Value> = sessions.into_iter().take(limit).collect();

        Ok(json!({
            "total": total,
            "returned": slice.len(),
            "sessions": slice,
        }))
    }
}

struct GetTariffsTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for GetTariffsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_tariffs".to_string(),
            description: "Get evcc tariffs (grid, feedin, solar, co2, or all). Gracefully reports unconfigured tariffs."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tariff_type": {
                        "type": "string",
                        "enum": ["all", "grid", "feedin", "solar", "co2"],
                        "default": "all"
                    }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let tariff_type = match args.get("tariff_type") {
            None | Some(Value::Null) => "all",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => {
                return Err(McpError::Validation(
                    "tariff_type must be a string".to_string(),
                ))
            }
        };
        let targets = validate_tariff_type(tariff_type)?;

        let mut results = Map::new();
        for t in targets {
            let path = format!("/api/tariff/{t}");
            match self.client.request(Method::GET, &path, &[], true).await? {
                None => {
                    results.insert(t.to_string(), json!({ "available": false }));
                }
                Some(data) => {
                    results.insert(t.to_string(), json!({ "available": true, "data": data }));
                }
            }
        }
        Ok(Value::Object(results))
    }
}

struct GetBatterySettingsTool {
    client: EvccClient,
}

#[async_trait]
impl ToolHandler for GetBatterySettingsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_battery_settings".to_string(),
            description: "Get evcc home battery settings and current battery telemetry."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let state = self
            .client
            .request(Method::GET, "/api/state", &[], false)
            .await?
            .unwrap_or_else(|| json!({}));

        let mut settings = extract_battery_overview(&state);
        settings.insert(
            "residual_power_w".to_string(),
            state.get("residualPower").cloned().unwrap_or(Value::Null),
        );
        settings.insert(
            "grid_discharge".to_string(),
            state
                .get("batteryGridDischarge")
                .cloned()
                .unwrap_or(Value::Null),
        );
        settings.insert(
            "grid_discharge_active".to_string(),
            state
                .get("batteryGridDischargeActive")
                .cloned()
                .unwrap_or(Value::Null),
        );
        Ok(Value::Object(settings))
    }
}

// =========================================================================
// Validated & audited control tools (13)
// =========================================================================

struct SetLoadpointModeTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointModeTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_mode".to_string(),
            description: "Set charging mode for a loadpoint ('off', 'now', 'minpv', or 'pv')."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "mode": { "type": "string", "enum": ["off", "now", "minpv", "pv"] }
                },
                "required": ["loadpoint_id", "mode"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let mode = validate_mode(require_str(&args, "mode")?)?;
        let path = format!("/api/loadpoints/{lp_id}/mode/{mode}");
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_mode",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            json!({ "loadpoint_id": lp_id, "mode": mode }),
        )
        .await
    }
}

struct SetLoadpointLimitSocTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointLimitSocTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_limit_soc".to_string(),
            description: "Set target SoC limit (0-100%) for a loadpoint.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "soc": { "type": "integer", "minimum": 0, "maximum": 100 }
                },
                "required": ["loadpoint_id", "soc"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let soc = validate_soc(require_i64(&args, "soc")?, "soc")?;
        let path = format!("/api/loadpoints/{lp_id}/limitsoc/{soc}");
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_limit_soc",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            json!({ "loadpoint_id": lp_id, "soc": soc }),
        )
        .await
    }
}

struct SetLoadpointLimitEnergyTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointLimitEnergyTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_limit_energy".to_string(),
            description:
                "Set charging energy limit in kWh (0-500, 0 disables limit) for a loadpoint."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "energy_kwh": { "type": "number", "minimum": 0, "maximum": 500 }
                },
                "required": ["loadpoint_id", "energy_kwh"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let energy = validate_energy_kwh(require_f64(&args, "energy_kwh")?)?;
        let path = format!("/api/loadpoints/{lp_id}/limitenergy/{}", format_num(energy));
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_limit_energy",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            json!({ "loadpoint_id": lp_id, "energy_kwh": energy }),
        )
        .await
    }
}

struct SetLoadpointMinCurrentTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointMinCurrentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_min_current".to_string(),
            description: "Set minimum charging current in Amperes (6-32 A) for a loadpoint."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "current_a": { "type": "number", "minimum": 6, "maximum": 32 }
                },
                "required": ["loadpoint_id", "current_a"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let current = validate_current(require_f64(&args, "current_a")?, "current_a")?;
        let path = format!("/api/loadpoints/{lp_id}/mincurrent/{}", format_num(current));
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_min_current",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            json!({ "loadpoint_id": lp_id, "current_a": current }),
        )
        .await
    }
}

struct SetLoadpointMaxCurrentTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointMaxCurrentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_max_current".to_string(),
            description: "Set maximum charging current in Amperes (6-32 A) for a loadpoint."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "current_a": { "type": "number", "minimum": 6, "maximum": 32 }
                },
                "required": ["loadpoint_id", "current_a"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let current = validate_current(require_f64(&args, "current_a")?, "current_a")?;
        let path = format!("/api/loadpoints/{lp_id}/maxcurrent/{}", format_num(current));
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_max_current",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            json!({ "loadpoint_id": lp_id, "current_a": current }),
        )
        .await
    }
}

struct SetLoadpointPhasesTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointPhasesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_phases".to_string(),
            description:
                "Set configured charging phases for a loadpoint (0=auto, 1=1-phase, 3=3-phase)."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "phases": { "type": "integer", "enum": [0, 1, 3] }
                },
                "required": ["loadpoint_id", "phases"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let phases = validate_phases(require_i64(&args, "phases")?)?;
        let path = format!("/api/loadpoints/{lp_id}/phases/{phases}");
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_phases",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            json!({ "loadpoint_id": lp_id, "phases": phases }),
        )
        .await
    }
}

struct SetLoadpointVehicleTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointVehicleTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_vehicle".to_string(),
            description: "Assign a vehicle to a loadpoint, or pass null/empty string to clear (guest vehicle)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "vehicle_name": { "type": ["string", "null"] }
                },
                "required": ["loadpoint_id"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(require_i64(&args, "loadpoint_id")?)?;
        let raw_name = match args.get("vehicle_name") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => Some(validate_vehicle_name(s)?),
            Some(_) => {
                return Err(McpError::Validation(
                    "vehicle_name must be a string or null".to_string(),
                ))
            }
        };

        match raw_name {
            None => {
                let path = format!("/api/loadpoints/{lp_id}/vehicle");
                audited_control(
                    &self.client,
                    &self.audit,
                    "set_loadpoint_vehicle",
                    &format!("loadpoint:{lp_id}"),
                    Method::DELETE,
                    &path,
                    json!({ "loadpoint_id": lp_id, "vehicle_name": Value::Null }),
                )
                .await
            }
            Some(name) => {
                let path = format!("/api/loadpoints/{lp_id}/vehicle/{}", encode(&name));
                audited_control(
                    &self.client,
                    &self.audit,
                    "set_loadpoint_vehicle",
                    &format!("loadpoint:{lp_id}"),
                    Method::POST,
                    &path,
                    json!({ "loadpoint_id": lp_id, "vehicle_name": name }),
                )
                .await
            }
        }
    }
}

struct SetVehiclePlanTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetVehiclePlanTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_vehicle_plan".to_string(),
            description: "Set a one-time departure charging plan for a vehicle (SoC 0-100%, ISO-8601 timestamp with timezone)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vehicle_name": { "type": "string" },
                    "target_soc": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "target_time": { "type": "string" }
                },
                "required": ["vehicle_name", "target_soc", "target_time"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let name = validate_vehicle_name(require_str(&args, "vehicle_name")?)?;
        let soc = validate_soc(require_i64(&args, "target_soc")?, "target_soc")?;
        let ts = validate_iso_timestamp(require_str(&args, "target_time")?)?;
        let path = format!(
            "/api/vehicles/{}/plan/soc/{soc}/{}",
            encode(&name),
            encode(&ts)
        );
        audited_control(
            &self.client,
            &self.audit,
            "set_vehicle_plan",
            &format!("vehicle:{name}"),
            Method::POST,
            &path,
            json!({ "vehicle_name": name, "target_soc": soc, "target_time": ts }),
        )
        .await
    }
}

struct DeleteVehiclePlanTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for DeleteVehiclePlanTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "delete_vehicle_plan".to_string(),
            description: "Delete the active departure charging plan for a vehicle.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vehicle_name": { "type": "string" }
                },
                "required": ["vehicle_name"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let name = validate_vehicle_name(require_str(&args, "vehicle_name")?)?;
        let path = format!("/api/vehicles/{}/plan/soc", encode(&name));
        audited_control(
            &self.client,
            &self.audit,
            "delete_vehicle_plan",
            &format!("vehicle:{name}"),
            Method::DELETE,
            &path,
            json!({ "vehicle_name": name }),
        )
        .await
    }
}

struct SetVehicleRepeatingPlansTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetVehicleRepeatingPlansTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_vehicle_repeating_plans".to_string(),
            description: "Set or clear weekly repeating departure charging plans for a vehicle (POST /api/vehicles/{name}/plan/repeating). Pass an empty plans array [] to clear all repeating plans."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vehicle_name": { "type": "string", "description": "Configured evcc vehicle name (e.g. prius_phev)." },
                    "plans": {
                        "type": "array",
                        "description": "List of repeating plans; pass [] to clear all repeating plans.",
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "weekdays": {
                                    "type": "array",
                                    "description": "Unique weekday numbers 0..6 (0=Sunday, 1=Monday .. 6=Saturday).",
                                    "minItems": 1,
                                    "maxItems": 7,
                                    "items": { "type": "integer", "minimum": 0, "maximum": 6 }
                                },
                                "time": {
                                    "type": "string",
                                    "description": "Target departure time in 24-hour HH:MM format (e.g. 07:30)."
                                },
                                "tz": {
                                    "type": "string",
                                    "description": "IANA timezone name (defaults to Europe/Berlin).",
                                    "default": "Europe/Berlin"
                                },
                                "soc": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 100,
                                    "description": "Target state of charge in percent (0-100)."
                                },
                                "active": {
                                    "type": "boolean",
                                    "description": "Whether this repeating plan is active (defaults to true).",
                                    "default": true
                                }
                            },
                            "required": ["weekdays", "time", "soc"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["vehicle_name", "plans"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let name = validate_vehicle_name(require_str(&args, "vehicle_name")?)?;
        let raw_plans = args
            .get("plans")
            .and_then(|v| v.as_array())
            .ok_or_else(|| McpError::Validation("plans must be an array".to_string()))?;
        let validated = validate_repeating_plans(raw_plans)?;
        let payload = serde_json::to_value(&validated)
            .map_err(|e| McpError::Internal(format!("failed to serialize repeating plans: {e}")))?;
        let path = format!("/api/vehicles/{}/plan/repeating", encode(&name));
        audited_control_with_body(
            &self.client,
            &self.audit,
            "set_vehicle_repeating_plans",
            &format!("vehicle:{name}"),
            Method::POST,
            &path,
            Some(&payload),
            json!({ "vehicle_name": name, "plans": payload }),
        )
        .await
    }
}

struct SetBatteryPrioritySocTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetBatteryPrioritySocTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_battery_priority_soc".to_string(),
            description:
                "Set home battery priority SoC (0-100%): charge home battery first up to this SoC."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "soc": { "type": "integer", "minimum": 0, "maximum": 100 }
                },
                "required": ["soc"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let soc = validate_soc(require_i64(&args, "soc")?, "soc")?;
        let path = format!("/api/prioritysoc/{soc}");
        audited_control(
            &self.client,
            &self.audit,
            "set_battery_priority_soc",
            "battery",
            Method::POST,
            &path,
            json!({ "soc": soc }),
        )
        .await
    }
}

struct SetBatteryBufferSocTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetBatteryBufferSocTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_battery_buffer_soc".to_string(),
            description: "Set home battery buffer SoC (0-100%): allow EV charging from battery above this SoC."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "soc": { "type": "integer", "minimum": 0, "maximum": 100 }
                },
                "required": ["soc"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let soc = validate_soc(require_i64(&args, "soc")?, "soc")?;
        let path = format!("/api/buffersoc/{soc}");
        audited_control(
            &self.client,
            &self.audit,
            "set_battery_buffer_soc",
            "battery",
            Method::POST,
            &path,
            json!({ "soc": soc }),
        )
        .await
    }
}

struct SetBatteryGridChargeLimitTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetBatteryGridChargeLimitTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_battery_grid_charge_limit".to_string(),
            description: "Set dynamic tariff price limit for grid-charging the home battery, or null to disable."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cost": { "type": ["number", "null"], "minimum": -10.0, "maximum": 10.0 }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        match optional_f64(&args, "cost")? {
            None => {
                audited_control(
                    &self.client,
                    &self.audit,
                    "set_battery_grid_charge_limit",
                    "battery",
                    Method::DELETE,
                    "/api/batterygridchargelimit",
                    json!({ "cost": Value::Null }),
                )
                .await
            }
            Some(raw_cost) => {
                let cost = validate_cost(raw_cost)?;
                let path = format!("/api/batterygridchargelimit/{}", format_num(cost));
                audited_control(
                    &self.client,
                    &self.audit,
                    "set_battery_grid_charge_limit",
                    "battery",
                    Method::POST,
                    &path,
                    json!({ "cost": cost }),
                )
                .await
            }
        }
    }
}

struct SetBatteryDischargeControlTool {
    client: EvccClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetBatteryDischargeControlTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_battery_discharge_control".to_string(),
            description:
                "Enable or disable home battery discharge control during EV fast/grid charging."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "enable": { "type": "boolean" }
                },
                "required": ["enable"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let enable = require_bool(&args, "enable")?;
        let flag = if enable { "true" } else { "false" };
        let path = format!("/api/batterydischargecontrol/{flag}");
        audited_control(
            &self.client,
            &self.audit,
            "set_battery_discharge_control",
            "battery",
            Method::POST,
            &path,
            json!({ "enable": enable }),
        )
        .await
    }
}
