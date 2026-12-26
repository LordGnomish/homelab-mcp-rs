use async_trait::async_trait;
use mcp_core::args::{req_bool, req_i64, req_str};
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use super::{audited_control, audited_control_with_body, require_f64};
use crate::client::EvccClient;
use crate::validate::{
    format_num, validate_cost, validate_current, validate_energy_kwh, validate_iso_timestamp,
    validate_loadpoint_id, validate_mode, validate_phases, validate_repeating_plans, validate_soc,
    validate_vehicle_name,
};

pub(super) fn register(registry: &mut ToolRegistry, client: &EvccClient, audit: &AuditLogger) {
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
    registry.register(SetBatteryDischargeControlTool {
        client: client.clone(),
        audit: audit.clone(),
    });
}

fn clear_requested(args: &Value) -> Result<bool, McpError> {
    match args.get("clear") {
        None => Ok(false),
        Some(Value::Bool(clear)) => Ok(*clear),
        Some(_) => Err(McpError::Validation(
            "clear must be a boolean when provided".to_string(),
        )),
    }
}

// =========================================================================
// Validated & audited control tools (13)
// =========================================================================

pub(super) struct SetLoadpointModeTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let mode = validate_mode(req_str(&args, "mode")?)?;
        let path = format!("/api/loadpoints/{lp_id}/mode/{mode}");
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_mode",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            &format!("/loadpoints/{}/mode", lp_id - 1),
            json!({ "loadpoint_id": lp_id, "mode": mode }),
        )
        .await
    }
}

pub(super) struct SetLoadpointLimitSocTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let soc = validate_soc(req_i64(&args, "soc")?, "soc")?;
        let path = format!("/api/loadpoints/{lp_id}/limitsoc/{soc}");
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_limit_soc",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            &format!("/loadpoints/{}/limitSoc", lp_id - 1),
            json!({ "loadpoint_id": lp_id, "soc": soc }),
        )
        .await
    }
}

pub(super) struct SetLoadpointLimitEnergyTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let energy = validate_energy_kwh(require_f64(&args, "energy_kwh")?)?;
        let path = format!("/api/loadpoints/{lp_id}/limitenergy/{}", format_num(energy));
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_limit_energy",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            &format!("/loadpoints/{}/limitEnergy", lp_id - 1),
            json!({ "loadpoint_id": lp_id, "energy_kwh": energy }),
        )
        .await
    }
}

pub(super) struct SetLoadpointMinCurrentTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let current = validate_current(require_f64(&args, "current_a")?, "current_a")?;
        let path = format!("/api/loadpoints/{lp_id}/mincurrent/{}", format_num(current));
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_min_current",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            &format!("/loadpoints/{}/minCurrent", lp_id - 1),
            json!({ "loadpoint_id": lp_id, "current_a": current }),
        )
        .await
    }
}

pub(super) struct SetLoadpointMaxCurrentTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let current = validate_current(require_f64(&args, "current_a")?, "current_a")?;
        let path = format!("/api/loadpoints/{lp_id}/maxcurrent/{}", format_num(current));
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_max_current",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            &format!("/loadpoints/{}/maxCurrent", lp_id - 1),
            json!({ "loadpoint_id": lp_id, "current_a": current }),
        )
        .await
    }
}

pub(super) struct SetLoadpointPhasesTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let phases = validate_phases(req_i64(&args, "phases")?)?;
        let path = format!("/api/loadpoints/{lp_id}/phases/{phases}");
        audited_control(
            &self.client,
            &self.audit,
            "set_loadpoint_phases",
            &format!("loadpoint:{lp_id}"),
            Method::POST,
            &path,
            &format!("/loadpoints/{}/phasesConfigured", lp_id - 1),
            json!({ "loadpoint_id": lp_id, "phases": phases }),
        )
        .await
    }
}

pub(super) struct SetLoadpointVehicleTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetLoadpointVehicleTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_loadpoint_vehicle".to_string(),
            description: "Assign a vehicle with vehicle_name and clear omitted/false, or clear it with clear=true and vehicle_name omitted; null and empty vehicle_name values are rejected."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "loadpoint_id": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "vehicle_name": { "type": "string", "minLength": 1 },
                    "clear": { "type": "boolean", "default": false }
                },
                "required": ["loadpoint_id"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let lp_id = validate_loadpoint_id(req_i64(&args, "loadpoint_id")?)?;
        let clear = clear_requested(&args)?;
        let raw_name = args
            .get("vehicle_name")
            .map(|_| req_str(&args, "vehicle_name"))
            .transpose()?
            .map(validate_vehicle_name)
            .transpose()?;
        if clear && raw_name.is_some() {
            return Err(McpError::Validation(
                "vehicle_name must be omitted when clear=true".to_string(),
            ));
        }
        if !clear && raw_name.is_none() {
            return Err(McpError::Validation(
                "vehicle_name is required when clear=false; use clear=true to clear".to_string(),
            ));
        }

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
                    &format!("/loadpoints/{}/vehicleName", lp_id - 1),
                    json!({ "loadpoint_id": lp_id, "clear": true }),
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
                    &format!("/loadpoints/{}/vehicleName", lp_id - 1),
                    json!({ "loadpoint_id": lp_id, "vehicle_name": name }),
                )
                .await
            }
        }
    }
}

pub(super) struct SetVehiclePlanTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let name = validate_vehicle_name(req_str(&args, "vehicle_name")?)?;
        let soc = validate_soc(req_i64(&args, "target_soc")?, "target_soc")?;
        let ts = validate_iso_timestamp(req_str(&args, "target_time")?)?;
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
            &format!("/vehicles/{name}/plan"),
            json!({ "vehicle_name": name, "target_soc": soc, "target_time": ts }),
        )
        .await
    }
}

pub(super) struct DeleteVehiclePlanTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let name = validate_vehicle_name(req_str(&args, "vehicle_name")?)?;
        let path = format!("/api/vehicles/{}/plan/soc", encode(&name));
        audited_control(
            &self.client,
            &self.audit,
            "delete_vehicle_plan",
            &format!("vehicle:{name}"),
            Method::DELETE,
            &path,
            &format!("/vehicles/{name}/plan"),
            json!({ "vehicle_name": name }),
        )
        .await
    }
}

pub(super) struct SetVehicleRepeatingPlansTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
                                    "description": "IANA timezone name (defaults to Europe/Berlin). Only evcc before 0.321 uses it, later versions take the time zone of the site.",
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
        let name = validate_vehicle_name(req_str(&args, "vehicle_name")?)?;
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
            &format!("/vehicles/{name}/repeatingPlans"),
            Some(&payload),
            json!({ "vehicle_name": name, "plans": payload }),
        )
        .await
    }
}

pub(super) struct SetBatteryPrioritySocTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let soc = validate_soc(req_i64(&args, "soc")?, "soc")?;
        let path = format!("/api/prioritysoc/{soc}");
        audited_control(
            &self.client,
            &self.audit,
            "set_battery_priority_soc",
            "battery",
            Method::POST,
            &path,
            "/prioritySoc",
            json!({ "soc": soc }),
        )
        .await
    }
}

pub(super) struct SetBatteryBufferSocTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let soc = validate_soc(req_i64(&args, "soc")?, "soc")?;
        let path = format!("/api/buffersoc/{soc}");
        audited_control(
            &self.client,
            &self.audit,
            "set_battery_buffer_soc",
            "battery",
            Method::POST,
            &path,
            "/bufferSoc",
            json!({ "soc": soc }),
        )
        .await
    }
}

pub(super) struct SetBatteryGridChargeLimitTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetBatteryGridChargeLimitTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_battery_grid_charge_limit".to_string(),
            description: "Set the grid-charging price limit with cost and clear omitted/false, or disable it with clear=true and cost omitted; a null cost is rejected."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cost": { "type": "number", "minimum": -10.0, "maximum": 10.0 },
                    "clear": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let clear = clear_requested(&args)?;
        let raw_cost = args
            .get("cost")
            .map(|_| require_f64(&args, "cost"))
            .transpose()?;
        if clear && raw_cost.is_some() {
            return Err(McpError::Validation(
                "cost must be omitted when clear=true".to_string(),
            ));
        }
        if !clear && raw_cost.is_none() {
            return Err(McpError::Validation(
                "cost is required when clear=false; use clear=true to clear".to_string(),
            ));
        }

        match raw_cost {
            None => {
                audited_control(
                    &self.client,
                    &self.audit,
                    "set_battery_grid_charge_limit",
                    "battery",
                    Method::DELETE,
                    "/api/batterygridchargelimit",
                    "/batteryGridChargeLimit",
                    json!({ "clear": true }),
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
                    "/batteryGridChargeLimit",
                    json!({ "cost": cost }),
                )
                .await
            }
        }
    }
}

pub(super) struct SetBatteryDischargeControlTool {
    pub(super) client: EvccClient,
    pub(super) audit: AuditLogger,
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
        let enable = req_bool(&args, "enable")?;
        let flag = if enable { "true" } else { "false" };
        let path = format!("/api/batterydischargecontrol/{flag}");
        audited_control(
            &self.client,
            &self.audit,
            "set_battery_discharge_control",
            "battery",
            Method::POST,
            &path,
            "/batteryDischargeControl",
            json!({ "enable": enable }),
        )
        .await
    }
}
