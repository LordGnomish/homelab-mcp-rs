use async_trait::async_trait;
use mcp_core::args::opt_i64;
use mcp_core::error::McpError;
use mcp_core::project::{not_there, project, project_named_list, take_list};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use serde_json::{json, Map, Value};

use reqwest::Method;

use super::{extract_battery_overview, extract_grid_power, extract_pv_power};
use crate::client::EvccClient;
use crate::validate::{
    validate_month, validate_session_limit, validate_tariff_type, validate_year,
};

pub(super) fn register(registry: &mut ToolRegistry, client: &EvccClient) {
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
}

// =========================================================================
// Read-only tools (7)
// =========================================================================

// Names as in evcc's `core/keys`, with older names for older versions. The number of the RFID card
// is left out on purpose: `vehicleIdentity` of a loadpoint and `identifier` of a session.
const STATE_FIELDS: &[&str] = &[
    "siteTitle",
    "version",
    "currency",
    "pvPower",
    "pvEnergy",
    "pv.{title,power,energy}",
    "gridPower",
    "grid.{power,energy,powers,currents}",
    "homePower",
    "auxPower",
    "{aux,ext,consumers}.{title,power,energy}",
    "circuits.*.{title,power,current,maxPower,maxCurrent}",
    "greenShareHome",
    "greenShareLoadpoints",
    "autarkyHome",
    "autarkyLoadpoints",
    "statistics.*.{solarPercentage,chargedKWh,avgPrice,avgCo2}",
    "forecast.solar.scale",
    "forecast.solar.{today,tomorrow,dayAfterTomorrow}.{energy,complete}",
    "battery.{title,power,energy,soc,capacity,controllable}",
    "battery.devices.{title,power,energy,soc,capacity,controllable}",
    "batterySoc",
    "batteryPower",
    "batteryEnergy",
    "batteryCapacity",
    "batteryMode",
    "batteryModeExternal",
    "prioritySoc",
    "bufferSoc",
    "bufferStartSoc",
    "batteryDischargeControl",
    "batteryGridChargeActive",
    "batteryGridChargeLimit",
    "batteryGridDischarge",
    "batteryGridDischargeActive",
    "batteryGridDischargeLimit",
    "residualPower",
    "smartCostType",
    "smartCostAvailable",
    "smartFeedInPriorityAvailable",
    "tariffGrid",
    "tariffFeedIn",
    "tariffCo2",
    "tariffSolar",
    "tariffPriceHome",
    "tariffPriceLoadpoints",
    "tariffCo2Home",
    "tariffCo2Loadpoints",
    "vehicles.*.{title,capacity,minSoc,limitSoc,minCurrent,maxCurrent,phases,priority,features}",
    "vehicles.*.plan.{soc,time}",
    "vehicles.*.repeatingPlans.{active,soc,time,tz,weekdays}",
];
const LOADPOINT_FIELDS: &[&str] = &[
    "name",
    "title",
    "mode",
    "alwaysCharge",
    "priority",
    "effectivePriority",
    "chargePower",
    "chargeCurrents",
    "chargeVoltages",
    "offeredCurrent",
    "connected",
    "connectedDuration",
    "charging",
    "chargerStatusReason",
    "enabled",
    "vehicleName",
    "vehicleTitle",
    "vehicleSoc",
    "vehicleLimitSoc",
    "vehicleRange",
    "vehicleOdometer",
    "vehicleClimaterActive",
    "vehicleDetectionActive",
    "vehicleWelcomeActive",
    "minSoc",
    "effectiveMinSoc",
    "limitSoc",
    "effectiveLimitSoc",
    "limitEnergy",
    "chargedEnergy",
    "chargeDuration",
    "chargeRemainingEnergy",
    "chargeRemainingDuration",
    "chargeTotalImport",
    "sessionEnergy",
    "sessionPrice",
    "sessionPricePerKWh",
    "sessionCo2PerKWh",
    "sessionSolarPercentage",
    "minCurrent",
    "maxCurrent",
    "effectiveMinCurrent",
    "effectiveMaxCurrent",
    "phasesConfigured",
    "phasesActive",
    "pvAction",
    "pvRemaining",
    "enableThreshold",
    "disableThreshold",
    "enableDelay",
    "disableDelay",
    "batteryBoost",
    "batteryBoostLimit",
    "planActive",
    "planTime",
    "planSoc",
    "planEnergy",
    "planOverrun",
    "planProjectedStart",
    "planProjectedEnd",
    "effectivePlanTime",
    "effectivePlanSoc",
    "smartCostActive",
    "smartCostLimit",
    "smartCostNextStart",
    "smartFeedInPriorityActive",
    "smartFeedInPriorityLimit",
    "smartFeedInPriorityNextStart",
];

pub(super) struct GetStateTool {
    pub(super) client: EvccClient,
}

#[async_trait]
impl ToolHandler for GetStateTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_state".to_string(),
            description: "Get a fixed set of evcc site, battery, PV, grid, and loadpoint fields."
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
        let state = self.client.state().await?;
        project_named_list(state, "loadpoints", LOADPOINT_FIELDS, STATE_FIELDS)
    }
}

/// A share from 0 to 1 in percent. evcc calls it `greenShare...`, and `autarky...` since 0.321.
fn share_pct(state: &Value, names: [&str; 2]) -> Value {
    let share = names.iter().find_map(|name| state[*name].as_f64());
    share.map_or(Value::Null, |share| json!((share * 1000.0).round() / 10.0))
}

pub(super) struct GetEnergySummaryTool {
    pub(super) client: EvccClient,
}

#[async_trait]
impl ToolHandler for GetEnergySummaryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_energy_summary".to_string(),
            description: "Get a compact energy and EV charging overview (PV W, grid W, home W, battery SoC/W, loadpoints, smart cost). effective_plan_soc_pct is the goal of the plan in use, 0 without one."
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
        let mut state = self.client.state().await?;

        let loadpoints: Vec<Value> = take_list(state["loadpoints"].take(), "", "loadpoints")
            .map(|list| {
                list.into_iter()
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
                            "always_charge": lp.get("alwaysCharge").cloned().unwrap_or(Value::Null),
                            "charge_power_w": lp.get("chargePower").cloned().unwrap_or_else(|| json!(0)),
                            "connected": lp.get("connected").and_then(|v| v.as_bool()).unwrap_or(false),
                            "charging": lp.get("charging").and_then(|v| v.as_bool()).unwrap_or(false),
                            "enabled": lp.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                            "vehicle_name": vehicle_name,
                            "vehicle_soc_pct": lp.get("vehicleSoc").cloned().unwrap_or(Value::Null),
                            "vehicle_range_km": lp.get("vehicleRange").cloned().unwrap_or(Value::Null),
                            "limit_soc_pct": lp.get("limitSoc").cloned().unwrap_or(Value::Null),
                            "effective_limit_soc_pct": lp.get("effectiveLimitSoc").cloned().unwrap_or(Value::Null),
                            "effective_plan_soc_pct": lp.get("effectivePlanSoc").cloned().unwrap_or(Value::Null),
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
            })?;

        let mut summary = json!({
            "site_title": state.get("siteTitle").cloned().unwrap_or(Value::Null),
            "evcc_version": state.get("version").cloned().unwrap_or(Value::Null),
            "currency": state.get("currency").cloned().unwrap_or(Value::Null),
            "pv_power_w": extract_pv_power(&state),
            "grid_power_w": extract_grid_power(&state),
            "home_power_w": state.get("homePower").cloned().unwrap_or_else(|| json!(0)),
            "green_share_home_pct": share_pct(&state, ["greenShareHome", "autarkyHome"]),
            "green_share_loadpoints_pct": share_pct(&state, ["greenShareLoadpoints", "autarkyLoadpoints"]),
            "battery": Value::Object(extract_battery_overview(&state)),
            "smart_cost_type": state.get("smartCostType").cloned().unwrap_or(Value::Null),
            "smart_cost_available": state.get("smartCostAvailable").and_then(|v| v.as_bool()).unwrap_or(false),
            "tariff_grid": state.get("tariffGrid").cloned().unwrap_or(Value::Null),
            "tariff_feedin": state.get("tariffFeedIn").cloned().unwrap_or(Value::Null),
            "tariff_co2": state.get("tariffCo2").cloned().unwrap_or(Value::Null),
        });
        summary["loadpoints"] = loadpoints.into();
        Ok(summary)
    }
}

pub(super) struct ListLoadpointsTool {
    pub(super) client: EvccClient,
}

#[async_trait]
impl ToolHandler for ListLoadpointsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_loadpoints".to_string(),
            description: "List all configured evcc loadpoints with 1-based IDs, their status, limits and plan."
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
        let state = self.client.state().await?;

        let items: Vec<Value> = take_list(state, "/loadpoints", "loadpoints")?
            .into_iter()
            .enumerate()
            .map(|(idx, lp)| {
                let mut item = project(lp, LOADPOINT_FIELDS);
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("id".to_string(), json!(idx + 1));
                }
                item
            })
            .collect();

        let count = items.len();
        Ok(Value::from_iter([
            ("count", Value::from(count)),
            ("loadpoints", items.into()),
        ]))
    }
}

pub(super) struct ListVehiclesTool {
    pub(super) client: EvccClient,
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
        let state = self.client.state().await?;

        let items: Vec<Value> = state
            .get("vehicles")
            .and_then(|v| v.as_object())
            .map(|obj| {
                obj.iter()
                    .filter(|(_, cfg)| cfg.is_object())
                    .map(|(name, cfg)| {
                        let mut item = project(
                            cfg.clone(),
                            &[
                                "title",
                                "capacity",
                                "soc",
                                "range",
                                "limitSoc",
                                "minSoc",
                                "targetSoc",
                                "minCurrent",
                                "maxCurrent",
                                "phases",
                                "mode",
                                "priority",
                                "features",
                                "repeatingPlans.{active,soc,time,tz,weekdays}",
                                "plan.{soc,time}",
                            ],
                        );
                        if let Some(obj) = item.as_object_mut() {
                            obj.insert("name".to_string(), Value::String(name.clone()));
                        }
                        item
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

pub(super) struct ListSessionsTool {
    pub(super) client: EvccClient,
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
        let year = opt_i64(&args, "year")?.map(validate_year).transpose()?;
        let month = opt_i64(&args, "month")?.map(validate_month).transpose()?;
        if month.is_some() && year.is_none() {
            return Err(McpError::Validation(
                "year is required when month is specified".to_string(),
            ));
        }
        let limit = match opt_i64(&args, "limit")? {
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
        let sessions = take_list(raw.unwrap_or_default(), "", "sessions")?;
        let total = sessions.len();
        let slice: Vec<Value> = sessions.into_iter().take(limit).collect();
        let projected = project(
            Value::Array(slice),
            &[
                "id",
                "created",
                "finished",
                "chargedEnergy",
                "chargeDuration",
                "vehicle",
                "odometer",
                "meterStart",
                "meterStop",
                "socStart",
                "socEnd",
                "addedRange",
                "price",
                "pricePerKWh",
                "referencePricePerKWh",
                "co2PerKWh",
                "referenceCo2PerKWh",
                "solarPercentage",
                "loadpoint",
            ],
        );

        Ok(json!({
            "total": total,
            "returned": projected.as_array().map(|a| a.len()).unwrap_or(0),
            "sessions": projected,
        }))
    }
}

pub(super) struct GetTariffsTool {
    pub(super) client: EvccClient,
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
                Some(data) if data.get("rates").is_none() => return Err(not_there("rates")),
                Some(data) => {
                    let fields = [
                        "rates.{start,end,value,price}",
                        "type",
                        "price",
                        "unit",
                        "currency",
                    ];
                    let shown = [("available", true.into()), ("data", project(data, &fields))];
                    results.insert(t.to_string(), Value::from_iter(shown));
                }
            }
        }
        Ok(Value::Object(results))
    }
}

pub(super) struct GetBatterySettingsTool {
    pub(super) client: EvccClient,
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
        let state = self.client.state().await?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_is_shown_in_percent_under_both_names() {
        for (state, percent) in [
            (json!({ "greenShareHome": 0.4 }), json!(40.0)),
            (json!({ "autarkyHome": 0.855 }), json!(85.5)),
            (json!({ "homePower": 1 }), Value::Null),
        ] {
            let shown = share_pct(&state, ["greenShareHome", "autarkyHome"]);
            assert_eq!(shown, percent, "{state}");
        }
    }
}
