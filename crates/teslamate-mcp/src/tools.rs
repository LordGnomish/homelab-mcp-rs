use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::client::TeslaMateClient;

fn opt_i32(args: &Value, key: &str) -> Result<Option<i32>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_i64()
                .ok_or_else(|| McpError::Validation(format!("'{key}' must be an integer")))?;
            i32::try_from(n)
                .map(Some)
                .map_err(|_| McpError::Validation(format!("'{key}' out of 32-bit integer range")))
        }
    }
}

fn req_pos_i32(args: &Value, key: &str) -> Result<i32, McpError> {
    let n = opt_i32(args, key)?
        .ok_or_else(|| McpError::Validation(format!("Missing required integer '{key}'")))?;
    if n <= 0 {
        return Err(McpError::Validation(format!(
            "'{key}' must be a positive integer"
        )));
    }
    Ok(n)
}

fn opt_pos_i32(args: &Value, key: &str) -> Result<Option<i32>, McpError> {
    match opt_i32(args, key)? {
        None => Ok(None),
        Some(n) if n > 0 => Ok(Some(n)),
        Some(_) => Err(McpError::Validation(format!(
            "'{key}' must be a positive integer"
        ))),
    }
}

fn clamp_i32(args: &Value, key: &str, default: i32, min: i32, max: i32) -> Result<i32, McpError> {
    let val = opt_i32(args, key)?.unwrap_or(default);
    if !(min..=max).contains(&val) {
        return Err(McpError::Validation(format!(
            "'{key}' must be between {min} and {max}"
        )));
    }
    Ok(val)
}

fn map_db_err(e: sqlx::Error) -> McpError {
    crate::client::sanitize_db_error("query", &e)
}

fn invalid_data(field: &str) -> McpError {
    McpError::Upstream {
        status: 502,
        message: format!("TeslaMate returned missing or invalid {field}"),
    }
}

fn efficiency_wh_per_km(row: &PgRow) -> Result<f64, McpError> {
    let field = "efficiency in kWh/km";
    let kwh_per_km = row
        .try_get::<Option<f64>, _>("efficiency")
        .map_err(|_| invalid_data(field))?
        .ok_or_else(|| invalid_data(field))?;
    if !kwh_per_km.is_finite() || kwh_per_km <= 0.0 {
        return Err(invalid_data(field));
    }
    let wh_per_km = kwh_per_km * 1000.0;
    if !wh_per_km.is_finite() {
        return Err(invalid_data(field));
    }
    Ok(wh_per_km)
}

fn battery_level(row: &PgRow, column: &str) -> Result<i16, McpError> {
    let value = row
        .try_get::<Option<i16>, _>(column)
        .map_err(|_| invalid_data(column))?
        .ok_or_else(|| invalid_data(column))?;
    if !(0..=100).contains(&value) {
        return Err(invalid_data(column));
    }
    Ok(value)
}

fn interval_hours(row: &PgRow) -> Result<f64, McpError> {
    let field = "parked interval hours";
    let hours = row
        .try_get::<Option<f64>, _>("hours")
        .map_err(|_| invalid_data(field))?
        .ok_or_else(|| invalid_data(field))?;
    if !hours.is_finite() || hours <= 0.0 {
        return Err(invalid_data(field));
    }
    Ok(hours)
}

fn required_flag(row: &PgRow, column: &str) -> Result<bool, McpError> {
    row.try_get::<bool, _>(column)
        .map_err(|_| invalid_data(column))
}

// 1. list_cars
struct ListCarsTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for ListCarsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_cars".to_string(),
            description: concat!(
                "List all vehicles tracked in TeslaMate with latest odometer and efficiency. ",
                "efficiency_wh_per_km converts cars.efficiency from kWh/km to Wh/km; ",
                "missing or invalid efficiency is an error."
            )
            .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let rows = sqlx::query(
            r#"
            SELECT
                c.id::int4 AS id,
                c.name,
                c.model,
                c.trim_badging,
                c.efficiency::double precision AS efficiency,
                (SELECT p.odometer::double precision FROM positions p WHERE p.car_id = c.id ORDER BY p.date DESC LIMIT 1) AS odometer_km,
                (SELECT p.battery_level FROM positions p WHERE p.car_id = c.id ORDER BY p.date DESC LIMIT 1) AS battery_level
            FROM cars c
            ORDER BY c.id ASC
            "#,
        )
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let cars: Result<Vec<Value>, McpError> = rows
            .into_iter()
            .map(|r| {
                Ok(json!({
                    "id": r.try_get::<i32, _>("id").unwrap_or(0),
                    "name": r.try_get::<Option<String>, _>("name").unwrap_or(None),
                    "model": r.try_get::<Option<String>, _>("model").unwrap_or(None),
                    "trim_badging": r.try_get::<Option<String>, _>("trim_badging").unwrap_or(None),
                    "efficiency_wh_per_km": efficiency_wh_per_km(&r)?,
                    "odometer_km": r.try_get::<Option<f64>, _>("odometer_km").unwrap_or(None),
                    "battery_level_pct": r.try_get::<Option<i16>, _>("battery_level").unwrap_or(None),
                }))
            })
            .collect();
        let cars = cars?;
        Ok(json!({ "count": cars.len(), "cars": cars }))
    }
}

// 2. get_car_status
struct GetCarStatusTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetCarStatusTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_car_status".to_string(),
            description:
                "Get latest telemetry snapshot for a vehicle (SoC, ranges, state, temps, odometer)."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 }
                },
                "required": ["car_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = req_pos_i32(&args, "car_id")?;
        let row = sqlx::query(
            r#"
            SELECT
                c.id::int4 AS id,
                c.name,
                c.model,
                p.battery_level,
                p.usable_battery_level,
                p.rated_battery_range_km::double precision AS rated_range_km,
                p.est_battery_range_km::double precision AS est_range_km,
                p.odometer::double precision AS odometer_km,
                p.outside_temp::double precision AS outside_temp_c,
                p.inside_temp::double precision AS inside_temp_c,
                p.latitude::double precision AS latitude,
                p.longitude::double precision AS longitude,
                to_char(p.date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS recorded_at_utc,
                (SELECT s.state::text FROM states s WHERE s.car_id = c.id ORDER BY s.start_date DESC LIMIT 1) AS current_state
            FROM cars c
            LEFT JOIN LATERAL (
                SELECT * FROM positions WHERE car_id = c.id ORDER BY date DESC LIMIT 1
            ) p ON TRUE
            WHERE c.id = $1
            "#,
        )
        .bind(car_id)
        .fetch_optional(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let r = row.ok_or_else(|| McpError::NotFound(format!("car_id {car_id} not found")))?;
        Ok(json!({
            "car_id": r.try_get::<i32, _>("id").unwrap_or(car_id),
            "name": r.try_get::<Option<String>, _>("name").unwrap_or(None),
            "model": r.try_get::<Option<String>, _>("model").unwrap_or(None),
            "state": r.try_get::<Option<String>, _>("current_state").unwrap_or(None),
            "battery_level_pct": r.try_get::<Option<i16>, _>("battery_level").unwrap_or(None),
            "usable_battery_level_pct": r.try_get::<Option<i16>, _>("usable_battery_level").unwrap_or(None),
            "rated_range_km": r.try_get::<Option<f64>, _>("rated_range_km").unwrap_or(None),
            "est_range_km": r.try_get::<Option<f64>, _>("est_range_km").unwrap_or(None),
            "odometer_km": r.try_get::<Option<f64>, _>("odometer_km").unwrap_or(None),
            "outside_temp_c": r.try_get::<Option<f64>, _>("outside_temp_c").unwrap_or(None),
            "inside_temp_c": r.try_get::<Option<f64>, _>("inside_temp_c").unwrap_or(None),
            "latitude": r.try_get::<Option<f64>, _>("latitude").unwrap_or(None),
            "longitude": r.try_get::<Option<f64>, _>("longitude").unwrap_or(None),
            "recorded_at_utc": r.try_get::<Option<String>, _>("recorded_at_utc").unwrap_or(None),
        }))
    }
}

// 3. list_drives
struct ListDrivesTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for ListDrivesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_drives".to_string(),
            description:
                "List recent drives for a car with distance, duration, speed, and temperature."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = opt_pos_i32(&args, "car_id")?;
        let limit = clamp_i32(&args, "limit", 20, 1, 200)?;

        let rows = sqlx::query(
            r#"
            SELECT
                d.id,
                d.car_id::int4 AS car_id,
                to_char(d.start_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS start_utc,
                to_char(d.end_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS end_utc,
                d.distance::double precision AS distance_km,
                d.duration_min,
                d.speed_max,
                d.outside_temp_avg::double precision AS outside_temp_avg_c,
                d.start_rated_range_km::double precision AS start_range_km,
                d.end_rated_range_km::double precision AS end_range_km
            FROM drives d
            WHERE ($1::int IS NULL OR d.car_id = $1)
            ORDER BY d.start_date DESC
            LIMIT $2
            "#,
        )
        .bind(car_id)
        .bind(limit)
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let drives: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.try_get::<i32, _>("id").unwrap_or(0),
                    "car_id": r.try_get::<i32, _>("car_id").unwrap_or(0),
                    "start_utc": r.try_get::<Option<String>, _>("start_utc").unwrap_or(None),
                    "end_utc": r.try_get::<Option<String>, _>("end_utc").unwrap_or(None),
                    "distance_km": r.try_get::<Option<f64>, _>("distance_km").unwrap_or(None),
                    "duration_min": r.try_get::<Option<i16>, _>("duration_min").unwrap_or(None),
                    "speed_max_kmh": r.try_get::<Option<i16>, _>("speed_max").unwrap_or(None),
                    "outside_temp_avg_c": r.try_get::<Option<f64>, _>("outside_temp_avg_c").unwrap_or(None),
                    "start_range_km": r.try_get::<Option<f64>, _>("start_range_km").unwrap_or(None),
                    "end_range_km": r.try_get::<Option<f64>, _>("end_range_km").unwrap_or(None),
                })
            })
            .collect();
        Ok(json!({ "count": drives.len(), "drives": drives }))
    }
}

// 4. get_drive_details
struct GetDriveDetailsTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetDriveDetailsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_drive_details".to_string(),
            description: "Get detailed telemetry summary for a single drive_id.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "drive_id": { "type": "integer", "minimum": 1 }
                },
                "required": ["drive_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let drive_id = req_pos_i32(&args, "drive_id")?;
        let row = sqlx::query(
            r#"
            SELECT
                d.id,
                d.car_id::int4 AS car_id,
                to_char(d.start_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS start_utc,
                to_char(d.end_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS end_utc,
                d.distance::double precision AS distance_km,
                d.duration_min,
                d.speed_max,
                d.power_max,
                d.power_min,
                d.outside_temp_avg::double precision AS outside_temp_avg_c,
                d.inside_temp_avg::double precision AS inside_temp_avg_c,
                d.ascent::int4 AS ascent,
                d.descent::int4 AS descent,
                d.start_km::double precision AS start_odometer_km,
                d.end_km::double precision AS end_odometer_km
            FROM drives d
            WHERE d.id = $1
            "#,
        )
        .bind(drive_id)
        .fetch_optional(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let r = row.ok_or_else(|| McpError::NotFound(format!("drive_id {drive_id} not found")))?;
        Ok(json!({
            "id": r.try_get::<i32, _>("id").unwrap_or(drive_id),
            "car_id": r.try_get::<i32, _>("car_id").unwrap_or(0),
            "start_utc": r.try_get::<Option<String>, _>("start_utc").unwrap_or(None),
            "end_utc": r.try_get::<Option<String>, _>("end_utc").unwrap_or(None),
            "distance_km": r.try_get::<Option<f64>, _>("distance_km").unwrap_or(None),
            "duration_min": r.try_get::<Option<i16>, _>("duration_min").unwrap_or(None),
            "speed_max_kmh": r.try_get::<Option<i16>, _>("speed_max").unwrap_or(None),
            "power_max_kw": r.try_get::<Option<i16>, _>("power_max").unwrap_or(None),
            "power_min_kw": r.try_get::<Option<i16>, _>("power_min").unwrap_or(None),
            "outside_temp_avg_c": r.try_get::<Option<f64>, _>("outside_temp_avg_c").unwrap_or(None),
            "inside_temp_avg_c": r.try_get::<Option<f64>, _>("inside_temp_avg_c").unwrap_or(None),
            "ascent_m": r.try_get::<Option<i32>, _>("ascent").unwrap_or(None),
            "descent_m": r.try_get::<Option<i32>, _>("descent").unwrap_or(None),
            "start_odometer_km": r.try_get::<Option<f64>, _>("start_odometer_km").unwrap_or(None),
            "end_odometer_km": r.try_get::<Option<f64>, _>("end_odometer_km").unwrap_or(None),
        }))
    }
}

// 5. list_charges
struct ListChargesTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for ListChargesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_charges".to_string(),
            description:
                "List recent charging sessions with kWh added/used, SoC, duration, and cost."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = opt_pos_i32(&args, "car_id")?;
        let limit = clamp_i32(&args, "limit", 20, 1, 200)?;

        let rows = sqlx::query(
            r#"
            SELECT
                cp.id,
                cp.car_id::int4 AS car_id,
                to_char(cp.start_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS start_utc,
                to_char(cp.end_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS end_utc,
                cp.charge_energy_added::double precision AS kwh_added,
                cp.charge_energy_used::double precision AS kwh_used,
                cp.start_battery_level,
                cp.end_battery_level,
                cp.duration_min,
                cp.cost::double precision AS cost,
                g.name AS geofence_name
            FROM charging_processes cp
            LEFT JOIN geofences g ON g.id = cp.geofence_id
            WHERE ($1::int IS NULL OR cp.car_id = $1)
            ORDER BY cp.start_date DESC
            LIMIT $2
            "#,
        )
        .bind(car_id)
        .bind(limit)
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let charges: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.try_get::<i32, _>("id").unwrap_or(0),
                    "car_id": r.try_get::<i32, _>("car_id").unwrap_or(0),
                    "start_utc": r.try_get::<Option<String>, _>("start_utc").unwrap_or(None),
                    "end_utc": r.try_get::<Option<String>, _>("end_utc").unwrap_or(None),
                    "kwh_added": r.try_get::<Option<f64>, _>("kwh_added").unwrap_or(None),
                    "kwh_used": r.try_get::<Option<f64>, _>("kwh_used").unwrap_or(None),
                    "start_battery_level": r.try_get::<Option<i16>, _>("start_battery_level").unwrap_or(None),
                    "end_battery_level": r.try_get::<Option<i16>, _>("end_battery_level").unwrap_or(None),
                    "duration_min": r.try_get::<Option<i16>, _>("duration_min").unwrap_or(None),
                    "cost": r.try_get::<Option<f64>, _>("cost").unwrap_or(None),
                    "geofence_name": r.try_get::<Option<String>, _>("geofence_name").unwrap_or(None),
                })
            })
            .collect();
        Ok(json!({ "count": charges.len(), "charges": charges }))
    }
}

// 6. get_battery_health
struct GetBatteryHealthTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetBatteryHealthTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_battery_health".to_string(),
            description:
                "Analyze battery capacity/degradation from charging_processes and positions."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 }
                },
                "required": ["car_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = req_pos_i32(&args, "car_id")?;
        let row = sqlx::query(
            r#"
            SELECT
                COUNT(*)::bigint AS total_charges,
                COALESCE(SUM(charge_energy_added), 0)::double precision AS total_kwh_added,
                MAX(end_rated_range_km)::double precision AS max_rated_range_km,
                AVG(CASE WHEN end_battery_level > 0 THEN (end_rated_range_km * 100.0 / end_battery_level) END)::double precision AS avg_100pct_rated_range_km
            FROM charging_processes
            WHERE car_id = $1 AND end_battery_level >= 50
            "#,
        )
        .bind(car_id)
        .fetch_one(self.0.pool())
        .await
        .map_err(map_db_err)?;

        Ok(json!({
            "car_id": car_id,
            "total_charges_over_50pct": row.try_get::<i64, _>("total_charges").unwrap_or(0),
            "total_kwh_added": row.try_get::<f64, _>("total_kwh_added").unwrap_or(0.0),
            "max_rated_range_km": row.try_get::<Option<f64>, _>("max_rated_range_km").unwrap_or(None),
            "avg_projected_100pct_range_km": row.try_get::<Option<f64>, _>("avg_100pct_rated_range_km").unwrap_or(None),
        }))
    }
}

// 7. get_efficiency_stats
struct GetEfficiencyStatsTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetEfficiencyStatsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_efficiency_stats".to_string(),
            description: "Get driving efficiency breakdown over the past N days (1..=365)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 },
                    "days": { "type": "integer", "minimum": 1, "maximum": 365, "default": 30 }
                },
                "required": ["car_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = req_pos_i32(&args, "car_id")?;
        let days = clamp_i32(&args, "days", 30, 1, 365)?;

        let row = sqlx::query(
            r#"
            WITH clock AS (
                SELECT COALESCE($3::timestamptz, NOW()) AT TIME ZONE 'UTC' AS evaluated_at
            )
            SELECT
                COUNT(*)::bigint AS drive_count,
                COALESCE(SUM(distance), 0)::double precision AS total_km,
                COALESCE(SUM(start_rated_range_km - end_rated_range_km), 0)::double precision AS rated_range_used_km,
                AVG(outside_temp_avg)::double precision AS avg_outside_temp_c
            FROM drives
            CROSS JOIN clock
            WHERE car_id = $1
              AND start_date >= clock.evaluated_at - make_interval(days => $2)
              AND start_date <= clock.evaluated_at
              AND distance > 0.5
            "#,
        )
        .bind(car_id)
        .bind(days)
        .bind(self.0.evaluation_time_utc())
        .fetch_one(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let total_km = row.try_get::<f64, _>("total_km").unwrap_or(0.0);
        let range_used = row.try_get::<f64, _>("rated_range_used_km").unwrap_or(0.0);
        let efficiency_ratio = if range_used > 0.0 {
            Some((total_km / range_used) * 100.0)
        } else {
            None
        };

        Ok(json!({
            "car_id": car_id,
            "days": days,
            "drive_count": row.try_get::<i64, _>("drive_count").unwrap_or(0),
            "total_km": total_km,
            "rated_range_used_km": range_used,
            "efficiency_pct": efficiency_ratio,
            "avg_outside_temp_c": row.try_get::<Option<f64>, _>("avg_outside_temp_c").unwrap_or(None),
        }))
    }
}

// 8. get_vampire_drain
struct GetVampireDrainTool(Arc<TeslaMateClient>);

#[derive(Default)]
struct DrainTotal {
    intervals: i64,
    total_hours: f64,
    battery_loss_pct: i64,
}

#[async_trait]
impl ToolHandler for GetVampireDrainTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_vampire_drain".to_string(),
            description: concat!(
                "Analyze drain over the past N days (1..=365), clipped to the requested window. ",
                "Connectivity states are split around actual half-open drive, charging, and update intervals; ",
                "open activity continues to evaluation time and zero-length activity is a no-op. ",
                "battery_loss_pct is signed net percentage points: positive is loss and negative is gain. ",
                "Each remaining half-open segment needs distinct samples inside it, at most 15 minutes from ",
                "both boundaries, ordered by timestamp and position id. Invalid intervals, overlapping states, ",
                "future interval ends, and stale or missing samples are errors."
            )
            .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 },
                    "days": { "type": "integer", "minimum": 1, "maximum": 365, "default": 30 }
                },
                "required": ["car_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = req_pos_i32(&args, "car_id")?;
        let days = clamp_i32(&args, "days", 30, 1, 365)?;

        let rows = sqlx::query(
            r#"
            WITH clock AS (
                SELECT COALESCE($3::timestamptz, NOW()) AT TIME ZONE 'UTC' AS evaluated_at
            ),
            bounds AS (
                SELECT
                    evaluated_at,
                    evaluated_at - make_interval(days => $2) AS window_start
                FROM clock
            ),
            activities AS (
                SELECT d.car_id, d.start_date, d.end_date FROM drives d
                UNION ALL
                SELECT c.car_id, c.start_date, c.end_date FROM charging_processes c
                UNION ALL
                SELECT u.car_id, u.start_date, u.end_date FROM updates u
            ),
            activity_intervals AS (
                SELECT
                    a.car_id,
                    a.start_date,
                    LEAST(COALESCE(a.end_date, w.evaluated_at), w.evaluated_at) AS end_date
                FROM activities a
                CROSS JOIN bounds w
                WHERE a.car_id = $1
                  AND (a.end_date IS NULL OR a.end_date > a.start_date)
                  AND a.start_date < w.evaluated_at
                  AND COALESCE(a.end_date, w.evaluated_at) > w.window_start
            ),
            activity_issues AS (
                SELECT
                    a.car_id,
                    BOOL_OR(
                        a.end_date IS NOT NULL
                        AND (a.end_date < a.start_date OR a.end_date > w.evaluated_at)
                    ) AS has_invalid_activity
                FROM activities a
                CROSS JOIN bounds w
                WHERE a.car_id = $1
                  AND a.start_date < w.evaluated_at
                  AND (
                      a.start_date >= w.window_start
                      OR COALESCE(a.end_date, w.evaluated_at) > w.window_start
                  )
                GROUP BY a.car_id
            ),
            connectivity_issues AS (
                SELECT
                    s.car_id,
                    BOOL_OR(
                        (s.end_date IS NOT NULL AND s.end_date < s.start_date)
                        OR s.end_date > w.evaluated_at
                        OR EXISTS (
                            SELECT 1
                            FROM states other
                            WHERE other.car_id = s.car_id
                              AND other.id <> s.id
                              AND other.start_date < LEAST(COALESCE(s.end_date, w.evaluated_at), w.evaluated_at)
                              AND COALESCE(other.end_date, w.evaluated_at) > GREATEST(s.start_date, w.window_start)
                        )
                    ) AS has_invalid_connectivity
                FROM states s
                CROSS JOIN bounds w
                WHERE s.car_id = $1
                  AND s.state IN ('asleep', 'online')
                  AND s.start_date < w.evaluated_at
                  AND (
                      s.start_date >= w.window_start
                      OR COALESCE(s.end_date, w.evaluated_at) > w.window_start
                  )
                GROUP BY s.car_id
            ),
            parked AS (
                SELECT
                    s.id,
                    s.car_id,
                    s.state::text AS state,
                    GREATEST(s.start_date, w.window_start) AS effective_start,
                    LEAST(COALESCE(s.end_date, w.evaluated_at), w.evaluated_at) AS effective_end
                FROM states s
                CROSS JOIN bounds w
                WHERE s.car_id = $1
                  AND s.state IN ('asleep', 'online')
                  AND s.start_date < w.evaluated_at
                  AND COALESCE(s.end_date, w.evaluated_at) > w.window_start
            ),
            parked_boundaries AS (
                SELECT
                    p.id,
                    p.car_id,
                    p.state,
                    b.boundary
                FROM parked p
                CROSS JOIN LATERAL (
                    SELECT p.effective_start AS boundary
                    UNION
                    SELECT p.effective_end
                    UNION
                    SELECT a.start_date
                    FROM activity_intervals a
                    WHERE a.car_id = p.car_id
                      AND a.start_date > p.effective_start
                      AND a.start_date < p.effective_end
                    UNION
                    SELECT a.end_date
                    FROM activity_intervals a
                    WHERE a.car_id = p.car_id
                      AND a.end_date > p.effective_start
                      AND a.end_date < p.effective_end
                ) b
            ),
            segments AS (
                SELECT
                    pb.id,
                    pb.car_id,
                    pb.state,
                    pb.boundary AS segment_start,
                    LEAD(pb.boundary) OVER (PARTITION BY pb.id ORDER BY pb.boundary) AS segment_end
                FROM parked_boundaries pb
            ),
            segment_rows AS (
                SELECT
                    'segment' AS row_kind,
                    s.state,
                    (EXTRACT(EPOCH FROM (s.segment_end - s.segment_start)) / 3600.0)::double precision AS hours,
                    start_sample.battery_level AS start_battery_level,
                    end_sample.battery_level AS end_battery_level,
                    COALESCE(start_sample.date > s.segment_start + INTERVAL '15 minutes', TRUE) AS start_sample_stale,
                    COALESCE(end_sample.date < s.segment_end - INTERVAL '15 minutes', TRUE) AS end_sample_stale,
                    COALESCE(end_sample.date <= start_sample.date, TRUE) AS insufficient_samples,
                    s.segment_start,
                    s.id
                FROM segments s
                LEFT JOIN LATERAL (
                    SELECT pos.date, pos.battery_level
                    FROM positions pos
                    WHERE pos.car_id = s.car_id
                      AND pos.date >= s.segment_start
                      AND pos.date < s.segment_end
                    ORDER BY pos.date ASC, pos.id ASC
                    LIMIT 1
                ) start_sample ON TRUE
                LEFT JOIN LATERAL (
                    SELECT pos.date, pos.battery_level
                    FROM positions pos
                    WHERE pos.car_id = s.car_id
                      AND pos.date >= s.segment_start
                      AND pos.date < s.segment_end
                    ORDER BY pos.date DESC, pos.id DESC
                    LIMIT 1
                ) end_sample ON TRUE
                WHERE s.segment_end IS NOT NULL
                  AND s.segment_end > s.segment_start
                  AND NOT EXISTS (
                      SELECT 1
                      FROM activity_intervals a
                      WHERE a.car_id = s.car_id
                        AND a.start_date < s.segment_end
                        AND a.end_date > s.segment_start
                  )
            )
            SELECT * FROM segment_rows
            UNION ALL
            SELECT
                'activity_issue' AS row_kind,
                NULL::text AS state,
                NULL::double precision AS hours,
                NULL::smallint AS start_battery_level,
                NULL::smallint AS end_battery_level,
                FALSE AS start_sample_stale,
                FALSE AS end_sample_stale,
                FALSE AS insufficient_samples,
                NULL::timestamp AS segment_start,
                NULL::bigint AS id
            FROM activity_issues i
            WHERE i.has_invalid_activity
            UNION ALL
            SELECT
                'connectivity_issue' AS row_kind,
                NULL::text AS state,
                NULL::double precision AS hours,
                NULL::smallint AS start_battery_level,
                NULL::smallint AS end_battery_level,
                FALSE AS start_sample_stale,
                FALSE AS end_sample_stale,
                FALSE AS insufficient_samples,
                NULL::timestamp AS segment_start,
                NULL::bigint AS id
            FROM connectivity_issues c
            WHERE c.has_invalid_connectivity
            ORDER BY row_kind ASC, segment_start ASC, id ASC
            "#,
        )
        .bind(car_id)
        .bind(days)
        .bind(self.0.evaluation_time_utc())
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let mut totals: BTreeMap<String, DrainTotal> = BTreeMap::new();
        for row in rows {
            let row_kind = row
                .try_get::<String, _>("row_kind")
                .map_err(|_| invalid_data("drain classification row"))?;
            if row_kind == "activity_issue" {
                return Err(invalid_data("drive, charging, or update interval"));
            }
            if row_kind == "connectivity_issue" {
                return Err(invalid_data("connectivity interval"));
            }
            if row_kind != "segment" {
                return Err(invalid_data("drain classification row"));
            }
            if required_flag(&row, "start_sample_stale")?
                || required_flag(&row, "end_sample_stale")?
            {
                return Err(invalid_data("stale parked boundary sample"));
            }
            if required_flag(&row, "insufficient_samples")? {
                return Err(invalid_data("distinct parked boundary samples"));
            }
            let state = row
                .try_get::<String, _>("state")
                .map_err(|_| invalid_data("parked state"))?;
            let hours = interval_hours(&row)?;
            let start = battery_level(&row, "start_battery_level")?;
            let end = battery_level(&row, "end_battery_level")?;
            let total = totals.entry(state).or_default();
            total.intervals = total
                .intervals
                .checked_add(1)
                .ok_or_else(|| invalid_data("parked interval count"))?;
            total.total_hours += hours;
            total.battery_loss_pct = total
                .battery_loss_pct
                .checked_add(i64::from(start) - i64::from(end))
                .ok_or_else(|| invalid_data("battery loss"))?;
            if !total.total_hours.is_finite() {
                return Err(invalid_data("total parked hours"));
            }
        }

        let mut totals: Vec<(String, DrainTotal)> = totals.into_iter().collect();
        totals.sort_by(|(state_a, a), (state_b, b)| {
            b.total_hours
                .total_cmp(&a.total_hours)
                .then_with(|| state_a.cmp(state_b))
        });
        let breakdown: Vec<Value> = totals
            .into_iter()
            .map(|(state, total)| {
                json!({
                    "state": state,
                    "intervals": total.intervals,
                    "total_hours": total.total_hours,
                    "battery_loss_pct": total.battery_loss_pct,
                })
            })
            .collect();

        Ok(json!({
            "car_id": car_id,
            "days": days,
            "battery_loss_semantics": "signed_net_percentage_points",
            "classification_contract": "states_minus_drive_charge_update_intervals_open_to_evaluation",
            "parked_states": breakdown,
        }))
    }
}

// 9. get_monthly_summary
struct GetMonthlySummaryTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetMonthlySummaryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_monthly_summary".to_string(),
            description:
                "Monthly rollup of km driven, drive count, kWh charged, and charging cost."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 },
                    "months": { "type": "integer", "minimum": 1, "maximum": 60, "default": 12 }
                },
                "required": ["car_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = req_pos_i32(&args, "car_id")?;
        let months = clamp_i32(&args, "months", 12, 1, 60)?;

        let rows = sqlx::query(
            r#"
            WITH clock AS (
                SELECT COALESCE($3::timestamptz, NOW()) AT TIME ZONE 'UTC' AS evaluated_at
            ),
            drive_m AS (
                SELECT
                    to_char(date_trunc('month', start_date), 'YYYY-MM') AS month,
                    COUNT(*)::bigint AS drives,
                    COALESCE(SUM(distance), 0)::double precision AS km_driven
                FROM drives
                CROSS JOIN clock
                WHERE car_id = $1
                  AND start_date >= clock.evaluated_at - make_interval(months => $2)
                  AND start_date <= clock.evaluated_at
                GROUP BY 1
            ),
            charge_m AS (
                SELECT
                    to_char(date_trunc('month', start_date), 'YYYY-MM') AS month,
                    COUNT(*)::bigint AS charges,
                    COALESCE(SUM(charge_energy_added), 0)::double precision AS kwh_added,
                    COALESCE(SUM(cost), 0)::double precision AS total_cost
                FROM charging_processes
                CROSS JOIN clock
                WHERE car_id = $1
                  AND start_date >= clock.evaluated_at - make_interval(months => $2)
                  AND start_date <= clock.evaluated_at
                GROUP BY 1
            )
            SELECT
                COALESCE(d.month, c.month) AS month,
                COALESCE(d.drives, 0) AS drives,
                COALESCE(d.km_driven, 0.0) AS km_driven,
                COALESCE(c.charges, 0) AS charges,
                COALESCE(c.kwh_added, 0.0) AS kwh_added,
                COALESCE(c.total_cost, 0.0) AS total_cost
            FROM drive_m d
            FULL OUTER JOIN charge_m c ON d.month = c.month
            ORDER BY month DESC
            "#,
        )
        .bind(car_id)
        .bind(months)
        .bind(self.0.evaluation_time_utc())
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let summary: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "month": r.try_get::<String, _>("month").unwrap_or_default(),
                    "drives": r.try_get::<i64, _>("drives").unwrap_or(0),
                    "km_driven": r.try_get::<f64, _>("km_driven").unwrap_or(0.0),
                    "charges": r.try_get::<i64, _>("charges").unwrap_or(0),
                    "kwh_added": r.try_get::<f64, _>("kwh_added").unwrap_or(0.0),
                    "total_cost": r.try_get::<f64, _>("total_cost").unwrap_or(0.0),
                })
            })
            .collect();

        Ok(json!({ "car_id": car_id, "months": months, "summary": summary }))
    }
}

// 10. list_geofences
struct ListGeofencesTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for ListGeofencesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_geofences".to_string(),
            description:
                "List saved TeslaMate geofences with coordinates, radius, and cost per kWh."
                    .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let rows = sqlx::query(
            r#"
            SELECT
                id,
                name,
                latitude::double precision AS latitude,
                longitude::double precision AS longitude,
                radius,
                cost_per_unit::double precision AS cost_per_unit
            FROM geofences
            ORDER BY name ASC
            "#,
        )
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let geofences: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.try_get::<i32, _>("id").unwrap_or(0),
                    "name": r.try_get::<String, _>("name").unwrap_or_default(),
                    "latitude": r.try_get::<Option<f64>, _>("latitude").unwrap_or(None),
                    "longitude": r.try_get::<Option<f64>, _>("longitude").unwrap_or(None),
                    "radius_m": r.try_get::<Option<i16>, _>("radius").unwrap_or(None),
                    "cost_per_unit": r.try_get::<Option<f64>, _>("cost_per_unit").unwrap_or(None),
                })
            })
            .collect();

        Ok(json!({ "count": geofences.len(), "geofences": geofences }))
    }
}

// 11. list_software_updates
struct ListSoftwareUpdatesTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for ListSoftwareUpdatesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_software_updates".to_string(),
            description: "List Tesla software update history recorded by TeslaMate.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "car_id": { "type": "integer", "minimum": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let car_id = opt_pos_i32(&args, "car_id")?;
        let limit = clamp_i32(&args, "limit", 25, 1, 100)?;

        let rows = sqlx::query(
            r#"
            SELECT
                id,
                car_id::int4 AS car_id,
                version,
                to_char(start_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS start_utc,
                to_char(end_date AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS end_utc
            FROM updates
            WHERE ($1::int IS NULL OR car_id = $1)
            ORDER BY start_date DESC
            LIMIT $2
            "#,
        )
        .bind(car_id)
        .bind(limit)
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let updates: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.try_get::<i32, _>("id").unwrap_or(0),
                    "car_id": r.try_get::<i32, _>("car_id").unwrap_or(0),
                    "version": r.try_get::<Option<String>, _>("version").unwrap_or(None),
                    "start_utc": r.try_get::<Option<String>, _>("start_utc").unwrap_or(None),
                    "end_utc": r.try_get::<Option<String>, _>("end_utc").unwrap_or(None),
                })
            })
            .collect();

        Ok(json!({ "count": updates.len(), "updates": updates }))
    }
}

// 12. get_teslamate_health
struct GetTeslamateHealthTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetTeslamateHealthTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_teslamate_health".to_string(),
            description: concat!(
                "Return TeslaMate DB health, row counts, and latest timestamps. ",
                "can_change_data is a narrow diagnostic of direct role DML, table ownership/DDL, ",
                "and database/schema CREATE privileges, independently of transaction read-only mode. ",
                "It is not comprehensive proof of database read-only enforcement."
            )
            .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let mut info = self.0.db_health().await?;
        if let Some(obj) = info.as_object_mut() {
            obj.insert(
                "configured_statement_timeout_ms".to_string(),
                json!(self.0.statement_timeout_ms()),
            );
        }
        Ok(info)
    }
}

pub fn register_all(registry: &mut ToolRegistry, client: Arc<TeslaMateClient>) {
    registry.register(ListCarsTool(Arc::clone(&client)));
    registry.register(GetCarStatusTool(Arc::clone(&client)));
    registry.register(ListDrivesTool(Arc::clone(&client)));
    registry.register(GetDriveDetailsTool(Arc::clone(&client)));
    registry.register(ListChargesTool(Arc::clone(&client)));
    registry.register(GetBatteryHealthTool(Arc::clone(&client)));
    registry.register(GetEfficiencyStatsTool(Arc::clone(&client)));
    registry.register(GetVampireDrainTool(Arc::clone(&client)));
    registry.register(GetMonthlySummaryTool(Arc::clone(&client)));
    registry.register(ListGeofencesTool(Arc::clone(&client)));
    registry.register(ListSoftwareUpdatesTool(Arc::clone(&client)));
    registry.register(GetTeslamateHealthTool(client));
}
