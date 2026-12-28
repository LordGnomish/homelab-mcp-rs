use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use serde_json::{json, Value};

use crate::client::{get, TeslaMateClient};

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

// 1. list_cars
struct ListCarsTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for ListCarsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_cars".to_string(),
            description: concat!(
                "List all vehicles tracked in TeslaMate with latest odometer and efficiency. ",
                "The efficiency is null until TeslaMate has seen enough charges of the car."
            )
            .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        // While the car drives, most positions have no range. TeslaMate has an index of the others,
        // without it a query for the newest one reads the whole table.
        let rows = sqlx::query(
            r#"
            SELECT
                c.id::int4 AS id,
                c.name,
                c.model,
                c.trim_badging,
                ROUND((c.efficiency * 1000)::numeric, 1)::double precision AS efficiency_wh_per_km, -- it is in kWh per km
                (SELECT p.odometer::double precision FROM positions p WHERE p.car_id = c.id AND p.ideal_battery_range_km IS NOT NULL ORDER BY p.date DESC LIMIT 1) AS odometer_km,
                (SELECT p.battery_level FROM positions p WHERE p.car_id = c.id AND p.ideal_battery_range_km IS NOT NULL ORDER BY p.date DESC LIMIT 1) AS battery_level
            FROM cars c
            ORDER BY c.id ASC
            "#,
        )
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let cars = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "id": get::<i32>(r, "id")?,
                    "name": get::<Option<String>>(r, "name")?,
                    "model": get::<Option<String>>(r, "model")?,
                    "trim_badging": get::<Option<String>>(r, "trim_badging")?,
                    "efficiency_wh_per_km": get::<Option<f64>>(r, "efficiency_wh_per_km")?,
                    "odometer_km": get::<Option<f64>>(r, "odometer_km")?,
                    "battery_level_pct": get::<Option<i16>>(r, "battery_level")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;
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
                SELECT * FROM positions WHERE car_id = c.id AND ideal_battery_range_km IS NOT NULL ORDER BY date DESC LIMIT 1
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
            "car_id": get::<i32>(&r, "id")?,
            "name": get::<Option<String>>(&r, "name")?,
            "model": get::<Option<String>>(&r, "model")?,
            "state": get::<Option<String>>(&r, "current_state")?,
            "battery_level_pct": get::<Option<i16>>(&r, "battery_level")?,
            "usable_battery_level_pct": get::<Option<i16>>(&r, "usable_battery_level")?,
            "rated_range_km": get::<Option<f64>>(&r, "rated_range_km")?,
            "est_range_km": get::<Option<f64>>(&r, "est_range_km")?,
            "odometer_km": get::<Option<f64>>(&r, "odometer_km")?,
            "outside_temp_c": get::<Option<f64>>(&r, "outside_temp_c")?,
            "inside_temp_c": get::<Option<f64>>(&r, "inside_temp_c")?,
            "latitude": get::<Option<f64>>(&r, "latitude")?,
            "longitude": get::<Option<f64>>(&r, "longitude")?,
            "recorded_at_utc": get::<Option<String>>(&r, "recorded_at_utc")?,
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

        let drives = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "id": get::<i32>(r, "id")?,
                    "car_id": get::<i32>(r, "car_id")?,
                    "start_utc": get::<Option<String>>(r, "start_utc")?,
                    "end_utc": get::<Option<String>>(r, "end_utc")?,
                    "distance_km": get::<Option<f64>>(r, "distance_km")?,
                    "duration_min": get::<Option<i16>>(r, "duration_min")?,
                    "speed_max_kmh": get::<Option<i16>>(r, "speed_max")?,
                    "outside_temp_avg_c": get::<Option<f64>>(r, "outside_temp_avg_c")?,
                    "start_range_km": get::<Option<f64>>(r, "start_range_km")?,
                    "end_range_km": get::<Option<f64>>(r, "end_range_km")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;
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
            "id": get::<i32>(&r, "id")?,
            "car_id": get::<i32>(&r, "car_id")?,
            "start_utc": get::<Option<String>>(&r, "start_utc")?,
            "end_utc": get::<Option<String>>(&r, "end_utc")?,
            "distance_km": get::<Option<f64>>(&r, "distance_km")?,
            "duration_min": get::<Option<i16>>(&r, "duration_min")?,
            "speed_max_kmh": get::<Option<i16>>(&r, "speed_max")?,
            "power_max_kw": get::<Option<i16>>(&r, "power_max")?,
            "power_min_kw": get::<Option<i16>>(&r, "power_min")?,
            "outside_temp_avg_c": get::<Option<f64>>(&r, "outside_temp_avg_c")?,
            "inside_temp_avg_c": get::<Option<f64>>(&r, "inside_temp_avg_c")?,
            "ascent_m": get::<Option<i32>>(&r, "ascent")?,
            "descent_m": get::<Option<i32>>(&r, "descent")?,
            "start_odometer_km": get::<Option<f64>>(&r, "start_odometer_km")?,
            "end_odometer_km": get::<Option<f64>>(&r, "end_odometer_km")?,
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

        let charges = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "id": get::<i32>(r, "id")?,
                    "car_id": get::<i32>(r, "car_id")?,
                    "start_utc": get::<Option<String>>(r, "start_utc")?,
                    "end_utc": get::<Option<String>>(r, "end_utc")?,
                    "kwh_added": get::<Option<f64>>(r, "kwh_added")?,
                    "kwh_used": get::<Option<f64>>(r, "kwh_used")?,
                    "start_battery_level": get::<Option<i16>>(r, "start_battery_level")?,
                    "end_battery_level": get::<Option<i16>>(r, "end_battery_level")?,
                    "duration_min": get::<Option<i16>>(r, "duration_min")?,
                    "cost": get::<Option<f64>>(r, "cost")?,
                    "geofence_name": get::<Option<String>>(r, "geofence_name")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;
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
            "total_charges_over_50pct": get::<i64>(&row, "total_charges")?,
            "total_kwh_added": get::<f64>(&row, "total_kwh_added")?,
            "max_rated_range_km": get::<Option<f64>>(&row, "max_rated_range_km")?,
            "avg_projected_100pct_range_km": get::<Option<f64>>(&row, "avg_100pct_rated_range_km")?,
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
            SELECT
                COUNT(*)::bigint AS drive_count,
                COALESCE(SUM(distance), 0)::double precision AS total_km,
                COALESCE(SUM(start_rated_range_km - end_rated_range_km), 0)::double precision AS rated_range_used_km,
                AVG(outside_temp_avg)::double precision AS avg_outside_temp_c
            FROM drives
            WHERE car_id = $1
              AND start_date >= NOW() - make_interval(days => $2)
              AND distance > 0.5
            "#,
        )
        .bind(car_id)
        .bind(days)
        .fetch_one(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let total_km = get::<f64>(&row, "total_km")?;
        let range_used = get::<f64>(&row, "rated_range_used_km")?;
        let efficiency_ratio = if range_used > 0.0 {
            Some((total_km / range_used) * 100.0)
        } else {
            None
        };

        Ok(json!({
            "car_id": car_id,
            "days": days,
            "drive_count": get::<i64>(&row, "drive_count")?,
            "total_km": total_km,
            "rated_range_used_km": range_used,
            "efficiency_pct": efficiency_ratio,
            "avg_outside_temp_c": get::<Option<f64>>(&row, "avg_outside_temp_c")?,
        }))
    }
}

// 8. get_vampire_drain
struct GetVampireDrainTool(Arc<TeslaMateClient>);

#[async_trait]
impl ToolHandler for GetVampireDrainTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_vampire_drain".to_string(),
            description: concat!(
                "Hours per state, and how much battery the car lost while it stood, over the past N days (1..=365). ",
                "A stand is the time between two drives or charges, as on the Vampire Drain page of TeslaMate. ",
                "One that began before these days counts as a whole. ",
                "A stand in which the battery rose or the car moved is only counted in 'not_counted'."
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
            SELECT
                s.state::text AS state,
                COUNT(*)::bigint AS intervals,
                COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(s.end_date, NOW()) - s.start_date)) / 3600.0), 0)::double precision AS total_hours
            FROM states s
            WHERE s.car_id = $1
              AND s.start_date >= NOW() - make_interval(days => $2)
              AND s.state IN ('asleep', 'online')
            GROUP BY s.state
            ORDER BY total_hours DESC
            "#,
        )
        .bind(car_id)
        .bind(days)
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let breakdown = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "state": get::<String>(r, "state")?,
                    "intervals": get::<i64>(r, "intervals")?,
                    "total_hours": get::<f64>(r, "total_hours")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;

        // TeslaMate stores no position while the car sleeps, so the levels are those of the drive or
        // charge before and after. The newest position ends the stand that still goes on.
        let stands = sqlx::query(
            r#"
            WITH uses AS (
                SELECT d.start_date, d.end_date, a.battery_level AS first_level, b.battery_level AS last_level, d.start_km, d.end_km
                FROM drives d
                JOIN positions a ON a.id = d.start_position_id
                JOIN positions b ON b.id = d.end_position_id
                WHERE d.car_id = $1
                UNION ALL
                SELECT c.start_date, c.end_date, c.start_battery_level, c.end_battery_level, p.odometer, p.odometer
                FROM charging_processes c
                JOIN positions p ON p.id = c.position_id
                WHERE c.car_id = $1
                UNION ALL
                (SELECT date, NULL, battery_level, NULL, odometer, NULL
                FROM positions
                WHERE car_id = $1 AND ideal_battery_range_km IS NOT NULL
                ORDER BY date DESC LIMIT 1)
            ),
            stands AS (
                SELECT
                    LAG(end_date) OVER w AS since,
                    start_date AS until,
                    LAG(last_level) OVER w - first_level AS loss,
                    start_km - LAG(end_km) OVER w AS moved_km
                FROM uses
                WINDOW w AS (ORDER BY start_date)
            )
            SELECT
                COUNT(*) FILTER (WHERE counts) AS count,
                COALESCE(ROUND((SUM(EXTRACT(EPOCH FROM until - since)) FILTER (WHERE counts) / 3600)::numeric, 1), 0)::double precision AS total_hours,
                COALESCE(SUM(loss) FILTER (WHERE counts), 0) AS battery_loss_pct,
                COUNT(*) FILTER (WHERE NOT counts) AS not_counted
            FROM (
                SELECT since, until, loss, COALESCE(loss >= 0 AND moved_km < 1, FALSE) AS counts
                FROM stands
                WHERE until >= NOW() - make_interval(days => $2) AND until > since
            ) s
            "#,
        )
        .bind(car_id)
        .bind(days)
        .fetch_one(self.0.pool())
        .await
        .map_err(map_db_err)?;

        Ok(json!({
            "car_id": car_id,
            "days": days,
            "parked_states": breakdown,
            "stands": {
                "count": get::<i64>(&stands, "count")?,
                "total_hours": get::<f64>(&stands, "total_hours")?,
                "battery_loss_pct": get::<i64>(&stands, "battery_loss_pct")?,
                "not_counted": get::<i64>(&stands, "not_counted")?,
            },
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
            WITH drive_m AS (
                SELECT
                    to_char(date_trunc('month', start_date), 'YYYY-MM') AS month,
                    COUNT(*)::bigint AS drives,
                    COALESCE(SUM(distance), 0)::double precision AS km_driven
                FROM drives
                WHERE car_id = $1 AND start_date >= NOW() - make_interval(months => $2)
                GROUP BY 1
            ),
            charge_m AS (
                SELECT
                    to_char(date_trunc('month', start_date), 'YYYY-MM') AS month,
                    COUNT(*)::bigint AS charges,
                    COALESCE(SUM(charge_energy_added), 0)::double precision AS kwh_added,
                    COALESCE(SUM(cost), 0)::double precision AS total_cost
                FROM charging_processes
                WHERE car_id = $1 AND start_date >= NOW() - make_interval(months => $2)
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
        .fetch_all(self.0.pool())
        .await
        .map_err(map_db_err)?;

        let summary = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "month": get::<String>(r, "month")?,
                    "drives": get::<i64>(r, "drives")?,
                    "km_driven": get::<f64>(r, "km_driven")?,
                    "charges": get::<i64>(r, "charges")?,
                    "kwh_added": get::<f64>(r, "kwh_added")?,
                    "total_cost": get::<f64>(r, "total_cost")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;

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

        let geofences = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "id": get::<i32>(r, "id")?,
                    "name": get::<String>(r, "name")?,
                    "latitude": get::<Option<f64>>(r, "latitude")?,
                    "longitude": get::<Option<f64>>(r, "longitude")?,
                    "radius_m": get::<Option<i16>>(r, "radius")?,
                    "cost_per_unit": get::<Option<f64>>(r, "cost_per_unit")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;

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

        let updates = rows
            .iter()
            .map(|r| {
                Ok(json!({
                    "id": get::<i32>(r, "id")?,
                    "car_id": get::<i32>(r, "car_id")?,
                    "version": get::<Option<String>>(r, "version")?,
                    "start_utc": get::<Option<String>>(r, "start_utc")?,
                    "end_utc": get::<Option<String>>(r, "end_utc")?,
                }))
            })
            .collect::<Result<Vec<Value>, McpError>>()?;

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
            description: "Return TeslaMate DB health, read-only enforcement status, whether the database user could change data, row counts, and latest timestamps."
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
