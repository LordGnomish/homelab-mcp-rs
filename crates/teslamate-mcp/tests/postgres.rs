//! Runs every tool against a real PostgreSQL, as the user that the README makes. The test works in a schema
//! of its own, which it makes and removes, so it never touches the tables of a TeslaMate in the same database.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_core::protocol::ToolRegistry;
use serde_json::{json, Value};
use sqlx::PgPool;
use teslamate_mcp::client::TeslaMateClient;
use teslamate_mcp::tools;

/// The columns that the tools read, with the types that the migrations of TeslaMate 4.6.0 leave behind. A time
/// is UTC without a zone. The rows of the year 2100 are in every time window, those of 2000 in none.
/// As in vehicle.ex of 4.6.0 there is no position while the car sleeps, positions from the stream have no range, and
/// a car has no efficiency at first.
const TABLES: &str = "
CREATE TYPE states_status AS ENUM ('online', 'offline', 'asleep');
CREATE TABLE cars (id smallint, name text, model varchar(255), trim_badging text, efficiency float);
CREATE TABLE positions (id integer, car_id smallint, date timestamp, latitude numeric(8,6), longitude numeric(9,6),
    odometer float, battery_level smallint, usable_battery_level smallint, rated_battery_range_km numeric(6,2),
    est_battery_range_km numeric(6,2), outside_temp numeric(4,1), inside_temp numeric(4,1), ideal_battery_range_km numeric(6,2));
CREATE TABLE drives (id integer, car_id smallint, start_position_id integer, end_position_id integer, start_date timestamp, end_date timestamp, distance float,
    duration_min smallint, speed_max smallint, power_max smallint, power_min smallint,
    outside_temp_avg numeric(4,1), inside_temp_avg numeric(4,1), ascent smallint, descent smallint,
    start_km float, end_km float, start_rated_range_km numeric(6,2), end_rated_range_km numeric(6,2));
CREATE TABLE geofences (id integer, name varchar(255), latitude numeric(8,6), longitude numeric(9,6),
    radius smallint, cost_per_unit numeric(9,4));
CREATE TABLE charging_processes (id integer, car_id smallint, position_id integer, geofence_id integer, start_date timestamp,
    end_date timestamp, charge_energy_added numeric(8,2), charge_energy_used numeric(8,2),
    start_battery_level smallint, end_battery_level smallint, duration_min smallint, cost numeric(14,2),
    end_rated_range_km numeric(6,2));
CREATE TABLE states (car_id smallint, state states_status, start_date timestamp, end_date timestamp);
CREATE TABLE updates (id integer, car_id smallint, version varchar(255), start_date timestamp, end_date timestamp);

INSERT INTO cars VALUES (1, 'Example', '3', '74D', 0.153), (2, NULL, NULL, NULL, NULL);
INSERT INTO positions VALUES
    (1, 1, '2100-01-02 08:00', 3, 4, 12325.6, 50, 50, 325, 310, 10, 20, 330),
    (2, 1, '2100-01-02 08:30', 3, 4, 12345.6, 43, 42, 300, 290, 10, 20, NULL),
    (3, 1, '2100-01-03 08:00', 3, 4, 12345.6, 40, 40, 200, 190, 10, 20, 210),
    (4, 1, '2100-01-05 08:00:01.5', 1.5, 2.5, 12345.6, 80, 78, 300, 290, 12.5, 21, 310),
    (5, 1, '2100-01-05 08:00:02', 1.6, 2.6, 12345.7, 79, NULL, NULL, NULL, NULL, NULL, NULL);
INSERT INTO drives VALUES
    (11, 1, 1, 2, '2100-01-02 08:00', '2100-01-02 08:30', 20, 30, 110, 80, -20, 11.5, 20.5, 40, 35, 12325.6, 12345.6, 325, 300),
    (12, 1, 1, 2, '2000-01-02 08:00', '2000-01-02 08:30', 10, 30, 110, 80, -20, 11.5, 20.5, 40, 35, 90, 100, 335, 325);
INSERT INTO geofences VALUES (21, 'Home', 1.5, 2.5, 50, 0.3);
INSERT INTO charging_processes VALUES
    (31, 1, 3, 21, '2100-01-03 08:00', '2100-01-03 10:00', 18.5, 20, 40, 80, 120, 6, 240),
    (32, 1, 3, NULL, '2000-01-03 08:00', NULL, 1, 1, 10, 20, 10, NULL, 60),
    (33, 3, 3, NULL, '2000-01-03 08:00', '2000-01-03 10:00', 1, 1, 10, 52, 120, NULL, 60),
    (34, 3, 3, NULL, '2100-01-01 08:00', NULL, 1, 1, 50, NULL, NULL, NULL, NULL);
INSERT INTO states VALUES
    (1, 'online', '2100-01-02 07:55', '2100-01-02 08:55'), (1, 'asleep', '2100-01-02 08:55', '2100-01-03 07:55'),
    (1, 'offline', '2100-01-03 11:00', NULL), (1, 'asleep', '2000-01-01 00:00', '2000-01-01 02:30');
INSERT INTO updates VALUES (41, 1, '2026.1.1', '2100-01-06 08:00', '2100-01-06 08:25');
";

/// Tool, arguments, and the whole answer.
const ANSWERS: &str = r#"[
["list_cars", {}, {"count": 2, "cars": [
    {"id": 1, "name": "Example", "model": "3", "trim_badging": "74D", "efficiency_wh_per_km": 153.0, "odometer_km": 12345.6, "battery_level_pct": 80},
    {"id": 2, "name": null, "model": null, "trim_badging": null, "efficiency_wh_per_km": null, "odometer_km": null, "battery_level_pct": null}]}],
["get_car_status", {"car_id": 1}, {"car_id": 1, "name": "Example", "model": "3", "state": "offline",
    "battery_level_pct": 80, "usable_battery_level_pct": 78, "rated_range_km": 300.0, "est_range_km": 290.0, "odometer_km": 12345.6,
    "outside_temp_c": 12.5, "inside_temp_c": 21.0, "latitude": 1.5, "longitude": 2.5, "recorded_at_utc": "2100-01-05T08:00:01Z"}],
["list_drives", {"limit": 1}, {"count": 1, "drives": [
    {"id": 11, "car_id": 1, "start_utc": "2100-01-02T08:00:00Z", "end_utc": "2100-01-02T08:30:00Z", "distance_km": 20.0, "duration_min": 30,
     "speed_max_kmh": 110, "outside_temp_avg_c": 11.5, "start_range_km": 325.0, "end_range_km": 300.0}]}],
["list_drives", {"car_id": 2}, {"count": 0, "drives": []}],
["get_drive_details", {"drive_id": 11}, {"id": 11, "car_id": 1, "start_utc": "2100-01-02T08:00:00Z", "end_utc": "2100-01-02T08:30:00Z",
    "distance_km": 20.0, "duration_min": 30, "speed_max_kmh": 110, "power_max_kw": 80, "power_min_kw": -20, "outside_temp_avg_c": 11.5,
    "inside_temp_avg_c": 20.5, "ascent_m": 40, "descent_m": 35, "start_odometer_km": 12325.6, "end_odometer_km": 12345.6}],
["list_charges", {"limit": 1}, {"count": 1, "charges": [
    {"id": 31, "car_id": 1, "start_utc": "2100-01-03T08:00:00Z", "end_utc": "2100-01-03T10:00:00Z", "kwh_added": 18.5, "kwh_used": 20.0,
     "start_battery_level": 40, "end_battery_level": 80, "duration_min": 120, "cost": 6.0, "geofence_name": "Home"}]}],
["list_charges", {"car_id": 2}, {"count": 0, "charges": []}],
["get_battery_health", {"car_id": 1}, {"car_id": 1, "total_charges_over_50pct": 1, "total_kwh_added": 18.5,
    "max_rated_range_km": 240.0, "avg_projected_100pct_range_km": 300.0}],
["get_efficiency_stats", {"car_id": 1}, {"car_id": 1, "days": 30, "drive_count": 1, "total_km": 20.0,
    "rated_range_used_km": 25.0, "efficiency_pct": 80.0, "avg_outside_temp_c": 11.5}],
["get_vampire_drain", {"car_id": 1}, {"car_id": 1, "days": 30, "parked_states": [
    {"state": "asleep", "intervals": 1, "total_hours": 23.0}, {"state": "online", "intervals": 1, "total_hours": 1.0}],
    "stands": {"count": 2, "total_hours": 69.5, "battery_loss_pct": 3, "not_counted": 0}}],
["get_vampire_drain", {"car_id": 3}, {"car_id": 3, "days": 30, "parked_states": [],
    "stands": {"count": 1, "total_hours": 876550.0, "battery_loss_pct": 2, "not_counted": 0}}],
["get_monthly_summary", {"car_id": 1}, {"car_id": 1, "months": 12, "summary": [
    {"month": "2100-01", "drives": 1, "km_driven": 20.0, "charges": 1, "kwh_added": 18.5, "total_cost": 6.0}]}],
["list_geofences", {}, {"count": 1, "geofences": [
    {"id": 21, "name": "Home", "latitude": 1.5, "longitude": 2.5, "radius_m": 50, "cost_per_unit": 0.3}]}],
["list_software_updates", {}, {"count": 1, "updates": [
    {"id": 41, "car_id": 1, "version": "2026.1.1", "start_utc": "2100-01-06T08:00:00Z", "end_utc": "2100-01-06T08:25:00Z"}]}],
["list_software_updates", {"car_id": 2}, {"count": 0, "updates": []}],
["get_teslamate_health", {}, {"db_user": "example", "transaction_read_only": "on", "default_transaction_read_only": "on",
    "statement_timeout": "5s", "configured_statement_timeout_ms": 5000, "latest_position_utc": "2100-01-05T08:00:02Z",
    "can_change_data": false, "counts": {"cars": 2, "drives": 2, "charging_processes": 4}}]
]"#;

fn registry(url: &str) -> ToolRegistry {
    let client = TeslaMateClient::from_url(url, 5_000, 4).unwrap();
    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, Arc::new(client));
    registry
}

#[tokio::test]
async fn every_tool_reads_the_tables_of_teslamate() {
    let Ok(url) = std::env::var("TESLAMATE_TEST_DATABASE_URL") else {
        let in_ci = std::env::var_os("CI").is_some();
        assert!(!in_ci, "TESLAMATE_TEST_DATABASE_URL is not set");
        return eprintln!("not run: TESLAMATE_TEST_DATABASE_URL is not set");
    };
    let database = PgPool::connect(&url).await.expect("the test database");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let own = format!("teslamate_mcp_test_{}", now.as_nanos());
    let make = format!("CREATE SCHEMA {own}");
    sqlx::raw_sql(&make).execute(&database).await.unwrap();

    let start = if url.contains('?') { '&' } else { '?' };
    let admin = format!("{url}{start}options[search_path]={own}");
    let done = tokio::spawn(check(admin, own.clone())).await;
    let schema = format!("DROP SCHEMA {own} CASCADE");
    let schema = sqlx::raw_sql(&schema).execute(&database).await;
    let user = format!("DROP OWNED BY {own}; DROP ROLE {own}");
    let user = sqlx::raw_sql(&user).execute(&database).await;
    done.unwrap();
    schema.and(user).unwrap();
}

async fn check(admin_url: String, own: String) {
    let admin = PgPool::connect(&admin_url).await.unwrap();
    sqlx::raw_sql(TABLES).execute(&admin).await.unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&admin)
        .await
        .unwrap();

    // The lines of the README, with the names of this test.
    let readme = include_str!("../../../README.md");
    let lines = readme.split("```sql").nth(1).expect("the SQL").split("```");
    let lines = lines.take(1).collect::<String>();
    let lines = lines
        .replace("DATABASE teslamate ", &format!("DATABASE {database} "))
        .replace("teslamate_ro", &own)
        .replace("public", &own);
    sqlx::raw_sql(&lines).execute(&admin).await.unwrap();
    let password = lines.split('\'').nth(1).expect("the password");
    let (_, place) = admin_url.split_once('@').expect("a user in the URL");
    let reader_url = format!("postgres://{own}:{password}@{place}");
    let reader = registry(&reader_url);

    let mut missing: HashSet<String> = reader.list().into_iter().map(|t| t.name).collect();
    let answers: Vec<(String, Value, Value)> = serde_json::from_str(ANSWERS).unwrap();
    for (tool, args, expected) in answers {
        let mut answer = reader.get(&tool).unwrap().call(args).await.unwrap();
        if tool == "get_teslamate_health" {
            answer["db_user"] = json!("example");
        }
        assert_eq!(answer, expected, "{tool}");
        missing.remove(&tool);
    }
    assert!(missing.is_empty(), "not in the test: {missing:?}");

    // The battery rose without a charge that TeslaMate saw, the car moved without a drive, or the
    // newest position is one of the charge.
    for (change, not_counted) in [
        ("battery_level = 95", 1),
        ("battery_level = 60, odometer = 12400", 1),
        ("date = '2100-01-03 09:00'", 0),
    ] {
        let sql = format!("UPDATE positions SET {change} WHERE id = 4");
        sqlx::raw_sql(&sql).execute(&admin).await.unwrap();
        let drain = reader.get("get_vampire_drain").unwrap();
        let stands = drain.call(json!({ "car_id": 1 })).await.unwrap()["stands"].take();
        let first = json!({ "count": 1, "total_hours": 23.5, "battery_loss_pct": 3, "not_counted": not_counted });
        assert_eq!(stands, first, "{change}");
    }

    let health = reader.get("get_teslamate_health").unwrap();
    for right in ["INSERT", "UPDATE", "DELETE", "TRUNCATE"] {
        for (sql, can_change) in [
            (format!("GRANT {right} ON cars TO {own}"), true),
            (format!("REVOKE {right} ON cars FROM {own}"), false),
        ] {
            sqlx::raw_sql(&sql).execute(&admin).await.unwrap();
            let answer = health.call(json!({})).await.unwrap();
            assert_eq!(answer["can_change_data"], can_change, "{sql}");
        }
    }

    // A new connection, the old one knows the types already.
    let sql = "ALTER TABLE drives ALTER duration_min TYPE integer";
    sqlx::raw_sql(sql).execute(&admin).await.unwrap();
    let reader = registry(&reader_url);
    let answer = reader.get("list_drives").unwrap().call(json!({})).await;
    let error = answer.unwrap_err().to_string();
    assert!(error.contains("'duration_min'"), "{error}");
}
