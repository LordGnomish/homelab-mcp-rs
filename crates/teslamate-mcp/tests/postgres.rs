//! Runs every TeslaMate query against a real PostgreSQL database.
//! The tables follow TeslaMate 4.6.0 (`elixir/lib/teslamate`, 24 December 2026).
//! CI starts Postgres and sets `TESLAMATE_TEST_DATABASE_URL`.

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use teslamate_mcp::client::TeslaMateClient;
use teslamate_mcp::tools;

fn database_url() -> String {
    std::env::var("TESLAMATE_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://teslamate:example@127.0.0.1:5432/teslamate".to_string())
}

/// Columns that the tools read, with the types of TeslaMate 4.6.0.
const SCHEMA: &str = r#"
DROP TABLE IF EXISTS updates, charging_processes, drives, positions, states, geofences, cars CASCADE;
DROP TYPE IF EXISTS states_state;
CREATE TYPE states_state AS ENUM ('online', 'offline', 'asleep');
CREATE TABLE cars (
    id SERIAL PRIMARY KEY,
    name TEXT,
    model TEXT,
    trim_badging TEXT,
    efficiency DOUBLE PRECISION
);
CREATE TABLE positions (
    id SERIAL PRIMARY KEY,
    car_id INTEGER NOT NULL REFERENCES cars(id),
    date TIMESTAMPTZ NOT NULL,
    latitude NUMERIC,
    longitude NUMERIC,
    odometer DOUBLE PRECISION,
    battery_level INTEGER,
    usable_battery_level INTEGER,
    rated_battery_range_km NUMERIC,
    est_battery_range_km NUMERIC,
    outside_temp NUMERIC,
    inside_temp NUMERIC
);
CREATE TABLE drives (
    id SERIAL PRIMARY KEY,
    car_id INTEGER NOT NULL REFERENCES cars(id),
    start_date TIMESTAMPTZ NOT NULL,
    end_date TIMESTAMPTZ,
    distance DOUBLE PRECISION,
    duration_min INTEGER,
    speed_max INTEGER,
    power_max INTEGER,
    power_min INTEGER,
    outside_temp_avg NUMERIC,
    inside_temp_avg NUMERIC,
    ascent INTEGER,
    descent INTEGER,
    start_km DOUBLE PRECISION,
    end_km DOUBLE PRECISION,
    start_rated_range_km NUMERIC,
    end_rated_range_km NUMERIC
);
CREATE TABLE geofences (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    latitude NUMERIC,
    longitude NUMERIC,
    radius INTEGER,
    cost_per_unit NUMERIC
);
CREATE TABLE charging_processes (
    id SERIAL PRIMARY KEY,
    car_id INTEGER NOT NULL REFERENCES cars(id),
    geofence_id INTEGER REFERENCES geofences(id),
    start_date TIMESTAMPTZ NOT NULL,
    end_date TIMESTAMPTZ,
    charge_energy_added NUMERIC,
    charge_energy_used NUMERIC,
    start_battery_level INTEGER,
    end_battery_level INTEGER,
    duration_min INTEGER,
    cost NUMERIC,
    end_rated_range_km NUMERIC
);
CREATE TABLE states (
    id SERIAL PRIMARY KEY,
    car_id INTEGER NOT NULL REFERENCES cars(id),
    state states_state NOT NULL,
    start_date TIMESTAMPTZ NOT NULL,
    end_date TIMESTAMPTZ
);
CREATE TABLE updates (
    id SERIAL PRIMARY KEY,
    car_id INTEGER NOT NULL REFERENCES cars(id),
    version TEXT,
    start_date TIMESTAMPTZ NOT NULL,
    end_date TIMESTAMPTZ
);
INSERT INTO cars (id, name, model, trim_badging, efficiency)
    VALUES (1, 'example-car', '3', 'p74d', 150.0);
INSERT INTO geofences (id, name, latitude, longitude, radius, cost_per_unit)
    VALUES (1, 'home', 0.0, 0.0, 50, 0.30);
INSERT INTO positions (
    car_id, date, latitude, longitude, odometer, battery_level, usable_battery_level,
    rated_battery_range_km, est_battery_range_km, outside_temp, inside_temp
) VALUES (
    1, NOW() - INTERVAL '1 hour', 0.0, 0.0, 12345.6, 80, 78, 300.0, 290.0, 12.5, 21.0
);
INSERT INTO drives (
    id, car_id, start_date, end_date, distance, duration_min, speed_max, power_max, power_min,
    outside_temp_avg, inside_temp_avg, ascent, descent, start_km, end_km,
    start_rated_range_km, end_rated_range_km
) VALUES (
    1, 1, NOW() - INTERVAL '2 days', NOW() - INTERVAL '2 days' + INTERVAL '30 minutes',
    20.0, 30, 110, 80, -20, 11.0, 20.0, 40, 35, 12325.6, 12345.6, 320.0, 300.0
);
INSERT INTO charging_processes (
    id, car_id, geofence_id, start_date, end_date, charge_energy_added, charge_energy_used,
    start_battery_level, end_battery_level, duration_min, cost, end_rated_range_km
) VALUES (
    1, 1, 1, NOW() - INTERVAL '1 day', NOW() - INTERVAL '1 day' + INTERVAL '2 hours',
    18.5, 20.0, 40, 80, 120, 6.0, 310.0
);
INSERT INTO states (car_id, state, start_date, end_date)
    VALUES (1, 'asleep', NOW() - INTERVAL '3 hours', NOW() - INTERVAL '1 hour');
INSERT INTO updates (id, car_id, version, start_date, end_date)
    VALUES (1, 1, '2026.1.1', NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days' + INTERVAL '25 minutes');
SELECT setval('cars_id_seq', 1);
SELECT setval('drives_id_seq', 1);
SELECT setval('charging_processes_id_seq', 1);
SELECT setval('geofences_id_seq', 1);
SELECT setval('updates_id_seq', 1);
"#;

async fn seeded_registry() -> ToolRegistry {
    let url = database_url();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap_or_else(|err| {
            panic!("Postgres is required for teslamate-mcp tests ({url}): {err}")
        });
    sqlx::raw_sql(SCHEMA)
        .execute(&pool)
        .await
        .expect("seed TeslaMate tables");
    pool.close().await;

    let client = Arc::new(TeslaMateClient::from_url(&url, 5_000, 4).expect("read-only pool"));
    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, client);
    registry
}

#[tokio::test]
async fn every_query_runs_against_postgres() {
    let registry = seeded_registry().await;

    let cars = registry
        .get("list_cars")
        .unwrap()
        .call(json!({}))
        .await
        .unwrap();
    assert_eq!(cars["count"], 1);
    assert_eq!(cars["cars"][0]["name"], "example-car");
    assert_eq!(cars["cars"][0]["odometer_km"], 12345.6);

    let status = registry
        .get("get_car_status")
        .unwrap()
        .call(json!({ "car_id": 1 }))
        .await
        .unwrap();
    assert_eq!(status["name"], "example-car");
    assert_eq!(status["odometer_km"], 12345.6);

    let drives = registry
        .get("list_drives")
        .unwrap()
        .call(json!({ "car_id": 1 }))
        .await
        .unwrap();
    assert_eq!(drives["count"], 1);
    assert_eq!(drives["drives"][0]["id"], 1);
    assert_eq!(drives["drives"][0]["distance_km"], 20.0);

    let drive = registry
        .get("get_drive_details")
        .unwrap()
        .call(json!({ "drive_id": 1 }))
        .await
        .unwrap();
    assert_eq!(drive["id"], 1);
    assert_eq!(drive["distance_km"], 20.0);

    let charges = registry
        .get("list_charges")
        .unwrap()
        .call(json!({ "car_id": 1 }))
        .await
        .unwrap();
    assert_eq!(charges["count"], 1);
    assert_eq!(charges["charges"][0]["geofence_name"], "home");
    assert_eq!(charges["charges"][0]["kwh_added"], 18.5);

    let health = registry
        .get("get_battery_health")
        .unwrap()
        .call(json!({ "car_id": 1 }))
        .await
        .unwrap();
    assert_eq!(health["total_charges_over_50pct"], 1);
    assert_eq!(health["total_kwh_added"], 18.5);

    let efficiency = registry
        .get("get_efficiency_stats")
        .unwrap()
        .call(json!({ "car_id": 1, "days": 30 }))
        .await
        .unwrap();
    assert_eq!(efficiency["drive_count"], 1);
    assert_eq!(efficiency["total_km"], 20.0);

    let drain = registry
        .get("get_vampire_drain")
        .unwrap()
        .call(json!({ "car_id": 1, "days": 30 }))
        .await
        .unwrap();
    assert_eq!(drain["parked_states"][0]["state"], "asleep");

    let monthly = registry
        .get("get_monthly_summary")
        .unwrap()
        .call(json!({ "car_id": 1, "months": 12 }))
        .await
        .unwrap();
    assert!(!monthly["summary"].as_array().unwrap().is_empty());

    let fences = registry
        .get("list_geofences")
        .unwrap()
        .call(json!({}))
        .await
        .unwrap();
    assert_eq!(fences["count"], 1);
    assert_eq!(fences["geofences"][0]["name"], "home");

    let updates = registry
        .get("list_software_updates")
        .unwrap()
        .call(json!({ "car_id": 1 }))
        .await
        .unwrap();
    assert_eq!(updates["count"], 1);
    assert_eq!(updates["updates"][0]["version"], "2026.1.1");

    let db = registry
        .get("get_teslamate_health")
        .unwrap()
        .call(json!({}))
        .await
        .unwrap();
    assert_eq!(db["counts"]["cars"], 1);
    assert_eq!(db["counts"]["drives"], 1);
    assert_eq!(db["default_transaction_read_only"], "on");
}
