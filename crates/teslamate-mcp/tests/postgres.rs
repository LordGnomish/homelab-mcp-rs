//! Runs every tool against a real PostgreSQL. Each test creates and removes a uniquely named database and
//! non-superuser role, so it never touches the tables or roles of a TeslaMate in the same cluster.

use std::collections::HashSet;
use std::future::Future;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_core::protocol::ToolRegistry;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use teslamate_mcp::client::TeslaMateClient;
use teslamate_mcp::tools;

const SCHEMA: &str = "fixture";
const TABLE_NAMES: &str = "cars, positions, drives, geofences, charging_processes, states, updates";

/// The columns that the tools read, with the types that the migrations of TeslaMate 4.6.0 leave behind. A time
/// is UTC without a zone. The rows of the year 2100 are in every time window, those of 2000 in none.
const TABLES: &str = "
CREATE TYPE states_status AS ENUM ('online', 'offline', 'asleep');
CREATE TABLE cars (id smallint, name text, model varchar(255), trim_badging text, efficiency float);
CREATE TABLE positions (car_id smallint, date timestamp, latitude numeric(8,6), longitude numeric(9,6),
    odometer float, battery_level smallint, usable_battery_level smallint, rated_battery_range_km numeric(6,2),
    est_battery_range_km numeric(6,2), outside_temp numeric(4,1), inside_temp numeric(4,1));
CREATE TABLE drives (id integer, car_id smallint, start_date timestamp, end_date timestamp, distance float,
    duration_min smallint, speed_max smallint, power_max smallint, power_min smallint,
    outside_temp_avg numeric(4,1), inside_temp_avg numeric(4,1), ascent smallint, descent smallint,
    start_km float, end_km float, start_rated_range_km numeric(6,2), end_rated_range_km numeric(6,2));
CREATE TABLE geofences (id integer, name varchar(255), latitude numeric(8,6), longitude numeric(9,6),
    radius smallint, cost_per_unit numeric(9,4));
CREATE TABLE charging_processes (id integer, car_id smallint, geofence_id integer, start_date timestamp,
    end_date timestamp, charge_energy_added numeric(8,2), charge_energy_used numeric(8,2),
    start_battery_level smallint, end_battery_level smallint, duration_min smallint, cost numeric(14,2),
    end_rated_range_km numeric(6,2));
CREATE TABLE states (car_id smallint, state states_status, start_date timestamp, end_date timestamp);
CREATE TABLE updates (id integer, car_id smallint, version varchar(255), start_date timestamp, end_date timestamp);
CREATE TABLE restricted_data (id integer, value text);

INSERT INTO cars VALUES (1, 'Example', '3', '74D', 0.125), (2, NULL, NULL, NULL, 0.25);
INSERT INTO drives VALUES
    (11, 1, '2100-01-02 08:00', '2100-01-02 08:30', 20, 30, 110, 80, -20, 11.5, 20.5, 40, 35, 100, 120, 325, 300),
    (12, 1, '2000-01-02 08:00', '2000-01-02 08:30', 10, 30, 110, 80, -20, 11.5, 20.5, 40, 35, 90, 100, 335, 325);
INSERT INTO geofences VALUES (21, 'Home', 1.5, 2.5, 50, 0.3);
INSERT INTO charging_processes VALUES
    (31, 1, 21, '2100-01-03 08:00', '2100-01-03 10:00', 18.5, 20, 40, 80, 120, 6, 240),
    (32, 1, NULL, '2000-01-03 08:00', NULL, 1, 1, 10, 20, 10, NULL, 60);
INSERT INTO states VALUES
    (1, 'asleep', '2099-12-31 00:00', '2099-12-31 01:00'),
    (1, 'asleep', '2100-01-01 00:00', '2100-01-01 02:30'),
    (1, 'online', '2100-01-01 03:00', '2100-01-01 04:00'),
    (1, 'offline', '2100-01-03 03:00', NULL),
    (1, 'asleep', '2000-01-01 00:00', '2000-01-01 02:30'),
    (2, 'asleep', '2100-01-02 00:00', '2100-01-02 01:00');
INSERT INTO updates VALUES (41, 1, '2026.1.1', '2100-01-06 08:00', '2100-01-06 08:25');
INSERT INTO restricted_data VALUES (1, 'synthetic');
";

const BOUNDARY_POSITIONS: &str = "
INSERT INTO positions VALUES
    (1, '2099-12-31 00:00', 1, 2, 11000, 75, 73, 300, 290, 12.5, 21),
    (1, '2099-12-31 01:00', 1, 2, 11000, 73, 71, 300, 290, 12.5, 21),
    (1, '2100-01-01 00:00', 1, 2, 11100, 80, 78, 300, 290, 12.5, 21),
    (1, '2100-01-01 02:30', 1, 2, 11100, 76, 74, 300, 290, 12.5, 21),
    (1, '2100-01-01 03:00', 1, 2, 11100, 76, 74, 300, 290, 12.5, 21),
    (1, '2100-01-01 04:00', 1, 2, 11100, 75, 73, 300, 290, 12.5, 21);
";

const LATER_POSITIONS: &str = "
INSERT INTO positions VALUES
    (1, '2100-01-05 08:00:01.5', 1.5, 2.5, 12345.6, 80, 78, 300, 290, 12.5, 21),
    (1, '2100-01-04 08:00', 3, 4, 12000, 60, 58, 200, 190, 10, 20);
";

/// Tool, arguments, and the whole answer.
const ANSWERS: &str = r#"[
["list_cars", {}, {"count": 2, "cars": [
    {"id": 1, "name": "Example", "model": "3", "trim_badging": "74D", "efficiency_wh_per_km": 125.0, "odometer_km": 12345.6, "battery_level_pct": 80},
    {"id": 2, "name": null, "model": null, "trim_badging": null, "efficiency_wh_per_km": 250.0, "odometer_km": null, "battery_level_pct": null}]}],
["get_car_status", {"car_id": 1}, {"car_id": 1, "name": "Example", "model": "3", "state": "offline",
    "battery_level_pct": 80, "usable_battery_level_pct": 78, "rated_range_km": 300.0, "est_range_km": 290.0, "odometer_km": 12345.6,
    "outside_temp_c": 12.5, "inside_temp_c": 21.0, "latitude": 1.5, "longitude": 2.5, "recorded_at_utc": "2100-01-05T08:00:01Z"}],
["list_drives", {"limit": 1}, {"count": 1, "drives": [
    {"id": 11, "car_id": 1, "start_utc": "2100-01-02T08:00:00Z", "end_utc": "2100-01-02T08:30:00Z", "distance_km": 20.0, "duration_min": 30,
     "speed_max_kmh": 110, "outside_temp_avg_c": 11.5, "start_range_km": 325.0, "end_range_km": 300.0}]}],
["list_drives", {"car_id": 2}, {"count": 0, "drives": []}],
["get_drive_details", {"drive_id": 11}, {"id": 11, "car_id": 1, "start_utc": "2100-01-02T08:00:00Z", "end_utc": "2100-01-02T08:30:00Z",
    "distance_km": 20.0, "duration_min": 30, "speed_max_kmh": 110, "power_max_kw": 80, "power_min_kw": -20, "outside_temp_avg_c": 11.5,
    "inside_temp_avg_c": 20.5, "ascent_m": 40, "descent_m": 35, "start_odometer_km": 100.0, "end_odometer_km": 120.0}],
["list_charges", {"limit": 1}, {"count": 1, "charges": [
    {"id": 31, "car_id": 1, "start_utc": "2100-01-03T08:00:00Z", "end_utc": "2100-01-03T10:00:00Z", "kwh_added": 18.5, "kwh_used": 20.0,
     "start_battery_level": 40, "end_battery_level": 80, "duration_min": 120, "cost": 6.0, "geofence_name": "Home"}]}],
["list_charges", {"car_id": 2}, {"count": 0, "charges": []}],
["get_battery_health", {"car_id": 1}, {"car_id": 1, "total_charges_over_50pct": 1, "total_kwh_added": 18.5,
    "max_rated_range_km": 240.0, "avg_projected_100pct_range_km": 300.0}],
["get_efficiency_stats", {"car_id": 1}, {"car_id": 1, "days": 30, "drive_count": 1, "total_km": 20.0,
    "rated_range_used_km": 25.0, "efficiency_pct": 80.0, "avg_outside_temp_c": 11.5}],
["get_vampire_drain", {"car_id": 1}, {"car_id": 1, "days": 30, "parked_states": [
    {"state": "asleep", "intervals": 2, "total_hours": 3.5, "battery_loss_pct": 6},
    {"state": "online", "intervals": 1, "total_hours": 1.0, "battery_loss_pct": 1}]}],
["get_monthly_summary", {"car_id": 1}, {"car_id": 1, "months": 12, "summary": [
    {"month": "2100-01", "drives": 1, "km_driven": 20.0, "charges": 1, "kwh_added": 18.5, "total_cost": 6.0}]}],
["list_geofences", {}, {"count": 1, "geofences": [
    {"id": 21, "name": "Home", "latitude": 1.5, "longitude": 2.5, "radius_m": 50, "cost_per_unit": 0.3}]}],
["list_software_updates", {}, {"count": 1, "updates": [
    {"id": 41, "car_id": 1, "version": "2026.1.1", "start_utc": "2100-01-06T08:00:00Z", "end_utc": "2100-01-06T08:25:00Z"}]}],
["list_software_updates", {"car_id": 2}, {"count": 0, "updates": []}],
["get_teslamate_health", {}, {"db_user": "example", "transaction_read_only": "on", "default_transaction_read_only": "on",
    "statement_timeout": "5s", "configured_statement_timeout_ms": 5000, "latest_position_utc": "2100-01-05T08:00:01Z",
    "can_change_data": false, "counts": {"cars": 2, "drives": 2, "charging_processes": 2}}]
]"#;

struct Fixture {
    admin: PgPool,
    runtime: PgPool,
    admin_url: String,
    runtime_url: String,
    role: String,
}

impl Fixture {
    async fn setup(
        admin_options: PgConnectOptions,
        admin_url: String,
        database: String,
        role: String,
        password: String,
    ) -> Self {
        let admin_options = admin_options
            .clone()
            .database(&database)
            .options([("search_path", SCHEMA)]);
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(admin_options.clone())
            .await
            .expect("connect to the disposable database as admin");
        sqlx::query(&format!("CREATE SCHEMA {SCHEMA}"))
            .execute(&admin)
            .await
            .unwrap();
        sqlx::raw_sql(TABLES).execute(&admin).await.unwrap();
        sqlx::raw_sql(BOUNDARY_POSITIONS)
            .execute(&admin)
            .await
            .unwrap();
        sqlx::raw_sql(LATER_POSITIONS)
            .execute(&admin)
            .await
            .unwrap();

        let privileges = format!(
            "REVOKE ALL ON DATABASE {database} FROM PUBLIC;
             GRANT CONNECT ON DATABASE {database} TO {role};
             REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC;
             REVOKE ALL ON SCHEMA {SCHEMA} FROM {role};
             GRANT USAGE ON SCHEMA {SCHEMA} TO {role};
             REVOKE ALL ON ALL TABLES IN SCHEMA {SCHEMA} FROM PUBLIC;
             REVOKE ALL ON ALL TABLES IN SCHEMA {SCHEMA} FROM {role};
             GRANT SELECT ON TABLE {TABLE_NAMES} TO {role};"
        );
        sqlx::raw_sql(&privileges).execute(&admin).await.unwrap();

        let runtime_options = admin_options
            .clone()
            .username(&role)
            .password(&password)
            .options([("search_path", SCHEMA)]);
        let runtime = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(runtime_options)
            .await
            .expect("connect to the disposable database as the restricted role");
        let admin_url = url_with_database(&admin_url, &database);
        let runtime_url = restricted_url(&admin_url, &role, &password, &database);

        Self {
            admin,
            runtime,
            admin_url,
            runtime_url,
            role,
        }
    }
}

fn url_with_database(admin_url: &str, database: &str) -> String {
    let without_query = admin_url.split('?').next().unwrap();
    let prefix = without_query.rsplit_once('/').unwrap().0;
    format!("{prefix}/{database}?options[search_path]={SCHEMA}&sslmode=disable")
}

fn restricted_url(admin_url: &str, role: &str, password: &str, database: &str) -> String {
    let without_query = admin_url.split('?').next().unwrap();
    let authority = without_query
        .rsplit_once('@')
        .unwrap()
        .1
        .split('/')
        .next()
        .unwrap();
    format!("postgres://{role}:{password}@{authority}/{database}?options[search_path]={SCHEMA}&sslmode=disable")
}

fn registry(url: &str) -> ToolRegistry {
    let client = TeslaMateClient::from_url(url, 5_000, 4).unwrap();
    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, Arc::new(client));
    registry
}

fn test_admin_url() -> Option<String> {
    let Ok(url) = std::env::var("TESLAMATE_TEST_DATABASE_URL") else {
        let in_ci = std::env::var_os("CI").is_some();
        assert!(!in_ci, "TESLAMATE_TEST_DATABASE_URL is not set");
        eprintln!("not run: TESLAMATE_TEST_DATABASE_URL is not set");
        return None;
    };
    Some(url)
}

async fn with_fixture<F, Fut>(admin_url: String, test: F)
where
    F: FnOnce(Fixture) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let admin_options = PgConnectOptions::from_str(&admin_url).expect("parse the test admin URL");
    assert!(
        matches!(admin_options.get_host(), "127.0.0.1" | "localhost" | "::1"),
        "the test admin URL must use a loopback host"
    );
    assert!(
        admin_options
            .get_database()
            .is_some_and(|name| name.starts_with("teslamate_mcp_test_")),
        "the test admin database name must start with teslamate_mcp_test_"
    );
    let admin = PgPool::connect_with(admin_options.clone())
        .await
        .expect("connect to the test admin database");
    let is_superuser =
        sqlx::query_scalar::<_, bool>("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&admin)
            .await
            .unwrap();
    assert!(
        is_superuser,
        "the fixture admin must be a disposable superuser"
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let suffix = format!("{now}_{}", std::process::id());
    let database = format!("teslamate_mcp_test_{suffix}");
    let role = format!("teslamate_mcp_ro_{suffix}");
    let password = format!("example_{suffix}");
    let task_admin = admin.clone();
    let task_options = admin_options.clone();
    let task_url = admin_url.clone();
    let task_database = database.clone();
    let task_role = role.clone();
    let done = tokio::spawn(async move {
        sqlx::query(&format!(
            "CREATE ROLE {task_role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
        ))
        .execute(&task_admin)
        .await
        .unwrap();
        sqlx::query(&format!("CREATE DATABASE {task_database}"))
            .execute(&task_admin)
            .await
            .unwrap();
        let fixture =
            Fixture::setup(task_options, task_url, task_database, task_role, password).await;
        test(fixture).await;
    });

    let test_result = done.await;
    let cleanup_result = async {
        sqlx::query(&format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)"))
            .execute(&admin)
            .await?;
        sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
            .execute(&admin)
            .await?;
        Ok::<(), sqlx::Error>(())
    }
    .await;
    cleanup_result.unwrap();
    test_result.unwrap();
}

async fn assert_denied(pool: &PgPool, sql: &str) {
    let error = sqlx::query(sql)
        .execute(pool)
        .await
        .expect_err("the restricted role must be denied");
    let code = error
        .as_database_error()
        .and_then(|database| database.code());
    assert_eq!(code.as_deref(), Some("42501"), "{sql}: {error}");
}

#[tokio::test]
async fn every_tool_reads_as_a_select_only_role() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let role_row = sqlx::query_as::<_, (bool, bool, bool, bool)>(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&fixture.runtime)
        .await
        .unwrap();
        assert_eq!(role_row, (false, false, false, false));
        let transaction_read_only = sqlx::query_scalar::<_, String>(
            "SELECT current_setting('transaction_read_only')",
        )
        .fetch_one(&fixture.runtime)
        .await
        .unwrap();
        assert_eq!(transaction_read_only, "off");

        let restricted = sqlx::query("SELECT * FROM restricted_data")
            .fetch_all(&fixture.runtime)
            .await
            .expect_err("a table outside the allowlist must be inaccessible");
        assert_eq!(
            restricted
                .as_database_error()
                .and_then(|database| database.code())
                .as_deref(),
            Some("42501")
        );
        for sql in [
            "INSERT INTO cars VALUES (3, 'Denied', NULL, NULL, 0.5)",
            "UPDATE cars SET name = 'Denied' WHERE id = 1",
            "DELETE FROM cars WHERE id = 2",
            "TRUNCATE cars",
            "INSERT INTO restricted_data VALUES (2, 'denied')",
            "CREATE TABLE fixture.denied_ddl (id integer)",
            "ALTER TABLE fixture.cars ADD COLUMN denied integer",
            "DROP TABLE fixture.cars",
            "CREATE SCHEMA denied_schema",
        ] {
            assert_denied(&fixture.runtime, sql).await;
        }

        compare_all_answers(&fixture).await;
    })
    .await;
}

#[tokio::test]
async fn invalid_efficiency_data_are_errors() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        let mut accepted = Vec::new();
        for (label, value) in [
            ("missing", "NULL"),
            ("NaN", "'NaN'::float8"),
            ("positive infinity", "'Infinity'::float8"),
            ("negative infinity", "'-Infinity'::float8"),
            ("negative", "-0.125"),
            ("zero", "0"),
        ] {
            sqlx::query(&format!(
                "UPDATE cars SET efficiency = {value} WHERE id = 1"
            ))
            .execute(&fixture.admin)
            .await
            .unwrap();
            if registry
                .get("list_cars")
                .unwrap()
                .call(json!({}))
                .await
                .is_ok()
            {
                accepted.push(label);
            }
        }
        assert!(
            accepted.is_empty(),
            "accepted invalid efficiency: {accepted:?}"
        );
        sqlx::query("UPDATE cars SET efficiency = 0.125 WHERE id = 1")
            .execute(&fixture.admin)
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn invalid_battery_data_are_errors() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        let mut accepted = Vec::new();
        for (label, mutation, car_id) in [
            ("missing battery data", "SELECT 1", 2),
            (
                "null start battery",
                "UPDATE positions SET battery_level = NULL WHERE date = '2100-01-01 00:00'",
                1,
            ),
            (
                "null end battery",
                "UPDATE positions SET battery_level = NULL WHERE date = '2100-01-01 02:30'",
                1,
            ),
            (
                "negative battery",
                "UPDATE positions SET battery_level = -1 WHERE date = '2100-01-01 00:00'",
                1,
            ),
            (
                "battery over 100",
                "UPDATE positions SET battery_level = 101 WHERE date = '2100-01-01 02:30'",
                1,
            ),
            (
                "negative interval",
                "UPDATE states SET end_date = '2099-12-31 00:00' WHERE start_date = '2099-12-31 00:00'",
                1,
            ),
        ] {
            reset_boundary_positions(&fixture.admin).await;
            sqlx::query("UPDATE states SET end_date = '2099-12-31 01:00' WHERE start_date = '2099-12-31 00:00'")
                .execute(&fixture.admin)
                .await
                .unwrap();
            sqlx::raw_sql(mutation)
                .execute(&fixture.admin)
                .await
                .unwrap();
            if registry
                .get("get_vampire_drain")
                .unwrap()
                .call(json!({ "car_id": car_id }))
                .await
                .is_ok()
            {
                accepted.push(label);
            }
        }
        reset_boundary_positions(&fixture.admin).await;
        assert!(accepted.is_empty(), "accepted invalid drain data: {accepted:?}");
    })
    .await;
}

async fn reset_boundary_positions(admin: &PgPool) {
    sqlx::query("DELETE FROM positions WHERE date >= '2099-12-31' AND date < '2100-01-02'")
        .execute(admin)
        .await
        .unwrap();
    sqlx::raw_sql(BOUNDARY_POSITIONS)
        .execute(admin)
        .await
        .unwrap();
}

#[tokio::test]
async fn health_reports_role_capability_not_only_transaction_mode() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let restricted = registry(&fixture.runtime_url)
            .get("get_teslamate_health")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(restricted["can_change_data"], json!(false));
        assert_eq!(restricted["transaction_read_only"], json!("on"));

        let admin = registry(&fixture.admin_url)
            .get("get_teslamate_health")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(admin["can_change_data"], json!(true));
        assert_eq!(admin["transaction_read_only"], json!("on"));
    })
    .await;
}

async fn compare_all_answers(fixture: &Fixture) {
    let registry = registry(&fixture.runtime_url);
    let mut missing: HashSet<String> = registry.list().into_iter().map(|t| t.name).collect();
    let answers: Vec<(String, Value, Value)> = serde_json::from_str(ANSWERS).unwrap();
    for (tool, args, expected) in answers {
        let mut answer = registry.get(&tool).unwrap().call(args).await.unwrap();
        if tool == "get_teslamate_health" {
            assert_eq!(answer["db_user"], json!(fixture.role));
            answer["db_user"] = json!("example");
        }
        assert_eq!(answer, expected, "{tool}");
        missing.remove(&tool);
    }
    assert!(missing.is_empty(), "not in the test: {missing:?}");
}
