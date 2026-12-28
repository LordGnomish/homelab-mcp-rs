//! Runs every tool against a real PostgreSQL. Each test creates and removes a uniquely named database and
//! non-superuser role, so it never touches the tables or roles of a TeslaMate in the same cluster.

use std::collections::HashSet;
use std::future::Future;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_core::error::McpError;
use mcp_core::protocol::ToolRegistry;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use teslamate_mcp::client::TeslaMateClient;
use teslamate_mcp::tools;

const SCHEMA: &str = "fixture";
const TABLE_NAMES: &str = "cars, positions, drives, geofences, charging_processes, states, updates";
const EVALUATION_TIME: &str = "2026-01-31T12:00:00Z";
const TEST_PASSWORD: &str = "example";
const TEST_SCRAM_VERIFIER: &str = "SCRAM-SHA-256$4096:AAECAwQFBgcICQoLDA0ODw==$t6LKdmIhtQWQjuhAUw4Q70LeXj5ZSqNYeFadpq9Way0=:cz37fA6bmduFUaXx4IiJfE1p+mNBrzLBpzbA6yb9tc0=";

/// The columns and interval contracts come from the supported TeslaMate v4.6.0 schema and states dashboard,
/// validated on 2026-12-25. Times are UTC without a zone and the clock is fixed at EVALUATION_TIME.
const TABLES: &str = "
CREATE TYPE states_status AS ENUM ('online', 'offline', 'asleep');
CREATE TABLE cars (id smallint, name text, model varchar(255), trim_badging text, efficiency float);
CREATE TABLE positions (id bigserial PRIMARY KEY, car_id smallint, date timestamp, latitude numeric(8,6), longitude numeric(9,6),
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
CREATE TABLE states (id bigserial PRIMARY KEY, car_id smallint, state states_status, start_date timestamp, end_date timestamp);
CREATE TABLE updates (id integer, car_id smallint, version varchar(255), start_date timestamp, end_date timestamp);
CREATE TABLE restricted_data (id integer, value text);

INSERT INTO cars VALUES (1, 'Example', '3', '74D', 0.125), (2, NULL, NULL, NULL, 0.25);
INSERT INTO geofences VALUES (21, 'Home', 1.5, 2.5, 50, 0.3);
INSERT INTO restricted_data VALUES (1, 'synthetic');
";

const ACTIVITY_ROWS: &str = "
INSERT INTO drives VALUES
    (11, 1, '2026-01-30 08:00', '2026-01-30 08:30', 20, 30, 110, 80, -20, 11.5, 20.5, 40, 35, 100, 120, 325, 300),
    (12, 1, '2000-01-02 08:00', '2000-01-02 08:30', 10, 30, 110, 80, -20, 11.5, 20.5, 40, 35, 90, 100, 335, 325);
INSERT INTO charging_processes VALUES
    (31, 1, 21, '2026-01-29 08:00', '2026-01-29 10:00', 18.5, 20, 40, 80, 120, 6, 240),
    (32, 1, NULL, '2000-01-03 08:00', '2000-01-03 10:00', 1, 1, 10, 20, 10, NULL, 60);
INSERT INTO updates VALUES (41, 1, '2026.1.1', '2026-01-30 08:00', '2026-01-30 08:25');
";

const POSITION_ROWS: &str = "
INSERT INTO positions (car_id, date, latitude, longitude, odometer, battery_level, usable_battery_level,
    rated_battery_range_km, est_battery_range_km, outside_temp, inside_temp) VALUES
    (1, '2026-01-01 11:59:00', 1, 2, 11000, 10, 9, 300, 290, 12.5, 21),
    (1, '2026-01-01 12:00:00', 1, 2, 11100, 80, 78, 300, 290, 12.5, 21),
    (1, '2026-01-01 12:59:59', 1, 2, 11100, 78, 76, 300, 290, 12.5, 21),
    (1, '2026-01-01 13:00:00', 1, 2, 11100, 5, 4, 300, 290, 12.5, 21),
    (1, '2026-01-01 14:00:00', 1, 2, 11100, 78, 76, 300, 290, 12.5, 21),
    (1, '2026-01-01 14:59:59', 1, 2, 11100, 75, 73, 300, 290, 12.5, 21),
    (1, '2026-01-01 15:00:00', 1, 2, 11100, 1, 0, 300, 290, 12.5, 21),
    (1, '2026-01-30 10:00:00', 1, 2, 12000, 70, 68, 300, 290, 12.5, 21),
    (1, '2026-01-30 10:59:59', 1, 2, 12000, 69, 67, 300, 290, 12.5, 21),
    (1, '2026-01-31 11:00:00', 1, 2, 12300, 50, 49, 300, 290, 12.5, 21),
    (1, '2026-01-31 11:59:59', 1.5, 2.5, 12345.6, 49, 48, 300, 290, 12.5, 21);
";

const STATE_ROWS: &str = "
INSERT INTO states (car_id, state, start_date, end_date) VALUES
    (1, 'asleep', '2025-12-31 23:00', '2026-01-01 13:00'),
    (1, 'online', '2026-01-01 14:00', '2026-01-01 15:00'),
    (1, 'offline', '2026-01-01 15:00', '2026-01-01 16:00'),
    (1, 'asleep', '2026-01-30 10:00', '2026-01-30 11:00'),
    (1, 'asleep', '2026-01-31 11:00', '2026-01-31 12:00'),
    (1, 'asleep', '2000-01-01 00:00', '2000-01-01 02:30');
";

const ONLINE_ACTIVITY_FIXTURE: &str = "
INSERT INTO states (car_id, state, start_date, end_date) VALUES
    (2, 'online', '2026-01-30 10:00', NULL);
INSERT INTO positions (car_id, date, battery_level) VALUES
    (2, '2026-01-30 10:00', 40),
    (2, '2026-01-30 10:29:59', 38),
    (2, '2026-01-30 11:00', 38),
    (2, '2026-01-31 11:59:59', 37);
";

/// Tool, arguments, and the whole answer.
const ANSWERS: &str = r#"[
["list_cars", {}, {"count": 2, "cars": [
    {"id": 1, "name": "Example", "model": "3", "trim_badging": "74D", "efficiency_wh_per_km": 125.0, "odometer_km": 12345.6, "battery_level_pct": 49},
    {"id": 2, "name": null, "model": null, "trim_badging": null, "efficiency_wh_per_km": 250.0, "odometer_km": null, "battery_level_pct": null}]}],
["get_car_status", {"car_id": 1}, {"car_id": 1, "name": "Example", "model": "3", "state": "asleep",
    "battery_level_pct": 49, "usable_battery_level_pct": 48, "rated_range_km": 300.0, "est_range_km": 290.0, "odometer_km": 12345.6,
    "outside_temp_c": 12.5, "inside_temp_c": 21.0, "latitude": 1.5, "longitude": 2.5, "recorded_at_utc": "2026-01-31T11:59:59Z"}],
["list_drives", {"limit": 1}, {"count": 1, "drives": [
    {"id": 11, "car_id": 1, "start_utc": "2026-01-30T08:00:00Z", "end_utc": "2026-01-30T08:30:00Z", "distance_km": 20.0, "duration_min": 30,
     "speed_max_kmh": 110, "outside_temp_avg_c": 11.5, "start_range_km": 325.0, "end_range_km": 300.0}]}],
["list_drives", {"car_id": 2}, {"count": 0, "drives": []}],
["get_drive_details", {"drive_id": 11}, {"id": 11, "car_id": 1, "start_utc": "2026-01-30T08:00:00Z", "end_utc": "2026-01-30T08:30:00Z",
    "distance_km": 20.0, "duration_min": 30, "speed_max_kmh": 110, "power_max_kw": 80, "power_min_kw": -20, "outside_temp_avg_c": 11.5,
    "inside_temp_avg_c": 20.5, "ascent_m": 40, "descent_m": 35, "start_odometer_km": 100.0, "end_odometer_km": 120.0}],
["list_charges", {"limit": 1}, {"count": 1, "charges": [
    {"id": 31, "car_id": 1, "start_utc": "2026-01-29T08:00:00Z", "end_utc": "2026-01-29T10:00:00Z", "kwh_added": 18.5, "kwh_used": 20.0,
     "start_battery_level": 40, "end_battery_level": 80, "duration_min": 120, "cost": 6.0, "geofence_name": "Home"}]}],
["list_charges", {"car_id": 2}, {"count": 0, "charges": []}],
["get_battery_health", {"car_id": 1}, {"car_id": 1, "total_charges_over_50pct": 1, "total_kwh_added": 18.5,
    "max_rated_range_km": 240.0, "avg_projected_100pct_range_km": 300.0}],
["get_efficiency_stats", {"car_id": 1}, {"car_id": 1, "days": 30, "drive_count": 1, "total_km": 20.0,
    "rated_range_used_km": 25.0, "efficiency_pct": 80.0, "avg_outside_temp_c": 11.5}],
["get_vampire_drain", {"car_id": 1}, {"car_id": 1, "days": 30, "battery_loss_semantics": "signed_net_percentage_points", "classification_contract": "states_minus_drive_charge_update_intervals_open_to_evaluation", "parked_states": [
    {"state": "asleep", "intervals": 3, "total_hours": 3.0, "battery_loss_pct": 4},
    {"state": "online", "intervals": 1, "total_hours": 1.0, "battery_loss_pct": 3}]}],
["get_monthly_summary", {"car_id": 1}, {"car_id": 1, "months": 12, "summary": [
    {"month": "2026-01", "drives": 1, "km_driven": 20.0, "charges": 1, "kwh_added": 18.5, "total_cost": 6.0}]}],
["list_geofences", {}, {"count": 1, "geofences": [
    {"id": 21, "name": "Home", "latitude": 1.5, "longitude": 2.5, "radius_m": 50, "cost_per_unit": 0.3}]}],
["list_software_updates", {}, {"count": 1, "updates": [
    {"id": 41, "car_id": 1, "version": "2026.1.1", "start_utc": "2026-01-30T08:00:00Z", "end_utc": "2026-01-30T08:25:00Z"}]}],
["list_software_updates", {"car_id": 2}, {"count": 0, "updates": []}],
["get_teslamate_health", {}, {"db_user": "example", "transaction_read_only": "on", "default_transaction_read_only": "on",
    "statement_timeout": "5s", "configured_statement_timeout_ms": 5000, "latest_position_utc": "2026-01-31T11:59:59Z",
    "can_change_data": false, "can_change_data_scope": "direct_role_privileges_only",
    "counts": {"cars": 2, "drives": 2, "charging_processes": 2}}]
]"#;

struct Fixture {
    admin: PgPool,
    runtime: PgPool,
    admin_url: String,
    runtime_url: String,
    role: String,
    database: String,
    owned: Arc<Mutex<FixtureOwned>>,
}

#[derive(Default)]
struct FixtureOwned {
    role: bool,
    database: bool,
    probes: Vec<String>,
}

static FIXTURE_SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn fixture_suffix(now: u64, pid: u32, sequence: &AtomicU32) -> Option<String> {
    let mut n = sequence.load(Ordering::Relaxed);
    loop {
        let next = n.checked_add(1)?;
        match sequence.compare_exchange_weak(n, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(format!("{now:016x}_{pid:08x}_{n:08x}")),
            Err(actual) => n = actual,
        }
    }
}

#[test]
fn fixture_names_are_bounded_and_unique_at_a_frozen_clock() {
    let sequence = Arc::new(AtomicU32::new(0));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let sequence = Arc::clone(&sequence);
            std::thread::spawn(move || {
                (0..1000)
                    .map(|_| fixture_suffix(u64::MAX, u32::MAX, &sequence).unwrap())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let names: Vec<_> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    assert_eq!(names.len(), 16_000);
    assert_eq!(names.iter().collect::<HashSet<_>>().len(), names.len());
    for suffix in names {
        assert!(format!("teslamate_mcp_test_{suffix}").len() <= 63);
        for probe in ["dml", "schema", "database", "owner"] {
            assert!(format!("teslamate_mcp_ro_{suffix}_{probe}").len() <= 63);
        }
    }
    assert!(fixture_suffix(0, 0, &AtomicU32::new(u32::MAX)).is_none());
}

impl Fixture {
    async fn setup(
        admin_options: PgConnectOptions,
        admin_url: String,
        database: String,
        role: String,
        owned: Arc<Mutex<FixtureOwned>>,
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
        sqlx::raw_sql(ACTIVITY_ROWS).execute(&admin).await.unwrap();
        sqlx::raw_sql(POSITION_ROWS).execute(&admin).await.unwrap();
        sqlx::raw_sql(STATE_ROWS).execute(&admin).await.unwrap();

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
            .password(TEST_PASSWORD)
            .options([("search_path", SCHEMA)]);
        let runtime = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(runtime_options)
            .await
            .expect("connect to the disposable database as the restricted role");
        let admin_url = url_with_database(&admin_url, &database);
        let runtime_url = restricted_url(&admin_url, &role, &database);

        Self {
            admin,
            runtime,
            admin_url,
            runtime_url,
            role,
            database,
            owned,
        }
    }
}

fn url_with_database(admin_url: &str, database: &str) -> String {
    let without_query = admin_url.split('?').next().unwrap();
    let prefix = without_query.rsplit_once('/').unwrap().0;
    format!("{prefix}/{database}?options[search_path]={SCHEMA}&sslmode=disable")
}

fn restricted_url(admin_url: &str, role: &str, database: &str) -> String {
    let without_query = admin_url.split('?').next().unwrap();
    let authority = without_query
        .rsplit_once('@')
        .unwrap()
        .1
        .split('/')
        .next()
        .unwrap();
    format!(
        "postgres://{role}:{TEST_PASSWORD}@{authority}/{database}?options[search_path]={SCHEMA}&sslmode=disable"
    )
}

fn registry(url: &str) -> ToolRegistry {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let client =
        TeslaMateClient::from_url_with_evaluation_time(url, 5_000, 4, EVALUATION_TIME).unwrap();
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
    let now = u64::try_from(now).expect("fixture clock exceeds naming bound");
    let suffix = fixture_suffix(now, std::process::id(), &FIXTURE_SEQUENCE)
        .expect("fixture sequence exhausted");
    let database = format!("teslamate_mcp_test_{suffix}");
    let role = format!("teslamate_mcp_ro_{suffix}");
    let task_admin = admin.clone();
    let task_options = admin_options.clone();
    let task_url = admin_url.clone();
    let task_database = database.clone();
    let task_role = role.clone();
    let owned = Arc::new(Mutex::new(FixtureOwned::default()));
    let task_owned = Arc::clone(&owned);
    let done = tokio::spawn(async move {
        sqlx::query(&format!(
            "CREATE ROLE {task_role} LOGIN PASSWORD '{TEST_SCRAM_VERIFIER}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
        ))
        .execute(&task_admin)
        .await
        .unwrap();
        task_owned.lock().unwrap().role = true;
        sqlx::query(&format!("CREATE DATABASE {task_database}"))
            .execute(&task_admin)
            .await
            .unwrap();
        task_owned.lock().unwrap().database = true;
        let fixture =
            Fixture::setup(task_options, task_url, task_database, task_role, task_owned).await;
        test(fixture).await;
    });

    let test_result = done.await;
    // Only resources whose CREATE succeeded in this fixture may be removed.
    // In particular, never sweep roles using SQL LIKE (underscores are wildcards).
    let (own_database, own_role, probes) = {
        let ownership = owned.lock().unwrap();
        (ownership.database, ownership.role, ownership.probes.clone())
    };
    let cleanup_result = async {
        if own_database {
            sqlx::query(&format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)"))
                .execute(&admin)
                .await?;
        }
        for probe in probes {
            sqlx::query(&format!("DROP ROLE IF EXISTS {probe}"))
                .execute(&admin)
                .await?;
        }
        if own_role {
            sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
                .execute(&admin)
                .await?;
        }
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

async fn reset_drain_fixture(admin: &PgPool) {
    sqlx::raw_sql(
        "TRUNCATE positions, states, drives, charging_processes, updates RESTART IDENTITY;",
    )
    .execute(admin)
    .await
    .unwrap();
    sqlx::raw_sql(ACTIVITY_ROWS).execute(admin).await.unwrap();
    sqlx::raw_sql(POSITION_ROWS).execute(admin).await.unwrap();
    sqlx::raw_sql(STATE_ROWS).execute(admin).await.unwrap();
}

async fn drain(registry: &ToolRegistry, car_id: i32) -> Result<Value, McpError> {
    registry
        .get("get_vampire_drain")
        .unwrap()
        .call(json!({ "car_id": car_id }))
        .await
}

fn expected_drain(car_id: i32, parked_states: Value) -> Value {
    json!({
        "car_id": car_id,
        "days": 30,
        "battery_loss_semantics": "signed_net_percentage_points",
        "classification_contract": "states_minus_drive_charge_update_intervals_open_to_evaluation",
        "parked_states": parked_states,
    })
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
    })
    .await;
}

#[tokio::test]
async fn drain_rejects_incomplete_stale_overlapping_and_invalid_data() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        let mut accepted = Vec::new();
        for (label, mutation, car_id) in [
            (
                "missing battery data",
                "INSERT INTO states (car_id, state, start_date, end_date) VALUES (2, 'asleep', '2026-01-30 10:00', '2026-01-30 11:00')",
                2,
            ),
            (
                "null start battery",
                "UPDATE positions SET battery_level = NULL WHERE date = '2026-01-01 12:00:00'",
                1,
            ),
            (
                "null end battery",
                "UPDATE positions SET battery_level = NULL WHERE date = '2026-01-01 12:59:59'",
                1,
            ),
            (
                "negative battery",
                "UPDATE positions SET battery_level = -1 WHERE date = '2026-01-01 12:00:00'",
                1,
            ),
            (
                "battery over 100",
                "UPDATE positions SET battery_level = 101 WHERE date = '2026-01-01 12:59:59'",
                1,
            ),
            (
                "negative interval",
                "UPDATE states SET end_date = '2026-01-30 09:00' WHERE start_date = '2026-01-30 10:00'",
                1,
            ),
            (
                "stale start sample",
                "UPDATE positions SET date = '2026-01-01 12:15:01' WHERE date = '2026-01-01 12:00:00'",
                1,
            ),
            (
                "stale end sample",
                "UPDATE positions SET date = '2026-01-01 12:44:59' WHERE date = '2026-01-01 12:59:59'",
                1,
            ),
            (
                "single sample",
                "DELETE FROM positions WHERE date = '2026-01-01 12:59:59'",
                1,
            ),
            (
                "negative drive interval",
                "INSERT INTO drives (id, car_id, start_date, end_date) VALUES (99, 1, '2026-01-30 10:30', '2026-01-30 10:00')",
                1,
            ),
            (
                "future charge interval end",
                "INSERT INTO charging_processes (id, car_id, start_date, end_date) VALUES (99, 1, '2026-01-30 10:30', '2026-02-01 10:30')",
                1,
            ),
            (
                "parked overlap",
                "INSERT INTO states (car_id, state, start_date, end_date) VALUES (1, 'online', '2026-01-30 10:30', '2026-01-30 10:45')",
                1,
            ),
            (
                "future interval end",
                "UPDATE states SET end_date = '2026-01-31 13:00' WHERE start_date = '2026-01-31 11:00'",
                1,
            ),
            (
                "fully covered end-before-start connectivity",
                "INSERT INTO states (car_id, state, start_date, end_date) VALUES (2, 'online', '2026-01-30 10:00', '2026-01-30 09:00');
                 INSERT INTO drives (id, car_id, start_date, end_date) VALUES (99, 2, '2026-01-30 09:00', NULL)",
                2,
            ),
            (
                "fully covered overlapping connectivity",
                "INSERT INTO states (car_id, state, start_date, end_date) VALUES
                    (2, 'asleep', '2026-01-30 10:00', '2026-01-30 11:00'),
                    (2, 'online', '2026-01-30 10:30', '2026-01-30 12:00');
                 INSERT INTO charging_processes (id, car_id, start_date, end_date) VALUES (99, 2, '2026-01-30 09:00', NULL)",
                2,
            ),
        ] {
            reset_drain_fixture(&fixture.admin).await;
            sqlx::raw_sql(mutation)
                .execute(&fixture.admin)
                .await
                .unwrap();
            if drain(&registry, car_id).await.is_ok() {
                accepted.push(label);
            }
        }
        assert!(accepted.is_empty(), "accepted invalid drain data: {accepted:?}");
    })
    .await;
}

#[tokio::test]
async fn drain_window_excludes_boundary_exterior_and_future_data() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        reset_drain_fixture(&fixture.admin).await;
        sqlx::raw_sql(
            "INSERT INTO states (car_id, state, start_date, end_date) VALUES
                (2, 'asleep', '2026-01-01 10:00', '2026-01-01 12:00'),
                (2, 'asleep', '2026-01-31 12:00', '2026-01-31 13:00');",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(2, json!([]))
        );

        reset_drain_fixture(&fixture.admin).await;
        sqlx::raw_sql(
            "INSERT INTO states (car_id, state, start_date, end_date) VALUES
                (2, 'online', '2026-01-30 10:00', '2026-01-30 11:00'),
                (2, 'asleep', '2026-02-01 10:00', '2026-02-01 11:00');
             INSERT INTO positions (car_id, date, battery_level) VALUES
                (2, '2026-01-30 10:00', 40),
                (2, '2026-01-30 10:59:59', 38),
                (2, '2026-02-01 10:30', -1);",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(
                2,
                json!([{"state": "online", "intervals": 1, "total_hours": 1.0, "battery_loss_pct": 2}]),
            )
        );
    })
    .await;
}

#[tokio::test]
async fn drain_classifies_actual_activity_intervals_including_open() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        for table in ["drives", "charging_processes", "updates"] {
            for end in [Some("2026-01-30 11:00"), None] {
                reset_drain_fixture(&fixture.admin).await;
                let activity_sql = match table {
                    "drives" => {
                        "INSERT INTO drives (id, car_id, start_date, end_date) VALUES (99, 2, '2026-01-30 10:30', $1::timestamp)"
                    }
                    "charging_processes" => {
                        "INSERT INTO charging_processes (id, car_id, start_date, end_date) VALUES (99, 2, '2026-01-30 10:30', $1::timestamp)"
                    }
                    "updates" => {
                        "INSERT INTO updates (id, car_id, start_date, end_date) VALUES (99, 2, '2026-01-30 10:30', $1::timestamp)"
                    }
                    _ => unreachable!(),
                };
                sqlx::query(activity_sql)
                    .bind(end)
                    .execute(&fixture.admin)
                    .await
                    .unwrap();
                sqlx::raw_sql(ONLINE_ACTIVITY_FIXTURE)
                    .execute(&fixture.admin)
                    .await
                    .unwrap();

                let (intervals, hours, loss) = if end.is_some() {
                    (2, 25.5, 3)
                } else {
                    (1, 0.5, 2)
                };
                assert_eq!(
                    drain(&registry, 2).await.unwrap(),
                    expected_drain(
                        2,
                        json!([{
                            "state": "online",
                            "intervals": intervals,
                            "total_hours": hours,
                            "battery_loss_pct": loss,
                        }]),
                    ),
                    "{table} with end {end:?}"
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn drain_uses_subsecond_half_open_activity_boundaries() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        reset_drain_fixture(&fixture.admin).await;
        sqlx::raw_sql(
            "INSERT INTO drives (id, car_id, start_date, end_date) VALUES
                (99, 2, '2026-01-30 10:30:00.500000', '2026-01-30 10:30:01.500000');
             INSERT INTO states (car_id, state, start_date, end_date) VALUES
                (2, 'online', '2026-01-30 10:00', '2026-01-30 11:00');
             INSERT INTO positions (car_id, date, battery_level) VALUES
                (2, '2026-01-30 10:00', 40),
                (2, '2026-01-30 10:30:00.499999', 38),
                (2, '2026-01-30 10:30:00.500000', 99),
                (2, '2026-01-30 10:30:01.500000', 37),
                (2, '2026-01-30 10:59:59', 36);",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(
                2,
                json!([{
                    "state": "online",
                    "intervals": 2,
                    "total_hours": (3599.0 / 3600.0),
                    "battery_loss_pct": 3,
                }]),
            )
        );
    })
    .await;
}

#[tokio::test]
async fn drain_ignores_zero_length_activity() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        reset_drain_fixture(&fixture.admin).await;
        sqlx::query(
            "INSERT INTO drives (id, car_id, start_date, end_date) VALUES (99, 2, '2026-01-30 10:30', '2026-01-30 10:30')",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        sqlx::raw_sql(ONLINE_ACTIVITY_FIXTURE)
            .execute(&fixture.admin)
            .await
            .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(
                2,
                json!([{
                    "state": "online",
                    "intervals": 1,
                    "total_hours": 26.0,
                    "battery_loss_pct": 3,
                }]),
            )
        );
    })
    .await;
}

#[tokio::test]
async fn drain_unions_simultaneous_activity_types() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        reset_drain_fixture(&fixture.admin).await;
        sqlx::raw_sql(
            "INSERT INTO drives (id, car_id, start_date, end_date)
                VALUES (99, 2, '2026-01-30 10:30', '2026-01-30 11:00');
             INSERT INTO charging_processes (id, car_id, start_date, end_date)
                VALUES (99, 2, '2026-01-30 10:30', '2026-01-30 11:00');
             INSERT INTO updates (id, car_id, start_date, end_date)
                VALUES (99, 2, '2026-01-30 10:30', '2026-01-30 11:00');",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        sqlx::raw_sql(ONLINE_ACTIVITY_FIXTURE)
            .execute(&fixture.admin)
            .await
            .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(
                2,
                json!([{
                    "state": "online",
                    "intervals": 2,
                    "total_hours": 25.5,
                    "battery_loss_pct": 3,
                }]),
            )
        );
    })
    .await;
}

#[tokio::test]
async fn drain_reports_signed_net_gain() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        reset_drain_fixture(&fixture.admin).await;
        sqlx::raw_sql(
            "INSERT INTO states (car_id, state, start_date, end_date) VALUES
                (2, 'online', '2026-01-30 10:00', '2026-01-30 11:00'),
                (2, 'online', '2026-01-30 12:00', '2026-01-30 13:00');
             INSERT INTO positions (car_id, date, battery_level) VALUES
                (2, '2026-01-30 10:00', 40),
                (2, '2026-01-30 10:59:59', 38),
                (2, '2026-01-30 12:00', 38),
                (2, '2026-01-30 12:59:59', 43);",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(
                2,
                json!([{"state": "online", "intervals": 2, "total_hours": 2.0, "battery_loss_pct": -3}]),
            )
        );
    })
    .await;
}

#[tokio::test]
async fn drain_accepts_exact_freshness_limit_and_breaks_ties_by_id() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        let registry = registry(&fixture.runtime_url);
        reset_drain_fixture(&fixture.admin).await;
        sqlx::raw_sql(
            "INSERT INTO states (car_id, state, start_date, end_date) VALUES
                (2, 'online', '2026-01-30 10:00', '2026-01-30 11:00');
             INSERT INTO positions (id, car_id, date, battery_level) VALUES
                (100, 2, '2026-01-30 10:15', 40),
                (101, 2, '2026-01-30 10:15', 99),
                (102, 2, '2026-01-30 10:45', 38),
                (103, 2, '2026-01-30 10:45', 36);",
        )
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_eq!(
            drain(&registry, 2).await.unwrap(),
            expected_drain(
                2,
                json!([{"state": "online", "intervals": 1, "total_hours": 1.0, "battery_loss_pct": 4}]),
            )
        );
    })
    .await;
}

async fn create_probe_role(fixture: &Fixture, suffix: &str) -> String {
    assert!(matches!(suffix, "dml" | "schema" | "database" | "owner"));
    let role = format!("{}_{}", fixture.role, suffix);
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{TEST_SCRAM_VERIFIER}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
    ))
    .execute(&fixture.admin)
    .await
    .unwrap();
    fixture.owned.lock().unwrap().probes.push(role.clone());
    sqlx::raw_sql(&format!(
        "GRANT CONNECT ON DATABASE {} TO {role};
         GRANT USAGE ON SCHEMA {SCHEMA} TO {role};
         GRANT SELECT ON TABLE {TABLE_NAMES} TO {role};",
        fixture.database
    ))
    .execute(&fixture.admin)
    .await
    .unwrap();
    restricted_url(&fixture.admin_url, &role, &fixture.database)
}

async fn assert_health_capability(url: &str, expected: bool) {
    let health = registry(url)
        .get("get_teslamate_health")
        .unwrap()
        .call(json!({}))
        .await
        .unwrap();
    assert_eq!(health["can_change_data"], json!(expected));
    assert_eq!(
        health["can_change_data_scope"],
        json!("direct_role_privileges_only")
    );
    assert_eq!(health["transaction_read_only"], json!("on"));
}

#[tokio::test]
async fn health_reports_only_the_declared_direct_privilege_scope() {
    let Some(url) = test_admin_url() else {
        return;
    };
    with_fixture(url, |fixture| async move {
        assert_health_capability(&fixture.runtime_url, false).await;
        assert_health_capability(&fixture.admin_url, true).await;

        let dml = create_probe_role(&fixture, "dml").await;
        sqlx::query(&format!(
            "GRANT INSERT ON TABLE cars TO {}_dml",
            fixture.role
        ))
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_health_capability(&dml, true).await;

        let schema = create_probe_role(&fixture, "schema").await;
        sqlx::query(&format!(
            "GRANT CREATE ON SCHEMA {SCHEMA} TO {}_schema",
            fixture.role
        ))
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_health_capability(&schema, true).await;

        let database = create_probe_role(&fixture, "database").await;
        sqlx::query(&format!(
            "GRANT CREATE ON DATABASE {} TO {}_database",
            fixture.database, fixture.role
        ))
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_health_capability(&database, true).await;

        let owner = create_probe_role(&fixture, "owner").await;
        sqlx::raw_sql(&format!(
            "CREATE TABLE {SCHEMA}.owner_probe (id integer);
             ALTER TABLE {SCHEMA}.owner_probe OWNER TO {}_owner;",
            fixture.role
        ))
        .execute(&fixture.admin)
        .await
        .unwrap();
        assert_health_capability(&owner, true).await;
        assert_health_capability(&fixture.runtime_url, false).await;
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
