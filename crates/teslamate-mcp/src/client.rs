use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};

#[derive(Clone)]
pub struct TeslaMateClient {
    pool: PgPool,
    statement_timeout_ms: u64,
    evaluation_time_utc: Option<String>,
}

impl TeslaMateClient {
    pub fn from_env() -> Result<Self, McpError> {
        let database_url = std::env::var("TESLAMATE_DATABASE_URL")
            .unwrap_or_default()
            .trim()
            .to_string();
        if database_url.is_empty() {
            return Err(McpError::Config(
                "TESLAMATE_DATABASE_URL is required".to_string(),
            ));
        }

        let statement_timeout_ms: u64 = std::env::var("TESLAMATE_STATEMENT_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5_000)
            .clamp(500, 30_000);

        let max_connections: u32 = std::env::var("TESLAMATE_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5)
            .clamp(1, 20);

        Self::from_url(&database_url, statement_timeout_ms, max_connections)
    }

    /// Construct a strictly read-only lazy Postgres connection pool.
    /// Enforces `default_transaction_read_only=on` and `statement_timeout` at session startup.
    pub fn from_url(
        database_url: &str,
        statement_timeout_ms: u64,
        max_connections: u32,
    ) -> Result<Self, McpError> {
        Self::from_url_internal(database_url, statement_timeout_ms, max_connections, None)
    }

    pub fn from_url_with_evaluation_time(
        database_url: &str,
        statement_timeout_ms: u64,
        max_connections: u32,
        evaluation_time_utc: &str,
    ) -> Result<Self, McpError> {
        let evaluation_time_utc = evaluation_time_utc.trim();
        if evaluation_time_utc.is_empty() {
            return Err(McpError::Config(
                "evaluation time must not be empty".to_string(),
            ));
        }
        Self::from_url_internal(
            database_url,
            statement_timeout_ms,
            max_connections,
            Some(evaluation_time_utc.to_string()),
        )
    }

    fn from_url_internal(
        database_url: &str,
        statement_timeout_ms: u64,
        max_connections: u32,
        evaluation_time_utc: Option<String>,
    ) -> Result<Self, McpError> {
        let timeout_str = statement_timeout_ms.to_string();
        let options = PgConnectOptions::from_str(database_url)
            .map_err(|e| McpError::Config(format!("Invalid TESLAMATE_DATABASE_URL: {e}")))?
            .options([
                ("default_transaction_read_only", "on"),
                ("statement_timeout", timeout_str.as_str()),
            ]);

        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect_lazy_with(options);

        Ok(Self {
            pool,
            statement_timeout_ms,
            evaluation_time_utc,
        })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn statement_timeout_ms(&self) -> u64 {
        self.statement_timeout_ms
    }

    pub fn evaluation_time_utc(&self) -> Option<&str> {
        self.evaluation_time_utc.as_deref()
    }

    pub async fn db_health(&self) -> Result<Value, McpError> {
        let row = sqlx::query(
            r#"
            SELECT
                current_user::text AS db_user,
                current_setting('transaction_read_only')::text AS tx_read_only,
                current_setting('default_transaction_read_only')::text AS default_read_only,
                current_setting('statement_timeout')::text AS stmt_timeout,
                (
                    has_database_privilege(current_user, current_database(), 'CREATE')
                    OR EXISTS (
                        SELECT 1
                        FROM pg_namespace n
                        WHERE n.nspname !~ '^pg_'
                          AND n.nspname <> 'information_schema'
                          AND has_schema_privilege(current_user, n.oid, 'CREATE')
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM pg_class c
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
                          AND n.nspname !~ '^pg_'
                          AND n.nspname <> 'information_schema'
                          AND (
                              has_table_privilege(current_user, c.oid, 'INSERT')
                              OR has_table_privilege(current_user, c.oid, 'UPDATE')
                              OR has_table_privilege(current_user, c.oid, 'DELETE')
                              OR has_table_privilege(current_user, c.oid, 'TRUNCATE')
                              OR has_table_privilege(current_user, c.oid, 'TRIGGER')
                              OR pg_has_role(current_user, c.relowner, 'MEMBER')
                          )
                    )
                ) AS can_change_data,
                (SELECT COUNT(*)::bigint FROM cars) AS cars_count,
                (SELECT COUNT(*)::bigint FROM drives) AS drives_count,
                (SELECT COUNT(*)::bigint FROM charging_processes) AS charges_count,
                (SELECT to_char(MAX(date) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') FROM positions) AS latest_position_utc
            "#,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| sanitize_db_error("health check", &e))?;

        Ok(json!({
            "db_user": row.try_get::<String, _>("db_user").map_err(health_data_error)?,
            "transaction_read_only": row.try_get::<String, _>("tx_read_only").map_err(health_data_error)?,
            "default_transaction_read_only": row.try_get::<String, _>("default_read_only").map_err(health_data_error)?,
            "statement_timeout": row.try_get::<String, _>("stmt_timeout").map_err(health_data_error)?,
            "can_change_data": row.try_get::<bool, _>("can_change_data").map_err(health_data_error)?,
            "can_change_data_scope": "direct_role_privileges_only",
            "counts": {
                "cars": row.try_get::<i64, _>("cars_count").map_err(health_data_error)?,
                "drives": row.try_get::<i64, _>("drives_count").map_err(health_data_error)?,
                "charging_processes": row.try_get::<i64, _>("charges_count").map_err(health_data_error)?,
            },
            "latest_position_utc": row.try_get::<Option<String>, _>("latest_position_utc").map_err(health_data_error)?,
        }))
    }
}

#[async_trait]
impl HealthProbe for TeslaMateClient {
    async fn check(&self) -> (bool, bool) {
        let ok = sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .is_ok();
        (true, ok)
    }
}

fn health_data_error(err: sqlx::Error) -> McpError {
    sanitize_db_error("health check response", &err)
}

/// Log raw `sqlx::Error` server-side and return a sanitized upstream error without DB internals.
pub fn sanitize_db_error(operation: &str, err: &sqlx::Error) -> McpError {
    tracing::error!(operation = operation, error = %err, "TeslaMate database query failed");
    McpError::Upstream {
        status: 503,
        message: format!(
            "TeslaMate database unavailable during {operation}; check server logs for details"
        ),
    }
}
