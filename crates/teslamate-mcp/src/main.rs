use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use teslamate_mcp::client;
use teslamate_mcp::tools;

const SERVICE_NAME: &str = "teslamate-mcp";
const DEFAULT_PORT: u16 = 8768;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::TeslaMateClient::from_env()?);
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, mcp_core::error::McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mcp_core::protocol::ToolRegistry;
    use serde_json::json;

    use teslamate_mcp::client::TeslaMateClient;
    use teslamate_mcp::tools;

    #[tokio::test]
    async fn registers_all_12_strictly_read_only_tools_and_validates_inputs() {
        let client = Arc::new(
            TeslaMateClient::from_url(
                "postgres://teslamate_ro:example@127.0.0.1:5432/teslamate",
                5000,
                4,
            )
            .expect("lazy pool creation should succeed"),
        );
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 12);
        for def in reg.list() {
            assert!(
                def.annotations.read_only_hint,
                "{} must be strictly read-only",
                def.name
            );
            assert!(
                !def.annotations.destructive_hint,
                "{} must never be destructive",
                def.name
            );
        }

        // Validation rejects invalid parameters before any DB call
        assert!(reg
            .get("get_car_status")
            .unwrap()
            .call(json!({ "car_id": 0 }))
            .await
            .is_err());
        assert!(reg
            .get("get_drive_details")
            .unwrap()
            .call(json!({ "drive_id": -5 }))
            .await
            .is_err());
        assert!(reg
            .get("get_efficiency_stats")
            .unwrap()
            .call(json!({ "car_id": 1, "days": 999 }))
            .await
            .is_err());
        assert!(reg
            .get("list_drives")
            .unwrap()
            .call(json!({ "limit": 5000 }))
            .await
            .is_err());
        assert!(reg
            .get("get_monthly_summary")
            .unwrap()
            .call(json!({ "car_id": 1, "months": 0 }))
            .await
            .is_err());
    }

    #[test]
    fn rejects_invalid_database_url() {
        assert!(TeslaMateClient::from_url("not-a-postgres-url", 5000, 4).is_err());
    }

    #[test]
    fn sanitize_db_error_hides_raw_sqlx_internals() {
        let raw = sqlx::Error::Protocol(
            "password authentication failed for user teslamate_ro at 198.51.100.42:5432; relation secret_table does not exist"
                .to_string(),
        );
        let sanitized = teslamate_mcp::client::sanitize_db_error("health check", &raw);
        match sanitized {
            mcp_core::error::McpError::Upstream { status, message } => {
                assert_eq!(status, 503);
                assert!(message.contains("health check"));
                assert!(!message.contains("password"));
                assert!(!message.contains("teslamate_ro"));
                assert!(!message.contains("198.51.100.42"));
                assert!(!message.contains("secret_table"));
            }
            other => panic!("expected McpError::Upstream, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (_base, port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(
            TeslaMateClient::from_url(
                &format!("postgres://teslamate_ro:example@127.0.0.1:{port}/teslamate"),
                1000,
                1,
            )
            .expect("lazy pool creation should succeed"),
        );
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }
}
