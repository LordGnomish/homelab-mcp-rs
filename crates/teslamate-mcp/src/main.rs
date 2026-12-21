mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "teslamate-mcp";
const DEFAULT_PORT: u16 = 8768;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let config = ServerConfig::from_env(SERVICE_NAME, env!("CARGO_PKG_VERSION"), DEFAULT_PORT)
        .unwrap_or_else(|e| {
            eprintln!("Configuration error: {e}");
            std::process::exit(1);
        });

    let client = Arc::new(client::TeslaMateClient::from_env().unwrap_or_else(|e| {
        eprintln!("TeslaMate DB client error: {e}");
        std::process::exit(1);
    }));

    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, Arc::clone(&client));

    if let Err(e) = serve(config, registry, client).await {
        eprintln!("Server error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mcp_core::protocol::ToolRegistry;
    use serde_json::json;

    use crate::client::TeslaMateClient;
    use crate::tools;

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
}
