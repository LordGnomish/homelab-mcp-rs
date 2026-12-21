mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "hetzner-mcp";
const DEFAULT_PORT: u16 = 8766;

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

    let client = Arc::new(
        client::HetznerReadOnlyClient::from_env().unwrap_or_else(|e| {
            eprintln!("Hetzner client error: {e}");
            std::process::exit(1);
        }),
    );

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

    use axum::routing::get;
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::json;

    use crate::client::HetznerReadOnlyClient;
    use crate::tools;

    async fn spawn_mock_hetzner() -> String {
        let app = Router::new()
            .route(
                "/servers",
                get(|| async { Json(json!({ "servers": [{ "id": 101, "name": "edge-01", "status": "running" }] })) }),
            )
            .route(
                "/servers/101",
                get(|| async { Json(json!({ "server": { "id": 101, "name": "edge-01" } })) }),
            )
            .route(
                "/pricing",
                get(|| async { Json(json!({ "pricing": { "currency": "EUR" } })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_14_get_only_tools_and_validates() {
        let base = spawn_mock_hetzner().await;
        let client = Arc::new(HetznerReadOnlyClient::new_for_test(
            base,
            "example-ro-token",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 14);
        for def in reg.list() {
            assert!(
                def.annotations.read_only_hint,
                "{} must be read-only",
                def.name
            );
            assert!(
                !def.annotations.destructive_hint,
                "{} must not be destructive",
                def.name
            );
        }

        let servers = reg
            .get("list_servers")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(servers["servers"][0]["name"], "edge-01");

        let detail = reg
            .get("get_server")
            .unwrap()
            .call(json!({ "server_id": 101 }))
            .await
            .unwrap();
        assert_eq!(detail["server"]["id"], 101);

        // Negative server_id rejected
        assert!(reg
            .get("get_server")
            .unwrap()
            .call(json!({ "server_id": -1 }))
            .await
            .is_err());

        // Invalid sort rejected
        assert!(reg
            .get("list_actions")
            .unwrap()
            .call(json!({ "sort": "DROP TABLE" }))
            .await
            .is_err());

        let pricing = reg
            .get("get_pricing")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(pricing["pricing"]["currency"], "EUR");
    }
}
