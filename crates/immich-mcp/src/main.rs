mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "immich-mcp";
const DEFAULT_PORT: u16 = 8772;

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

    let client = Arc::new(client::ImmichClient::from_env().unwrap_or_else(|e| {
        eprintln!("Immich client error: {e}");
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

    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use crate::client::ImmichClient;
    use crate::tools::{self, validate_uuid};

    const SAMPLE_ALBUM_ID: &str = "11111111-2222-3333-4444-555555555555";
    const SAMPLE_ASSET_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    async fn spawn_mock_immich() -> String {
        let app = Router::new()
            .route(
                "/api/server/ping",
                get(|| async { Json(json!({ "res": "pong" })) }),
            )
            .route(
                "/api/server/statistics",
                get(|| async {
                    Json(json!({ "photos": 1200, "videos": 80, "usage": 10737418240_u64 }))
                }),
            )
            .route(
                "/api/albums",
                get(|| async {
                    Json(json!([{ "id": SAMPLE_ALBUM_ID, "albumName": "Alps 2026" }]))
                })
                .post(|Json(b): Json<Value>| async move {
                    Json(json!({ "id": SAMPLE_ALBUM_ID, "albumName": b["albumName"] }))
                }),
            )
            .route(
                "/api/albums/{id}/assets",
                put(|Json(b): Json<Value>| async move {
                    Json(json!([{ "id": b["ids"][0], "success": true }]))
                }),
            )
            .route(
                "/api/search/smart",
                post(|Json(_b): Json<Value>| async {
                    Json(json!({ "assets": { "total": 1, "items": [{ "id": SAMPLE_ASSET_ID }] } }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn validates_uuids() {
        assert!(validate_uuid(SAMPLE_ALBUM_ID, "album_id").is_ok());
        assert!(validate_uuid("not-a-uuid", "album_id").is_err());
        assert!(validate_uuid("../etc/passwd", "album_id").is_err());
    }

    #[tokio::test]
    async fn registers_all_10_tools_and_executes_read_write() {
        let base = spawn_mock_immich().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 10);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 8);

        let pong = reg.get("ping").unwrap().call(json!({})).await.unwrap();
        assert_eq!(pong["res"], "pong");

        let found = reg
            .get("search_assets")
            .unwrap()
            .call(json!({ "query": "snowy mountains" }))
            .await
            .unwrap();
        assert_eq!(found["assets"]["total"], 1);

        let added = reg
            .get("add_assets_to_album")
            .unwrap()
            .call(json!({ "album_id": SAMPLE_ALBUM_ID, "asset_ids": [SAMPLE_ASSET_ID] }))
            .await
            .unwrap();
        assert_eq!(added[0]["success"], true);

        // Invalid UUID rejected
        assert!(reg
            .get("get_album")
            .unwrap()
            .call(json!({ "album_id": "invalid" }))
            .await
            .is_err());
    }
}
