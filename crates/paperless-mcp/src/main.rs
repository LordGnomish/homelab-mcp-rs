mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "paperless-mcp";
const DEFAULT_PORT: u16 = 8770;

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

    let client = Arc::new(client::PaperlessClient::from_env().unwrap_or_else(|e| {
        eprintln!("Paperless-ngx client error: {e}");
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

    use axum::routing::get;
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use crate::client::PaperlessClient;
    use crate::tools;

    async fn spawn_mock_paperless() -> String {
        let app = Router::new()
            .route(
                "/api/documents/",
                get(|| async {
                    Json(json!({ "count": 1, "results": [{ "id": 42, "title": "Invoice 2026" }] }))
                }),
            )
            .route(
                "/api/documents/42/",
                get(|| async {
                    Json(json!({ "id": 42, "title": "Invoice 2026", "tags": [1, 2] }))
                })
                .patch(|Json(body): Json<Value>| async move {
                    Json(json!({ "id": 42, "updated": body }))
                }),
            )
            .route(
                "/api/tags/",
                get(|| async {
                    Json(json!({ "count": 2, "results": [{ "id": 1, "name": "tax" }] }))
                })
                .post(|Json(body): Json<Value>| async move {
                    Json(json!({ "id": 9, "name": body["name"] }))
                }),
            )
            .route(
                "/api/statistics/",
                get(|| async { Json(json!({ "documents_total": 120, "documents_inbox": 3 })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_11_tools_and_validates_read_write() {
        let base = spawn_mock_paperless().await;
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 11);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 8);

        let docs = reg
            .get("search_documents")
            .unwrap()
            .call(json!({ "query": "Invoice", "ordering": "-created" }))
            .await
            .unwrap();
        assert_eq!(docs["count"], 1);

        let updated = reg
            .get("assign_document_tags")
            .unwrap()
            .call(json!({ "document_id": 42, "tag_ids": [3], "mode": "add" }))
            .await
            .unwrap();
        assert_eq!(updated["updated"]["tags"], json!([1, 2, 3]));

        let tag = reg
            .get("create_tag")
            .unwrap()
            .call(json!({ "name": "receipts", "color": "#2b6cb0" }))
            .await
            .unwrap();
        assert_eq!(tag["id"], 9);

        // Invalid color rejected
        assert!(reg
            .get("create_tag")
            .unwrap()
            .call(json!({ "name": "bad", "color": "red" }))
            .await
            .is_err());

        // Invalid ordering rejected
        assert!(reg
            .get("search_documents")
            .unwrap()
            .call(json!({ "ordering": "DROP TABLE" }))
            .await
            .is_err());
    }
}
