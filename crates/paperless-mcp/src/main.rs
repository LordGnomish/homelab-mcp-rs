use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use paperless_mcp::client;
use paperless_mcp::tools;

const SERVICE_NAME: &str = "paperless-mcp";
const DEFAULT_PORT: u16 = 8770;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::PaperlessClient::from_env()?);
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

    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use paperless_mcp::client::PaperlessClient;
    use paperless_mcp::tools;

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
                "/api/documents/999/",
                get(|| async {
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "detail": "Not found." })),
                    )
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
                "/api/correspondents/",
                get(|| async {
                    Json(json!({ "count": 1, "results": [{ "id": 5, "name": "Stadtwerke" }] }))
                }),
            )
            .route(
                "/api/document_types/",
                get(|| async {
                    Json(json!({ "count": 1, "results": [{ "id": 3, "name": "Invoice" }] }))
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
    async fn registers_all_11_tools_with_expected_annotations() {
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
    }

    #[tokio::test]
    async fn read_tools_execute_and_handle_upstream_errors() {
        let base = spawn_mock_paperless().await;
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let docs = reg
            .get("search_documents")
            .unwrap()
            .call(json!({ "query": "Invoice", "ordering": "-created" }))
            .await
            .unwrap();
        assert_eq!(docs["count"], 1);

        let doc = reg
            .get("get_document")
            .unwrap()
            .call(json!({ "document_id": 42 }))
            .await
            .unwrap();
        assert_eq!(doc["title"], "Invoice 2026");

        let stats = reg
            .get("get_statistics")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(stats["documents_total"], 120);

        // 404 from upstream returns error
        assert!(reg
            .get("get_document")
            .unwrap()
            .call(json!({ "document_id": 999 }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn validates_search_ordering_ids_colors_and_tag_modes() {
        let base = spawn_mock_paperless().await;
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        // Invalid ordering rejected
        assert!(reg
            .get("search_documents")
            .unwrap()
            .call(json!({ "ordering": "DROP TABLE" }))
            .await
            .is_err());

        // Non-positive document_id rejected
        assert!(reg
            .get("get_document")
            .unwrap()
            .call(json!({ "document_id": 0 }))
            .await
            .is_err());

        // Invalid color rejected
        assert!(reg
            .get("create_tag")
            .unwrap()
            .call(json!({ "name": "bad", "color": "red" }))
            .await
            .is_err());

        // Control chars in tag name rejected
        assert!(reg
            .get("create_tag")
            .unwrap()
            .call(json!({ "name": "bad\nname" }))
            .await
            .is_err());

        // Invalid tag mode rejected
        assert!(reg
            .get("assign_document_tags")
            .unwrap()
            .call(json!({ "document_id": 42, "tag_ids": [3], "mode": "merge" }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn write_tools_update_tags_metadata_and_create_tags() {
        let base = spawn_mock_paperless().await;
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let added = reg
            .get("assign_document_tags")
            .unwrap()
            .call(json!({ "document_id": 42, "tag_ids": [3], "mode": "add" }))
            .await
            .unwrap();
        assert_eq!(added["updated"]["tags"], json!([1, 2, 3]));

        let removed = reg
            .get("assign_document_tags")
            .unwrap()
            .call(json!({ "document_id": 42, "tag_ids": [1], "mode": "remove" }))
            .await
            .unwrap();
        assert_eq!(removed["updated"]["tags"], json!([2]));

        let replaced = reg
            .get("assign_document_tags")
            .unwrap()
            .call(json!({ "document_id": 42, "tag_ids": [9], "mode": "set" }))
            .await
            .unwrap();
        assert_eq!(replaced["updated"]["tags"], json!([9]));

        let meta = reg
            .get("update_document_metadata")
            .unwrap()
            .call(json!({ "document_id": 42, "title": "Invoice 2026 Paid" }))
            .await
            .unwrap();
        assert_eq!(meta["updated"]["title"], "Invoice 2026 Paid");

        let tag = reg
            .get("create_tag")
            .unwrap()
            .call(json!({ "name": "receipts", "color": "#2b6cb0" }))
            .await
            .unwrap();
        assert_eq!(tag["id"], 9);
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    async fn spawn_secret_mock_paperless() -> String {
        let app = Router::new().fallback(get(|uri: axum::http::Uri| async move {
            let mut body = if uri.path().contains("/documents/42") {
                json!({ "id": 42, "title": "Invoice 2026", "tags": [1, 2], "content": "paid" })
            } else if uri.path().contains("/statistics") {
                json!({ "documents_total": 120, "documents_inbox": 3 })
            } else {
                json!({ "count": 1, "results": [{ "id": 42, "title": "Invoice 2026", "name": "tax" }] })
            };
            mcp_core::test_support::inject_r5_secret_fields(&mut body);
            Json(body)
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn read_tools_keep_upstream_secrets_out_of_answers() {
        let base = spawn_secret_mock_paperless().await;
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_read_tools_hide_secret_marker(
            &reg,
            &[
                ("search_documents", json!({})),
                ("get_document", json!({ "document_id": 42 })),
                ("list_tags", json!({})),
                ("list_correspondents", json!({})),
                ("list_document_types", json!({})),
                ("list_storage_paths", json!({})),
                ("list_saved_views", json!({})),
                ("get_statistics", json!({})),
            ],
        )
        .await;
    }
}
