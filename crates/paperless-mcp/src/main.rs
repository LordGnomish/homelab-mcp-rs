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
    use std::sync::{Arc, Mutex};

    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use mcp_core::project::finish;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, checked, serve, BrokenUpstream,
        MarkedUpstream,
    };
    use serde_json::{json, Value};

    use paperless_mcp::client::PaperlessClient;
    use paperless_mcp::tools;

    const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");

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
        serve(checked(OPENAPI, app)).await
    }

    async fn spawn_results_mock(answer: Value) -> (String, Arc<Mutex<Vec<String>>>) {
        spawn_results_mock_at("/api/documents/", answer).await
    }

    async fn spawn_results_mock_at(
        path: &'static str,
        answer: Value,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let get_calls = Arc::clone(&calls);
        let get_answer = answer.clone();
        let post_calls = Arc::clone(&calls);
        let app = Router::new().route(
            path,
            get(move || {
                let calls = Arc::clone(&get_calls);
                let answer = get_answer.clone();
                async move {
                    calls.lock().unwrap().push(format!("GET {path}"));
                    Json(answer)
                }
            })
            .post(move || {
                let calls = Arc::clone(&post_calls);
                let answer = answer.clone();
                async move {
                    calls.lock().unwrap().push(format!("POST {path}"));
                    Json(answer)
                }
            }),
        );
        (serve(app).await, calls)
    }

    fn test_registry(base: String) -> ToolRegistry {
        let client = Arc::new(PaperlessClient::new_for_test(base, "example-token"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        reg
    }

    async fn assert_get_error(
        reg: &ToolRegistry,
        tool: &str,
        calls: &Arc<Mutex<Vec<String>>>,
        receipt: &str,
        expected_error: &str,
    ) {
        let error = reg.get(tool).unwrap().call(json!({})).await.unwrap_err();
        assert_eq!(error.to_string(), expected_error);
        assert_eq!(calls.lock().unwrap().as_slice(), [receipt]);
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

    fn marked_answer(path: &str) -> Value {
        let document = json!({
            "id": 42, "title": "Invoice 2026", "tags": [1, 2], "mime_type": "application/pdf",
            "notes": [{ "note": "paid", "created": "2026-12-21" }],
            "custom_fields": [{ "field": 3, "value": "2026-14" }]
        });
        let entry = match path.trim_start_matches("/api/") {
            "documents/42/" => {
                let mut document = document;
                document["content"] = json!("Invoice text");
                return document;
            }
            "statistics/" => {
                return json!({
                    "documents_total": 120, "inbox_tags": [3],
                    "document_file_type_counts": [{ "mime_type": "application/pdf", "mime_type_count": 120 }]
                })
            }
            "documents/" => {
                let mut document = document;
                document["__search_hit__"] = json!({ "score": 1.5, "highlights": "<b>paid</b>" });
                document
            }
            "tags/" => json!({
            "id": 1, "name": "tax", "parent": 5, "children": [{ "id": 6, "name": "2026" }]
            }),
            "correspondents/" => {
                json!({ "id": 2, "name": "Example Ltd", "last_correspondence": "2026-12-01" })
            }
            "document_types/" => json!({ "id": 3, "name": "invoice" }),
            "storage_paths/" => json!({ "id": 4, "name": "by year", "path": "{{ created_year }}" }),
            "saved_views/" => {
                json!({ "id": 5, "filter_rules": [{ "rule_type": 6, "value": "1" }] })
            }
            _ => panic!("no answer for {path}"),
        };
        json!({ "count": 1, "next": null, "results": [entry] })
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        const FREE: &[&str] = &["children"];
        let more = json!({ "query": "paid", "tag_ids": [1, 2] });
        let upstream = MarkedUpstream::spawn_checked(marked_answer, FREE, OPENAPI, more).await;
        let client = Arc::new(PaperlessClient::new_for_test(
            upstream.base.clone(),
            "example-token",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_answers(
            &reg,
            &upstream,
            &[
                ("search_documents", json!({}), Some("")),
                ("get_document", json!({ "document_id": 42 }), Some("")),
                ("list_tags", json!({}), Some("")),
                ("list_correspondents", json!({}), Some("")),
                ("list_document_types", json!({}), Some("")),
                ("list_storage_paths", json!({}), Some("")),
                ("list_saved_views", json!({}), Some("")),
                ("get_statistics", json!({}), Some("")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn document_lists_require_results_but_accept_empty_lists() {
        for answer in [
            json!({ "count": 7, "next": null }),
            json!({ "count": 7, "results": null }),
            json!({ "count": 7, "results": { "id": 42 } }),
            json!({ "count": 7, "results": 7 }),
            json!({ "count": 7, "results": "none" }),
            json!(null),
            json!("bad"),
        ] {
            let (base, calls) = spawn_results_mock(answer).await;
            let reg = test_registry(base);
            assert_get_error(
                &reg,
                "search_documents",
                &calls,
                "GET /api/documents/",
                "upstream HTTP 502: the answer has no list of results",
            )
            .await;
        }

        for (answer, expected) in [
            (json!([]), json!([])),
            (
                json!([{ "id": 42, "title": "Invoice" }]),
                json!([{ "id": 42, "title": "Invoice" }]),
            ),
            (
                json!({ "count": 0, "next": null, "previous": null, "results": [] }),
                json!({ "count": 0, "next": null, "previous": null, "results": [] }),
            ),
            (
                json!({
                    "count": 2,
                    "next": null,
                    "previous": null,
                    "results": [{ "id": 42, "title": "Invoice" }]
                }),
                json!({
                    "count": 2,
                    "next": null,
                    "previous": null,
                    "results": [{ "id": 42, "title": "Invoice" }]
                }),
            ),
        ] {
            let (base, calls) = spawn_results_mock(answer).await;
            let reg = test_registry(base);
            let projected = reg
                .get("search_documents")
                .unwrap()
                .call(json!({}))
                .await
                .unwrap();
            assert_eq!(projected, expected);
            assert_eq!(calls.lock().unwrap().as_slice(), ["GET /api/documents/"]);
        }
    }

    #[tokio::test]
    async fn document_list_entries_must_be_objects() {
        for answer in [
            json!([null]),
            json!([{ "id": 42, "title": "Invoice" }, 7]),
            json!({
                "count": 2,
                "results": [{ "id": 42, "title": "Invoice" }, null]
            }),
            json!({
                "count": 2,
                "results": [{ "id": 42, "title": "Invoice" }, ["nested"]]
            }),
            json!({
                "count": 2,
                "results": ["bad", { "id": 42, "title": "Invoice" }]
            }),
        ] {
            let (base, calls) = spawn_results_mock(answer).await;
            let reg = test_registry(base);
            assert_get_error(
                &reg,
                "search_documents",
                &calls,
                "GET /api/documents/",
                "upstream HTTP 502: the answer has no list of result objects",
            )
            .await;
        }

        let answer = json!({
            "count": 3,
            "next": null,
            "previous": null,
            "results": [
                { "id": 42, "title": "Invoice", "unknown": "drop" },
                { "id": 43, "title": "Receipt", "another_unknown": true }
            ]
        });
        let (base, calls) = spawn_results_mock(answer).await;
        let reg = test_registry(base);
        let projected = reg
            .get("search_documents")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        let texts = finish(projected, true).unwrap();
        assert_eq!(
            texts,
            vec![
                json!({
                    "count": 3,
                    "next": null,
                    "previous": null,
                    "results": [
                        { "id": 42, "title": "Invoice" },
                        { "id": 43, "title": "Receipt" }
                    ]
                })
                .to_string(),
                "Not shown, because secret or not on the list of this tool: results[].{another_unknown,unknown}".to_string(),
            ]
        );
        assert_eq!(calls.lock().unwrap().as_slice(), ["GET /api/documents/"]);
    }

    #[tokio::test]
    async fn macro_list_entries_must_be_objects() {
        for answer in [
            json!({
                "count": 2,
                "results": [{ "id": 1, "name": "tax" }, null]
            }),
            json!({
                "count": 2,
                "results": [["nested"], { "id": 1, "name": "tax" }]
            }),
            json!({
                "count": 2,
                "results": [{ "id": 1, "name": "tax" }, false]
            }),
        ] {
            let (base, calls) = spawn_results_mock_at("/api/tags/", answer).await;
            let reg = test_registry(base);
            assert_get_error(
                &reg,
                "list_tags",
                &calls,
                "GET /api/tags/",
                "upstream HTTP 502: the answer has no list of result objects",
            )
            .await;
        }

        let answer = json!({
            "count": 1,
            "next": null,
            "previous": null,
            "results": [
                { "id": 1, "name": "tax", "document_count": 4, "unknown": "drop" }
            ]
        });
        let (base, calls) = spawn_results_mock_at("/api/tags/", answer).await;
        let reg = test_registry(base);
        let projected = reg.get("list_tags").unwrap().call(json!({})).await.unwrap();
        let texts = finish(projected, true).unwrap();
        assert_eq!(
            texts,
            vec![
                json!({
                    "count": 1,
                    "next": null,
                    "previous": null,
                    "results": [{ "id": 1, "name": "tax", "document_count": 4 }]
                })
                .to_string(),
                "Not shown, because secret or not on the list of this tool: results[].unknown"
                    .to_string(),
            ]
        );
        assert_eq!(calls.lock().unwrap().as_slice(), ["GET /api/tags/"]);
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(PaperlessClient::new_for_test(
            upstream.base.clone(),
            "example-token",
        ));
        assert_health(&*client, &upstream, &[""]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let title = json!({ "document_id": 7, "title": "Lab" });
        assert_broken_answers(&reg, &upstream, &[("update_document_metadata", title)]).await;
    }
}
