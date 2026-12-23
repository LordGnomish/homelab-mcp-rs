use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use nextcloud_mcp::client;
use nextcloud_mcp::tools;

const SERVICE_NAME: &str = "nextcloud-mcp";
const DEFAULT_PORT: u16 = 8775;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::NextcloudClient::from_env()?);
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

    use axum::http::{Method, StatusCode};
    use axum::routing::{any, delete, get};
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::json;

    use nextcloud_mcp::client::{normalize_webdav_path, parse_propfind_xml, NextcloudClient};
    use nextcloud_mcp::tools;

    const SAMPLE_PROPFIND: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype><d:collection/></d:resourcetype>
        <d:getlastmodified>Mon, 21 Dec 2026 10:00:00 GMT</d:getlastmodified>
      </d:prop>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/report.pdf</d:href>
    <d:propstat>
      <d:prop>
        <d:getcontentlength>4096</d:getcontentlength>
        <d:getcontenttype>application/pdf</d:getcontenttype>
        <d:getetag>"abc123"</d:getetag>
      </d:prop>
    </d:propstat>
  </d:response>
</d:multistatus>"#;

    async fn spawn_mock_nextcloud() -> String {
        let app = Router::new()
            .route(
                "/status.php",
                get(|| async {
                    Json(json!({ "installed": true, "maintenance": false, "version": "30.0.4.1" }))
                }),
            )
            .route(
                "/ocs/v2.php/apps/serverinfo/api/v1/info",
                get(|| async { Json(json!({ "ocs": { "data": { "nextcloud": { "system": { "version": "30.0.4" } } } } })) }),
            )
            .route(
                "/ocs/v2.php/search/providers/files/search",
                get(|| async { Json(json!({ "ocs": { "data": { "entries": [{ "title": "report.pdf" }] } } })) }),
            )
            .route(
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                get(|| async { Json(json!({ "ocs": { "data": [{ "id": 7, "path": "/Documents" }] } })) })
                    .post(|| async { Json(json!({ "ocs": { "data": { "id": 8, "token": "sharetok" } } })) }),
            )
            .route(
                "/ocs/v2.php/apps/files_sharing/api/v1/shares/8",
                delete(|| async { Json(json!({ "ocs": { "meta": { "statuscode": 200 } } })) }),
            )
            .route(
                "/ocs/v1.php/cloud/apps",
                get(|| async { Json(json!({ "ocs": { "data": { "apps": ["files", "calendar"] } } })) }),
            )
            .route(
                "/ocs/v1.php/cloud/users",
                get(|| async { Json(json!({ "ocs": { "data": { "users": ["alice", "bob"] } } })) }),
            )
            .route(
                "/ocs/v1.php/cloud/users/alice",
                get(|| async { Json(json!({ "ocs": { "data": { "quota": { "used": 1024, "free": 99999 } } } })) }),
            )
            .route(
                "/remote.php/dav/files/alice/{*path}",
                any(|method: Method| async move {
                    match method.as_str() {
                        "PROPFIND" => (StatusCode::MULTI_STATUS, SAMPLE_PROPFIND.to_string()),
                        "MKCOL" => (StatusCode::CREATED, String::new()),
                        "MOVE" => (StatusCode::CREATED, String::new()),
                        _ => (StatusCode::METHOD_NOT_ALLOWED, String::new()),
                    }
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
    fn path_normalization_rejects_traversal_and_injection() {
        assert_eq!(normalize_webdav_path("/").unwrap(), "/");
        assert_eq!(
            normalize_webdav_path("Documents/2026/").unwrap(),
            "/Documents/2026"
        );
        assert!(normalize_webdav_path("../etc/passwd").is_err());
        assert!(normalize_webdav_path("/Documents/../../secret").is_err());
        assert!(normalize_webdav_path("/Documents/%2e%2e/secret").is_err());
        assert!(normalize_webdav_path("https://evil.example/x").is_err());
        assert!(normalize_webdav_path(r"/bad\path").is_err());
        assert!(normalize_webdav_path("/bad\0null").is_err());
        assert!(normalize_webdav_path("/bad?query=1").is_err());
    }

    #[test]
    fn parses_propfind_xml() {
        let items = parse_propfind_xml(SAMPLE_PROPFIND).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["is_dir"], true);
        assert_eq!(items[1]["name"], "report.pdf");
        assert_eq!(items[1]["content_length"], 4096);
        assert_eq!(items[1]["etag"], "abc123");
    }

    #[tokio::test]
    async fn registers_all_13_tools_and_executes_read_and_write() {
        let base = spawn_mock_nextcloud().await;
        let client = Arc::new(NextcloudClient::new_for_test(base, "alice"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 13);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 9);

        let st = reg.get("status").unwrap().call(json!({})).await.unwrap();
        assert_eq!(st["installed"], true);

        let files = reg
            .get("list_files")
            .unwrap()
            .call(json!({ "path": "/Documents" }))
            .await
            .unwrap();
        assert_eq!(files["count"], 2);

        let mk = reg
            .get("create_folder")
            .unwrap()
            .call(json!({ "path": "/Documents/New" }))
            .await
            .unwrap();
        assert_eq!(mk["created"], true);

        let sh = reg
            .get("create_share")
            .unwrap()
            .call(json!({ "path": "/Documents", "share_type": 3, "expire_date": "2026-12-31" }))
            .await
            .unwrap();
        assert_eq!(sh["ocs"]["data"]["id"], 8);

        let del = reg
            .get("delete_share")
            .unwrap()
            .call(json!({ "share_id": 8 }))
            .await
            .unwrap();
        assert_eq!(del["ocs"]["meta"]["statuscode"], 200);

        let mv = reg
            .get("move_path")
            .unwrap()
            .call(json!({ "source_path": "/Documents/a.txt", "destination_path": "/Documents/b.txt" }))
            .await
            .unwrap();
        assert_eq!(mv["moved"], true);

        // Traversal rejected on move_path
        assert!(reg
            .get("move_path")
            .unwrap()
            .call(json!({ "source_path": "/Documents/../secret", "destination_path": "/Documents/b.txt" }))
            .await
            .is_err());
    }

    async fn spawn_secret_mock_nextcloud() -> String {
        let app = Router::new()
            .route(
                "/remote.php/dav/files/alice/{*path}",
                any(|method: Method| async move {
                    match method.as_str() {
                        "PROPFIND" => (StatusCode::MULTI_STATUS, SAMPLE_PROPFIND.to_string()),
                        _ => (StatusCode::METHOD_NOT_ALLOWED, String::new()),
                    }
                }),
            )
            .fallback(get(|uri: axum::http::Uri| async move {
                let mut body = if uri.path().contains("status.php") {
                    json!({ "installed": true, "maintenance": false, "version": "30.0.4.1" })
                } else if uri.path().contains("/shares") {
                    json!({ "ocs": { "meta": { "statuscode": 200 }, "data": [{ "id": 7, "path": "/Documents", "token": "sharetok" }] } })
                } else if uri.path().contains("/search/") {
                    json!({ "ocs": { "data": { "entries": [{ "title": "report.pdf" }] } } })
                } else if uri.path().contains("/apps") {
                    json!({ "ocs": { "data": { "apps": ["files"] } } })
                } else if uri.path().contains("/users/alice") {
                    json!({ "ocs": { "data": { "id": "alice", "quota": { "used": 1024 } } } })
                } else if uri.path().contains("/users") {
                    json!({ "ocs": { "data": { "users": ["alice"] } } })
                } else {
                    json!({ "ocs": { "data": { "nextcloud": { "system": { "version": "30.0.4" } } } } })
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
        let base = spawn_secret_mock_nextcloud().await;
        let client = Arc::new(NextcloudClient::new_for_test(base, "alice"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_read_tools_hide_secret_marker(
            &reg,
            &[
                ("status", json!({})),
                ("server_info", json!({})),
                ("list_files", json!({ "path": "/Documents" })),
                ("search_files", json!({ "term": "report" })),
                (
                    "get_file_metadata",
                    json!({ "path": "/Documents/report.pdf" }),
                ),
                ("list_shares", json!({})),
                ("list_apps", json!({})),
                ("list_users", json!({})),
                ("get_quota", json!({ "user_id": "alice" })),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(NextcloudClient::new_for_test(base, "alice"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    #[tokio::test]
    async fn every_tool_is_named_and_cannot_send_to_a_person() {
        let (refuse_base, _port, hits) =
            mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let refuse_client = Arc::new(NextcloudClient::new_for_test(refuse_base, "alice"));
        let mut refuse_reg = ToolRegistry::new();
        tools::register_all(&mut refuse_reg, refuse_client);

        let allow_base = spawn_mock_nextcloud().await;
        let allow_client = Arc::new(NextcloudClient::new_for_test(allow_base, "alice"));
        let mut allow_reg = ToolRegistry::new();
        tools::register_all(&mut allow_reg, allow_client);

        let listed: Vec<String> = refuse_reg.list().into_iter().map(|d| d.name).collect();
        let table = [
            ("status", json!({}), false),
            ("server_info", json!({}), false),
            ("list_files", json!({ "path": "/Documents" }), false),
            ("search_files", json!({ "term": "report" }), false),
            ("get_file_metadata", json!({ "path": "/Documents" }), false),
            ("list_shares", json!({}), false),
            ("list_apps", json!({}), false),
            ("list_users", json!({}), false),
            ("get_quota", json!({}), false),
            ("create_folder", json!({ "path": "/Documents/New" }), false),
            (
                "create_share",
                json!({
                    "path": "/Documents",
                    "share_type": 0,
                    "share_with": "bob"
                }),
                true,
            ),
            ("delete_share", json!({ "share_id": 8 }), false),
            (
                "move_path",
                json!({
                    "source_path": "/Documents/a.txt",
                    "destination_path": "/Documents/b.txt"
                }),
                false,
            ),
        ];

        assert_eq!(listed.len(), 13);
        assert_eq!(table.len(), 13);
        for name in &listed {
            assert!(
                table.iter().any(|(tool, _, _)| tool == name),
                "table must name tool {name}"
            );
        }

        for (tool, args, refused) in table {
            if refused {
                let handler = refuse_reg
                    .get(tool)
                    .unwrap_or_else(|| panic!("missing tool {tool}"));
                let before = hits.load(std::sync::atomic::Ordering::SeqCst);
                let result = handler.call(args).await;
                assert!(
                    matches!(result, Err(mcp_core::error::McpError::Forbidden(_))),
                    "{tool} must refuse a notifying share, got {result:?}"
                );
                assert_eq!(
                    hits.load(std::sync::atomic::Ordering::SeqCst),
                    before,
                    "{tool}: refused call must make zero upstream calls"
                );
            } else {
                let handler = allow_reg
                    .get(tool)
                    .unwrap_or_else(|| panic!("missing tool {tool}"));
                let def = handler.definition();
                let desc = def.description.to_lowercase();
                assert!(
                    !desc.contains("email share"),
                    "{tool} must not send to a person"
                );
                handler.call(args).await.unwrap_or_else(|e| {
                    panic!("{tool} should run without sending to a person, got {e}")
                });
            }
        }

        allow_reg
            .get("create_share")
            .unwrap()
            .call(json!({ "path": "/Documents", "share_type": 3, "expire_date": "2026-12-31" }))
            .await
            .expect("public-link shares remain available");

        for (share_type, share_with) in [(0, "bob"), (1, "family"), (4, "bob@example.com")] {
            let before = hits.load(std::sync::atomic::Ordering::SeqCst);
            let result = refuse_reg
                .get("create_share")
                .unwrap()
                .call(json!({
                    "path": "/Documents",
                    "share_type": share_type,
                    "share_with": share_with
                }))
                .await;
            assert!(
                matches!(result, Err(mcp_core::error::McpError::Forbidden(_))),
                "share_type {share_type} must be refused"
            );
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before);
        }

        let before = hits.load(std::sync::atomic::Ordering::SeqCst);
        let with_recipient = refuse_reg
            .get("create_share")
            .unwrap()
            .call(json!({
                "path": "/Documents",
                "share_type": 3,
                "share_with": "bob@example.com"
            }))
            .await;
        assert!(matches!(
            with_recipient,
            Err(mcp_core::error::McpError::Forbidden(_))
        ));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before);
    }
}
