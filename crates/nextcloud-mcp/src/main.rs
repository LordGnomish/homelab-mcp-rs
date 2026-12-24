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
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, BrokenUpstream, MarkedUpstream,
        R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};

    use mcp_core::upstream::CallKind;
    use nextcloud_mcp::client::{
        check_ocs_status, dav_user_path, decode_dav_href, normalize_webdav_path,
        parse_propfind_xml, NextcloudClient,
    };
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

    /// OCS JSON as Nextcloud 36 returns it: meta.status ok and statuscode 200 (v2) or 100 (v1).
    fn ocs_ok(statuscode: i64, data: Value) -> Value {
        json!({ "ocs": { "meta": { "status": "ok", "statuscode": statuscode, "message": "OK" }, "data": data } })
    }

    fn public_link(path: &str) -> Value {
        json!({
            "path": path,
            "share_type": 3,
            "expire_date": "2026-12-31",
            "confirm_public_link": true
        })
    }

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
                get(|| async {
                    Json(ocs_ok(
                        200,
                        json!({ "nextcloud": { "system": { "version": "30.0.4" } } }),
                    ))
                }),
            )
            .route(
                "/ocs/v2.php/search/providers/files/search",
                get(|| async { Json(ocs_ok(200, json!({ "entries": [{ "title": "report.pdf" }] }))) }),
            )
            .route(
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                get(|| async {
                    Json(ocs_ok(
                        200,
                        json!([
                            { "id": 7, "share_type": 3, "password": "example-hash", "share_with": "example-hash" },
                            { "id": 8, "share_type": 3, "password": null },
                            { "id": 9, "share_type": 0, "share_with": "bob" }
                        ]),
                    ))
                })
                .post(|| async { Json(ocs_ok(200, json!({ "id": 8, "token": "sharetok" }))) }),
            )
            .route(
                "/ocs/v2.php/apps/files_sharing/api/v1/shares/8",
                delete(|| async { Json(ocs_ok(200, json!([]))) }),
            )
            .route(
                "/ocs/v1.php/cloud/apps",
                get(|| async { Json(ocs_ok(100, json!({ "apps": ["files", "calendar"] }))) }),
            )
            .route(
                "/ocs/v1.php/cloud/users",
                get(|| async { Json(ocs_ok(100, json!({ "users": ["alice", "bob"] }))) }),
            )
            .route(
                "/ocs/v1.php/cloud/users/alice",
                get(|| async { Json(ocs_ok(100, json!({ "quota": { "used": 1024, "free": 99999 } }))) }),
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

    #[test]
    fn propfind_names_are_decoded() {
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/My%20File.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>4</d:getcontentlength></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/K%C3%BCche.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength></d:prop></d:propstat>
  </d:response>
</d:multistatus>"#;
        let items = parse_propfind_xml(xml).unwrap();
        assert_eq!(items[1]["name"], "My File.txt");
        assert_eq!(items[2]["name"], "Küche.txt");
        assert_eq!(
            decode_dav_href("/remote.php/dav/files/alice/Documents/My%20File.txt"),
            "/remote.php/dav/files/alice/Documents/My File.txt"
        );
        assert_eq!(
            dav_user_path("/remote.php/dav/files/alice/Documents/"),
            Some("/Documents".to_string())
        );
    }

    #[test]
    fn an_ocs_error_inside_http_200_is_an_error() {
        let failed = json!({
            "ocs": { "meta": { "status": "failure", "statuscode": 404, "message": "not found" }, "data": [] }
        });
        let err = check_ocs_status(&failed, CallKind::Read).unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        let v1_missing = json!({
            "ocs": { "meta": { "status": "failure", "statuscode": 998, "message": "not found" } }
        });
        assert!(check_ocs_status(&v1_missing, CallKind::Read).is_err());
        assert!(check_ocs_status(&ocs_ok(200, json!([])), CallKind::Read).is_ok());
        assert!(check_ocs_status(&ocs_ok(100, json!([])), CallKind::Read).is_ok());
        assert!(check_ocs_status(&json!({ "ocs": { "data": [] } }), CallKind::Read).is_err());
    }

    #[test]
    fn a_list_of_files_without_its_end_is_an_error() {
        for end in 0..SAMPLE_PROPFIND.len() {
            let cut_off = parse_propfind_xml(&SAMPLE_PROPFIND[..end]);
            assert!(cut_off.is_err(), "{end}");
        }
        // The folder itself is always in the list.
        assert!(parse_propfind_xml("<multistatus></multistatus>").is_err());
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
        assert_eq!(files["count"], 1);
        assert_eq!(files["entries"][0]["name"], "report.pdf");

        let shares = reg.get("list_shares").unwrap().call(json!({})).await;
        let shares = &shares.unwrap()["ocs"]["data"];
        assert_eq!(shares[0]["protected"], true);
        assert_eq!(shares[0]["share_with"], Value::Null);
        assert_eq!(shares[1]["protected"], false);
        assert_eq!(shares[2]["share_with"], "bob");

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
            .call(public_link("/Documents"))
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

    fn marked_answer(path: &str) -> Value {
        let data = match path.rsplit('/').next().unwrap() {
            _ if path.contains("/dav/") => return json!(SAMPLE_PROPFIND),
            "status.php" => {
                return json!({ "installed": true, "maintenance": false, "version": "30.0.4.1" })
            }
            "info" => json!({
                "nextcloud": {
                    "system": { "version": "30.0.4", "memcache.local": "apcu", "apps": { "num_installed": 40 } },
                    "storage": { "num_files": 9000 }
                },
                "server": { "webserver": "nginx", "php": { "version": "8.3" }, "database": { "type": "pgsql" } },
                "activeUsers": { "last24hours": 2 }
            }),
            "shares" => json!([
                { "id": "7", "share_type": 3, "path": "/a", "label": "holiday", "share_with": MARKER,
                  "url": format!("https://cloud.example.com/s/{MARKER}") },
                { "id": "9", "share_type": 0, "path": "/c", "share_with": "kim" }
            ]),
            "search" => {
                json!({ "entries": [{ "title": "report.pdf", "attributes": { "path": "/a" } }] })
            }
            "apps" => json!({ "apps": ["files"] }),
            "users" => json!({ "users": ["alice"] }),
            "alice" => json!({ "id": "alice", "quota": { "used": 1024, "relative": 0.1 } }),
            _ => panic!("no answer for {path}"),
        };
        ocs_ok(200, data)
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        // The numbers of the server are maps with free names.
        const FREE: &[&str] = &[
            "system",
            "storage",
            "php",
            "database",
            "activeUsers",
            "apps",
        ];
        let upstream = MarkedUpstream::spawn(marked_answer, FREE).await;
        let client = Arc::new(NextcloudClient::new_for_test(
            upstream.base.clone(),
            "alice",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_answers(
            &reg,
            &upstream,
            &[
                ("status", json!({}), Some("")),
                ("server_info", json!({}), Some("")),
                ("list_files", json!({ "path": "/Documents" }), None),
                ("search_files", json!({ "term": "report" }), Some("")),
                (
                    "get_file_metadata",
                    json!({ "path": "/Documents/report.pdf" }),
                    None,
                ),
                ("list_shares", json!({}), Some("")),
                ("list_apps", json!({}), Some("")),
                ("list_users", json!({}), Some("")),
                ("get_quota", json!({ "user_id": "alice" }), Some("")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(NextcloudClient::new_for_test(
            upstream.base.clone(),
            "alice",
        ));
        assert_health(&*client, &upstream, &[]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let to = json!({ "source_path": "/a.txt", "destination_path": "/b.txt" });
        let args = [("create_share", public_link("/a.txt")), ("move_path", to)];
        assert_broken_answers(&reg, &upstream, &args).await;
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
            .call(public_link("/Documents"))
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
