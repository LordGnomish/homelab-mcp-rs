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
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::routing::{any, delete, get};
    use axum::{Json, Router};
    use mcp_core::protocol::{validate_tool_arguments, ToolRegistry};
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, checked, serve, BrokenUpstream,
        MarkedUpstream, R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};

    use nextcloud_mcp::client::{normalize_webdav_path, parse_propfind_xml, NextcloudClient};
    use nextcloud_mcp::tools;

    const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");

    // What Nextcloud 35.0.4 says about invented files and links, recorded on 24 December 2026. The
    // new link comes from 33.0.3: up to there the hash of the password is in two fields.

    const SAMPLE_PROPFIND: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns">
<d:response><d:href>/remote.php/dav/files/alice/Documents/</d:href>
<d:propstat><d:prop><d:getlastmodified>Thu, 24 Dec 2026 15:01:58 GMT</d:getlastmodified><d:getetag>&quot;6b2d33e63a0aa&quot;</d:getetag><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
<d:propstat><d:prop><d:getcontentlength/><d:getcontenttype/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>
<d:response><d:href>/remote.php/dav/files/alice/Documents/report.pdf</d:href>
<d:propstat><d:prop><d:getlastmodified>Thu, 24 Dec 2026 15:01:57 GMT</d:getlastmodified><d:getcontentlength>4096</d:getcontentlength><d:getcontenttype>application/pdf</d:getcontenttype><d:getetag>&quot;abc123&quot;</d:getetag><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
</d:multistatus>"#;

    const NEW_LINK: &str = r#"{"id":"8","share_type":3,"uid_owner":"alice","displayname_owner":"Alice Example","permissions":17,"can_edit":true,"can_delete":true,"stime":1798124520,"parent":null,"expiration":"2026-12-31 23:59:59","token":"sharetok","uid_file_owner":"alice","note":"","label":"","displayname_file_owner":"Alice Example","path":"\/Documents","item_type":"folder","item_permissions":31,"is-mount-root":false,"mount-type":"","mimetype":"httpd\/unix-directory","has_preview":false,"storage_id":"home::alice","storage":3,"item_source":118,"file_source":118,"file_parent":85,"file_target":"\/Documents","item_size":4152,"item_mtime":1798124520,"share_with":"example-hash","share_with_displayname":"(Shared link)","password":"example-hash","send_password_by_talk":false,"url":"https:\/\/cloud.example.com\/index.php\/s\/sharetok","mail_send":1,"hide_download":0,"attributes":null}"#;

    /// The code is 200 for `ocs/v2.php` and 100 for `ocs/v1.php`.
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

    /// The address of the fake, and the form that came for the last new link.
    async fn spawn_mock_nextcloud() -> (String, Arc<Mutex<String>>) {
        let form = Arc::new(Mutex::new(String::new()));
        let last_form = Arc::clone(&form);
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
                            { "id": "7", "share_type": 3, "password": "example-hash", "share_with": "example-hash" },
                            { "id": "8", "share_type": 3, "password": null },
                            { "id": "9", "share_type": 0, "share_with": "bob" }
                        ]),
                    ))
                })
                .post(|body: String| async move {
                    *last_form.lock().unwrap() = body;
                    Json(ocs_ok(200, serde_json::from_str(NEW_LINK).unwrap()))
                }),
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
                any(|method: Method, uri: Uri, headers: HeaderMap| async move {
                    let header = |name| headers.get(name).map_or("", |value| value.to_str().unwrap());
                    let to_b = header("Destination").ends_with("/Documents/b.txt");
                    match method.as_str() {
                        // A file is alone in its answer.
                        "PROPFIND" if uri.path().ends_with(".pdf") => {
                            let (folder, file) = SAMPLE_PROPFIND.split_once("</d:response>").unwrap();
                            let (start, _) = folder.split_once("<d:response>").unwrap();
                            (StatusCode::MULTI_STATUS, format!("{start}{file}"))
                        }
                        "PROPFIND" => (StatusCode::MULTI_STATUS, SAMPLE_PROPFIND.to_string()),
                        "MKCOL" => (StatusCode::CREATED, String::new()),
                        // Nothing is overwritten unless the caller says so.
                        "MOVE" if to_b && header("Overwrite") == "F" => {
                            (StatusCode::CREATED, String::new())
                        }
                        _ => (StatusCode::METHOD_NOT_ALLOWED, String::new()),
                    }
                }),
            );

        (serve(checked(OPENAPI, app)).await, form)
    }

    fn registry(base: String) -> ToolRegistry {
        let mut reg = ToolRegistry::new();
        let client = NextcloudClient::new_for_test(base, "alice");
        tools::register_all(&mut reg, Arc::new(client));
        reg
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
        assert!(normalize_webdav_path("/Documents/a%2F..%2F../secret").is_err());
        assert!(normalize_webdav_path("https://evil.example/x").is_err());
        assert!(normalize_webdav_path(r"/bad\path").is_err());
        assert!(normalize_webdav_path("/bad\0null").is_err());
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

    /// The addresses are recorded too. The next call has to go to the same address.
    #[test]
    fn the_path_of_an_entry_leads_back_to_its_address() {
        let entry = |address: &str| {
            let xml = SAMPLE_PROPFIND.replace("/remote.php/dav/files/alice/Documents/", address);
            parse_propfind_xml(&xml).unwrap().remove(0)
        };
        let host = "https://cloud.example.com";
        let client = NextcloudClient::new_for_test(host.to_string(), "alice");
        for (address, name) in [
            ("K%c3%bcche.txt", "Küche.txt"),
            ("C%23%20notes.md", "C# notes.md"),
            ("What%20now%3f.md", "What now?.md"),
            ("50%2525.txt", "50%25.txt"),
            ("a%252Fb.txt", "a%2Fb.txt"),
            ("report%20", "report "),
        ] {
            let address = format!("/remote.php/dav/files/alice/{address}");
            let (entry, path) = (entry(&address), format!("/{name}"));
            assert_eq!(entry["name"], name);
            assert_eq!(entry["path"], path);
            assert_eq!(entry["href"], address);
            let next = client.webdav_url(&normalize_webdav_path(&path).unwrap());
            assert_eq!(
                next.to_lowercase(),
                format!("{host}{address}").to_lowercase()
            );
        }
        // Another user, and a Nextcloud that is not at the root of its host.
        let home = "/nextcloud/remote.php/dav/files/alice@example.com/";
        assert_eq!(entry(home)["path"], "/");
        assert_eq!(entry(&format!("{home}My%2520Doc/"))["path"], "/My%20Doc");
    }

    /// The folder itself is not in its list. A file has no list, so it is shown itself.
    #[tokio::test]
    async fn list_files_does_not_count_the_folder() {
        let reg = registry(spawn_mock_nextcloud().await.0);
        for path in ["/Documents", "/Documents/report.pdf"] {
            let args = json!({ "path": path });
            let files = reg.get("list_files").unwrap().call(args).await.unwrap();
            assert_eq!(files["count"], 1, "{path}");
            assert_eq!(files["entries"][0]["path"], "/Documents/report.pdf");
        }
    }

    /// The first answer is recorded: `ocs/v1.php` to a user who asks for the quota of another one.
    #[tokio::test]
    async fn an_ocs_error_inside_http_200_is_an_error() {
        let refused = r#"{"ocs":{"meta":{"status":"failure","statuscode":998,"message":"","totalitems":"","itemsperpage":""},"data":[]}}"#;
        for (tool, args, answer, error) in [
            ("get_quota", json!({ "user_id": "bob" }), refused, "998"),
            ("get_quota", json!({}), "{}", "no OCS status"),
            (
                "delete_share",
                json!({ "share_id": 8 }),
                "{}",
                "the change may have been made",
            ),
        ] {
            let reg = registry(serve(Router::new().fallback(move || async move { answer })).await);
            let err = reg.get(tool).unwrap().call(args).await.unwrap_err();
            assert!(err.to_string().contains(error), "{err}");
        }
    }

    /// The form has to arrive byte by byte. The answer is always the same link, with a password.
    #[tokio::test]
    async fn a_link_is_sent_as_asked_and_shown_as_made() {
        let (base, form) = spawn_mock_nextcloud().await;
        let reg = registry(base);
        for (change, sent) in [
            (json!({ "password": "" }), "1&expireDate=2026-12-31"),
            (
                json!({ "permissions": 15, "note": "For Bob" }),
                "15&expireDate=2026-12-31&note=For+Bob",
            ),
            (
                json!({ "expire_date": null, "password": " a&b " }),
                "1&password=+a%26b+",
            ),
        ] {
            let mut args = public_link("/Documents");
            let change = change.as_object().unwrap().clone();
            args.as_object_mut().unwrap().extend(change);
            let made = reg.get("create_share").unwrap().call(args).await.unwrap();
            let sent = format!("path=%2FDocuments&shareType=3&permissions={sent}");
            assert_eq!(*form.lock().unwrap(), sent);
            let link = &made["ocs"]["data"];
            assert_eq!(
                link["url"],
                "https://cloud.example.com/index.php/s/sharetok"
            );
            assert_eq!(link["permissions"], 17);
            assert_eq!(link["expiration"], "2026-12-31 23:59:59");
            assert_eq!(link["protected"], true);
            assert!(!made.to_string().contains("example-hash"));
        }
    }

    /// Nextcloud would take 31 February and make 3 March of it.
    #[tokio::test]
    async fn a_link_ends_on_a_day_of_the_calendar() {
        let (base, form) = spawn_mock_nextcloud().await;
        let reg = registry(base);
        for date in ["2027-02-31", "2027-01-00", "31.12.2027"] {
            let mut args = public_link("/Documents");
            args["expire_date"] = json!(date);
            let err = reg.get("create_share").unwrap().call(args).await;
            assert!(
                err.unwrap_err().to_string().contains("expire_date"),
                "{date}"
            );
        }
        assert_eq!(*form.lock().unwrap(), "");
    }

    #[tokio::test]
    async fn share_id_roundtrip_accepts_the_string_shown_by_create_and_list() {
        let reg = registry(spawn_mock_nextcloud().await.0);
        let listed = reg
            .get("list_shares")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        let listed_id = listed["ocs"]["data"][1]["id"]
            .as_str()
            .expect("Nextcloud list share ID is a string")
            .to_string();
        assert_eq!(listed_id, "8");

        let made = reg
            .get("create_share")
            .unwrap()
            .call(public_link("/Documents"))
            .await
            .unwrap();
        let created_id = made["ocs"]["data"]["id"]
            .as_str()
            .expect("Nextcloud created share ID is a string")
            .to_string();
        assert_eq!(created_id, listed_id);

        let handler = reg.get("delete_share").unwrap();
        let args = json!({ "share_id": created_id });
        let deleted = handler.call(args.clone()).await.unwrap_or_else(|error| {
            panic!("the string ID returned by create/list did not roundtrip: {error}")
        });
        assert_eq!(deleted["ocs"]["meta"]["statuscode"], 200);
        let schema = handler.definition().input_schema;
        assert!(validate_tool_arguments(&schema, &args).is_ok());
        assert!(validate_tool_arguments(&schema, &json!({ "share_id": 8 })).is_ok());
    }

    #[tokio::test]
    async fn delete_share_rejects_malformed_and_noncanonical_ids_without_a_call() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let reg = registry(base);
        let handler = reg.get("delete_share").unwrap();
        let cases = vec![
            json!({ "share_id": "" }),
            json!({ "share_id": "0" }),
            json!({ "share_id": "-1" }),
            json!({ "share_id": "+8" }),
            json!({ "share_id": "08" }),
            json!({ "share_id": " 8" }),
            json!({ "share_id": "8 " }),
            json!({ "share_id": "8.0" }),
            json!({ "share_id": "1e1" }),
            json!({ "share_id": "eight" }),
            json!({ "share_id": "8/9" }),
            json!({ "share_id": "８" }),
            json!({ "share_id": "9223372036854775808" }),
            json!({ "share_id": "18446744073709551616" }),
            json!({ "share_id": "10000000000000000000" }),
            json!({ "share_id": -1 }),
            json!({ "share_id": 0 }),
            json!({ "share_id": 8.0 }),
            json!({ "share_id": 9223372036854775808u64 }),
            json!({ "share_id": null }),
            json!({ "share_id": true }),
            json!({ "share_id": [] }),
            json!({ "share_id": {} }),
            json!({}),
        ];
        for args in cases {
            let result = handler.call(args.clone()).await;
            assert!(result.is_err(), "accepted {args}: {result:?}");
            assert_eq!(
                hits.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "upstream call for {args}"
            );
        }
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
        let reg = registry(spawn_mock_nextcloud().await.0);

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
        assert_eq!(sh["ocs"]["data"]["id"], "8");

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
        let more = json!({ "path": "/Documents", "search": "alice" });
        let upstream = MarkedUpstream::spawn_checked(marked_answer, FREE, OPENAPI, more).await;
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

        let allow_reg = registry(spawn_mock_nextcloud().await.0);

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

        // With the confirm and a date, so only the type or the receiver can be the reason.
        for (share_type, share_with, reason) in [
            (0, "bob", "only public links"),
            (1, "family", "only public links"),
            (4, "bob@example.com", "only public links"),
            (3, "bob@example.com", "refuses share_with"),
        ] {
            let before = hits.load(std::sync::atomic::Ordering::SeqCst);
            let mut args = public_link("/Documents");
            args["share_type"] = json!(share_type);
            args["share_with"] = json!(share_with);
            let create_share = refuse_reg.get("create_share").unwrap();
            let err = create_share.call(args).await.unwrap_err();
            assert!(
                matches!(&err, mcp_core::error::McpError::Forbidden(why) if why.contains(reason)),
                "share_type {share_type}: {err}"
            );
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before);
        }
    }
}
