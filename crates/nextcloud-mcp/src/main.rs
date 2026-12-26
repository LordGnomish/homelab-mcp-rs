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
    use mcp_core::protocol::ToolRegistry;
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
                            { "id": 7, "share_type": 3, "password": "example-hash", "share_with": "example-hash" },
                            { "id": 8, "share_type": 3, "password": null },
                            { "id": 9, "share_type": 0, "share_with": "bob" }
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

    async fn spawn_move_mock(
        move_status: StatusCode,
        share_status: StatusCode,
        share_answer: Value,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let web_requests = Arc::clone(&requests);
        let share_requests = Arc::clone(&requests);
        let app = Router::new()
            .route(
                "/remote.php/dav/files/alice/{*path}",
                any(move |method: Method, uri: Uri, headers: HeaderMap| {
                    let requests = Arc::clone(&web_requests);
                    async move {
                        let header = |name| {
                            headers
                                .get(name)
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or("")
                        };
                        requests.lock().unwrap().push(format!(
                            "{method} {uri} Destination={} Overwrite={}",
                            header("Destination"),
                            header("Overwrite")
                        ));
                        (move_status, String::new())
                    }
                }),
            )
            .route(
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                get(move |uri: Uri| {
                    let requests = Arc::clone(&share_requests);
                    let answer = share_answer.clone();
                    async move {
                        let target = uri
                            .path_and_query()
                            .map(|target| target.as_str())
                            .unwrap_or(uri.path());
                        requests.lock().unwrap().push(format!("GET {target}"));
                        (share_status, Json(answer))
                    }
                }),
            );
        (serve(checked(OPENAPI, app)).await, requests)
    }

    async fn successful_move_with_shares(
        destination_path: &str,
        share_answer: Value,
    ) -> (Value, Vec<String>) {
        let (base, requests) =
            spawn_move_mock(StatusCode::CREATED, StatusCode::OK, share_answer).await;
        let answer = registry(base)
            .get("move_path")
            .unwrap()
            .call(json!({
                "source_path": "/a.txt",
                "destination_path": destination_path
            }))
            .await
            .unwrap_or_else(|error| panic!("a completed move became an error: {error}"));
        let sent = requests.lock().unwrap().clone();
        (answer, sent)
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
    async fn move_path_reports_destination_folder_visibility_without_share_secrets() {
        let args = || {
            json!({
                "source_path": "/Documents/a.txt",
                "destination_path": "/Documents/b.txt"
            })
        };
        let secret = "example-share-token";
        let (base, requests) = spawn_move_mock(
            StatusCode::CREATED,
            StatusCode::OK,
            ocs_ok(
                200,
                json!([{
                    "id": "8",
                    "share_type": 3,
                    "path": "/Documents",
                    "item_type": "folder",
                    "token": secret,
                    "password": "example-hash",
                    "url": format!("https://cloud.example.com/s/{secret}")
                }]),
            ),
        )
        .await;
        let answer = registry(base)
            .get("move_path")
            .unwrap()
            .call(args())
            .await
            .unwrap();
        let sent = requests.lock().unwrap().clone();
        assert_eq!(
            answer["destination_folder"], "/Documents",
            "{answer} {sent:?}"
        );
        assert_eq!(
            answer["destination_folder_public_link"], "yes",
            "{answer} {sent:?}"
        );
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(sent[0].starts_with("MOVE /remote.php/dav/files/alice/Documents/a.txt"));
        assert!(sent[0].contains("/Documents/b.txt"));
        assert!(sent[0].contains("Overwrite=F"));
        assert!(sent[1].starts_with("GET /ocs/v2.php/apps/files_sharing/api/v1/shares?"));
        assert!(sent[1].contains("path=%2FDocuments"));
        assert!(sent[1].contains("reshares=true"));
        assert!(!sent[1].contains("subfiles"));
        let shown = answer.to_string();
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains("example-hash"), "{shown}");
        assert!(!shown.contains("https://"), "{shown}");
        for field in ["token", "password", "url"] {
            assert!(answer.get(field).is_none(), "{field} in {answer}");
        }

        let (base, requests) = spawn_move_mock(
            StatusCode::CREATED,
            StatusCode::OK,
            ocs_ok(
                200,
                json!([
                    { "share_type": 0, "path": "/Documents", "item_type": "folder" },
                    { "share_type": 4, "path": "/Documents", "item_type": "folder", "token": secret }
                ]),
            ),
        )
        .await;
        let answer = registry(base)
            .get("move_path")
            .unwrap()
            .call(args())
            .await
            .unwrap();
        assert_eq!(answer["moved"], true);
        assert_eq!(answer["destination_folder_public_link"], "no");
        assert!(!answer.to_string().contains(secret));
        assert_eq!(requests.lock().unwrap().len(), 2);

        let truncated = {
            let mut answer = ocs_ok(200, json!([]));
            answer["ocs"]["meta"]["totalitems"] = json!(1);
            answer["ocs"]["meta"]["itemsperpage"] = json!(20);
            answer
        };
        for (share_status, share_answer) in [
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "message": "unavailable" }),
            ),
            (StatusCode::OK, json!({})),
            (StatusCode::OK, ocs_ok(200, json!({ "id": "8" }))),
            (
                StatusCode::OK,
                ocs_ok(
                    200,
                    json!([
                        { "share_type": 3, "path": "/Other" },
                        { "share_type": 0 }
                    ]),
                ),
            ),
            (StatusCode::OK, truncated),
        ] {
            let (base, requests) =
                spawn_move_mock(StatusCode::CREATED, share_status, share_answer).await;
            let answer = registry(base)
                .get("move_path")
                .unwrap()
                .call(args())
                .await
                .unwrap_or_else(|error| panic!("a completed move became an error: {error}"));
            assert_eq!(answer["moved"], true);
            assert_eq!(answer["destination_folder_public_link"], "unknown");
            assert_eq!(requests.lock().unwrap().len(), 2);
        }

        let (base, requests) = spawn_move_mock(
            StatusCode::BAD_GATEWAY,
            StatusCode::OK,
            ocs_ok(200, json!([])),
        )
        .await;
        let answer = registry(base).get("move_path").unwrap().call(args()).await;
        assert!(answer.is_err());
        let sent = requests.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(sent[0].starts_with("MOVE "), "{sent:?}");
    }

    #[tokio::test]
    async fn move_path_visibility_uses_canonical_root_folder_identity() {
        for (shares, expected) in [
            (
                json!([{ "share_type": 3, "path": "/", "item_type": "folder" }]),
                "yes",
            ),
            (json!([]), "no"),
            (
                json!([{ "share_type": 0, "path": "/", "item_type": "folder" }]),
                "no",
            ),
        ] {
            let (answer, sent) = successful_move_with_shares("/b.txt", ocs_ok(200, shares)).await;
            assert_eq!(answer["destination_folder"], "/", "{answer} {sent:?}");
            assert_eq!(
                answer["destination_folder_public_link"], expected,
                "{answer} {sent:?}"
            );
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert!(sent[1].contains("path=%2F&"), "{sent:?}");
            assert!(sent[1].contains("reshares=true"), "{sent:?}");
            assert!(!sent[1].contains("subfiles"), "{sent:?}");
            assert!(!sent[1].contains("inherited"), "{sent:?}");
        }

        let (answer, sent) = successful_move_with_shares(
            "/b.txt",
            ocs_ok(
                200,
                json!([{ "share_type": 3, "path": "/Documents", "item_type": "folder" }]),
            ),
        )
        .await;
        assert_eq!(answer["destination_folder"], "/");
        assert_eq!(answer["destination_folder_public_link"], "unknown");
        assert_eq!(sent.len(), 2, "{sent:?}");
    }

    #[tokio::test]
    async fn move_path_visibility_rejects_non_direct_or_noncanonical_records() {
        let direct_link =
            || json!({ "share_type": 3, "path": "/Documents", "item_type": "folder" });
        for (name, shares) in [
            (
                "ancestor",
                json!([{ "share_type": 3, "path": "/", "item_type": "folder" }]),
            ),
            (
                "descendant",
                json!([{ "share_type": 3, "path": "/Documents/child", "item_type": "folder" }]),
            ),
            (
                "trailing slash",
                json!([{ "share_type": 3, "path": "/Documents/", "item_type": "folder" }]),
            ),
            (
                "relative path",
                json!([{ "share_type": 3, "path": "Documents", "item_type": "folder" }]),
            ),
            (
                "file identity",
                json!([{ "share_type": 3, "path": "/Documents", "item_type": "file" }]),
            ),
            (
                "missing item identity",
                json!([{ "share_type": 3, "path": "/Documents" }]),
            ),
            (
                "string share type",
                json!([{ "share_type": "3", "path": "/Documents", "item_type": "folder" }]),
            ),
            (
                "negative share type",
                json!([{ "share_type": -1, "path": "/Documents", "item_type": "folder" }]),
            ),
            (
                "malformed entry after direct link",
                json!([direct_link(), { "share_type": 0, "item_type": "folder" }]),
            ),
            (
                "ancestor entry after direct link",
                json!([
                    direct_link(),
                    { "share_type": 3, "path": "/", "item_type": "folder" }
                ]),
            ),
        ] {
            let (answer, sent) =
                successful_move_with_shares("/Documents/b.txt", ocs_ok(200, shares)).await;
            assert_eq!(answer["moved"], true, "{name}: {answer}");
            assert_eq!(
                answer["destination_folder_public_link"], "unknown",
                "{name}: {answer} {sent:?}"
            );
            assert_eq!(sent.len(), 2, "{name}: {sent:?}");
        }
    }

    #[tokio::test]
    async fn move_path_visibility_requires_strict_success_and_complete_pagination() {
        let answer_with = |data: Value,
                           statuscode: Value,
                           message: Value,
                           total: Option<Value>,
                           per_page: Option<Value>| {
            let mut answer = ocs_ok(200, data);
            answer["ocs"]["meta"]["statuscode"] = statuscode;
            answer["ocs"]["meta"]["message"] = message;
            if let Some(total) = total {
                answer["ocs"]["meta"]["totalitems"] = total;
            }
            if let Some(per_page) = per_page {
                answer["ocs"]["meta"]["itemsperpage"] = per_page;
            }
            answer
        };
        let direct_non_link =
            || json!([{ "share_type": 0, "path": "/Documents", "item_type": "folder" }]);
        let mut missing_code = answer_with(json!([]), json!(200), json!("OK"), None, None);
        missing_code["ocs"]["meta"]
            .as_object_mut()
            .unwrap()
            .remove("statuscode");
        let mut missing_message = answer_with(json!([]), json!(200), json!("OK"), None, None);
        missing_message["ocs"]["meta"]
            .as_object_mut()
            .unwrap()
            .remove("message");
        let mut failed = answer_with(json!([]), json!(200), json!("OK"), None, None);
        failed["ocs"]["meta"]["status"] = json!("failure");

        for (name, share_answer, expected) in [
            (
                "vendor unpaginated response",
                answer_with(json!([]), json!(200), json!("OK"), None, None),
                "no",
            ),
            (
                "complete empty page",
                answer_with(
                    json!([]),
                    json!(200),
                    json!("OK"),
                    Some(json!(0)),
                    Some(json!(20)),
                ),
                "no",
            ),
            (
                "complete nonempty page",
                answer_with(
                    direct_non_link(),
                    json!(200),
                    json!("OK"),
                    Some(json!(1)),
                    Some(json!(20)),
                ),
                "no",
            ),
            (
                "V1 success code",
                answer_with(json!([]), json!(100), json!("OK"), None, None),
                "unknown",
            ),
            (
                "unexpected success code",
                answer_with(json!([]), json!(201), json!("OK"), None, None),
                "unknown",
            ),
            (
                "noncanonical message",
                answer_with(json!([]), json!(200), json!("ok"), None, None),
                "unknown",
            ),
            ("missing status code", missing_code, "unknown"),
            ("missing message", missing_message, "unknown"),
            ("failed OCS status", failed, "unknown"),
            (
                "total without page size",
                answer_with(json!([]), json!(200), json!("OK"), Some(json!(0)), None),
                "unknown",
            ),
            (
                "page size without total",
                answer_with(json!([]), json!(200), json!("OK"), None, Some(json!(20))),
                "unknown",
            ),
            (
                "empty pagination strings",
                answer_with(
                    json!([]),
                    json!(200),
                    json!("OK"),
                    Some(json!("")),
                    Some(json!("")),
                ),
                "unknown",
            ),
            (
                "numeric pagination strings",
                answer_with(
                    json!([]),
                    json!(200),
                    json!("OK"),
                    Some(json!("0")),
                    Some(json!("20")),
                ),
                "unknown",
            ),
            (
                "null pagination pair",
                answer_with(
                    json!([]),
                    json!(200),
                    json!("OK"),
                    Some(Value::Null),
                    Some(Value::Null),
                ),
                "unknown",
            ),
            (
                "truncated page",
                answer_with(
                    json!([]),
                    json!(200),
                    json!("OK"),
                    Some(json!(1)),
                    Some(json!(20)),
                ),
                "unknown",
            ),
            (
                "total below returned rows",
                answer_with(
                    direct_non_link(),
                    json!(200),
                    json!("OK"),
                    Some(json!(0)),
                    Some(json!(20)),
                ),
                "unknown",
            ),
            (
                "page size below total",
                answer_with(
                    direct_non_link(),
                    json!(200),
                    json!("OK"),
                    Some(json!(2)),
                    Some(json!(1)),
                ),
                "unknown",
            ),
            (
                "zero page size",
                answer_with(
                    json!([]),
                    json!(200),
                    json!("OK"),
                    Some(json!(0)),
                    Some(json!(0)),
                ),
                "unknown",
            ),
        ] {
            let (answer, sent) =
                successful_move_with_shares("/Documents/b.txt", share_answer).await;
            assert_eq!(answer["moved"], true, "{name}: {answer}");
            assert_eq!(
                answer["destination_folder_public_link"], expected,
                "{name}: {answer} {sent:?}"
            );
            assert_eq!(sent.len(), 2, "{name}: {sent:?}");
            assert!(!sent[1].contains("inherited"), "{name}: {sent:?}");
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
