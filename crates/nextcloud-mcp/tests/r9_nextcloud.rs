//! R9: public links, decoded file names, and OCS errors inside HTTP 200.
//!
//! Fake answers follow the Nextcloud 36 developer manual (OCS Share API and OCS
//! overview, fetched 2026-12-24) and WebDAV PROPFIND multistatus with
//! percent-encoded hrefs as Nextcloud returns them.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::ToolRegistry;
use nextcloud_mcp::client::NextcloudClient;
use nextcloud_mcp::tools;
use serde_json::{json, Value};
use urlencoding::decode;

const LINK_PASSWORD: &str = "example-link-secret";

#[derive(Clone, Copy, PartialEq, Eq)]
enum OcsMood {
    Ok,
    ErrorInside200,
}

#[derive(Clone)]
struct Fake {
    mood: Arc<Mutex<OcsMood>>,
    share_posts: Arc<AtomicUsize>,
    last_form: Arc<Mutex<HashMap<String, String>>>,
    propfind_paths: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            mood: Arc::new(Mutex::new(OcsMood::Ok)),
            share_posts: Arc::new(AtomicUsize::new(0)),
            last_form: Arc::new(Mutex::new(HashMap::new())),
            propfind_paths: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

fn ocs_ok(data: Value) -> Value {
    json!({ "ocs": { "meta": { "status": "ok", "statuscode": 200, "message": "OK" }, "data": data } })
}

fn ocs_error() -> Value {
    json!({
        "ocs": {
            "meta": { "status": "failure", "statuscode": 404, "message": "not found" },
            "data": []
        }
    })
}

fn parse_form(body: &str) -> HashMap<String, String> {
    let mut form = HashMap::new();
    for pair in body.split('&').filter(|part| !part.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode(&key.replace('+', " "))
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| key.to_string());
        let value = decode(&value.replace('+', " "))
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| value.to_string());
        form.insert(key, value);
    }
    form
}

fn propfind_xml(path: &str) -> Option<String> {
    let decoded = path
        .split('/')
        .map(|seg| {
            decode(seg)
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| seg.to_string())
        })
        .collect::<Vec<_>>()
        .join("/");
    if decoded.ends_with("/Documents") || decoded.ends_with("/Documents/") {
        return Some(
            r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/My%20File.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>4</d:getcontentlength><d:getcontenttype>text/plain</d:getcontenttype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/K%C3%BCche.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength><d:getcontenttype>text/plain</d:getcontenttype></d:prop></d:propstat>
  </d:response>
</d:multistatus>"#
                .to_string(),
        );
    }
    if decoded.ends_with("/Documents/My File.txt") {
        return Some(
            r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/My%20File.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>4</d:getcontentlength><d:getcontenttype>text/plain</d:getcontenttype></d:prop></d:propstat>
  </d:response>
</d:multistatus>"#
                .to_string(),
        );
    }
    if decoded.ends_with("/Documents/Küche.txt") {
        return Some(
            r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Documents/K%C3%BCche.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength><d:getcontenttype>text/plain</d:getcontenttype></d:prop></d:propstat>
  </d:response>
</d:multistatus>"#
                .to_string(),
        );
    }
    None
}

async fn answer(
    State(fake): State<Fake>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> axum::response::Response {
    let path = uri.path();
    if path.contains("/ocs/") {
        if *fake.mood.lock().unwrap() == OcsMood::ErrorInside200 {
            return Json(ocs_error()).into_response();
        }
        if method == Method::POST && path.ends_with("/shares") {
            fake.share_posts.fetch_add(1, Ordering::SeqCst);
            let form = parse_form(&String::from_utf8_lossy(&body));
            assert_eq!(form.get("shareType").map(String::as_str), Some("3"));
            assert_eq!(form.get("path").map(String::as_str), Some("/Documents"));
            assert!(
                form.contains_key("permissions"),
                "permissions must be sent, got {form:?}"
            );
            assert!(
                !form.contains_key("sendMail"),
                "create_share must not ask Nextcloud to mail anyone"
            );
            *fake.last_form.lock().unwrap() = form;
            return Json(ocs_ok(json!({ "id": 8 }))).into_response();
        }
        return Json(ocs_ok(json!([]))).into_response();
    }
    if method.as_str() == "PROPFIND" {
        fake.propfind_paths.lock().unwrap().push(path.to_string());
        return match propfind_xml(path) {
            Some(xml) => (StatusCode::MULTI_STATUS, xml).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn spawn_fake() -> (Fake, String) {
    let fake = Fake::new();
    let app = Router::new().fallback(any(answer)).with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (fake, format!("http://{addr}"))
}

fn registry(base: &str, audit: Option<AuditLogger>) -> ToolRegistry {
    let client = match audit {
        Some(audit) => NextcloudClient::new_for_test_with_audit(base.to_string(), "alice", audit),
        None => NextcloudClient::new_for_test(base.to_string(), "alice"),
    };
    let mut reg = ToolRegistry::new();
    tools::register_all(&mut reg, Arc::new(client));
    reg
}

fn audit_path(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!(
        "nextcloud-r9-{label}-{}-{}.jsonl",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn read_audit(path: &PathBuf) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn confirmed(extra: Value) -> Value {
    let mut args = json!({
        "path": "/Documents",
        "share_type": 3,
        "confirm_public_link": true
    });
    if let (Some(base), Some(extra)) = (args.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    args
}

#[tokio::test]
async fn default_public_link_is_read_only() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    reg.get("create_share")
        .unwrap()
        .call(confirmed(json!({ "expire_date": "2026-12-31" })))
        .await
        .unwrap();
    let form = fake.last_form.lock().unwrap().clone();
    assert_eq!(form.get("permissions").map(String::as_str), Some("1"));
    assert_eq!(fake.share_posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn write_rights_only_when_explicitly_asked() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    reg.get("create_share")
        .unwrap()
        .call(confirmed(json!({
            "expire_date": "2026-12-31",
            "permissions": 15
        })))
        .await
        .unwrap();
    let form = fake.last_form.lock().unwrap().clone();
    assert_eq!(form.get("permissions").map(String::as_str), Some("15"));
}

#[tokio::test]
async fn a_public_link_without_expiry_and_without_password_is_refused() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    let err = reg
        .get("create_share")
        .unwrap()
        .call(confirmed(json!({})))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("expiry date or a password"),
        "{err}"
    );
    assert_eq!(fake.share_posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_public_link_needs_the_confirm() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    let err = reg
        .get("create_share")
        .unwrap()
        .call(json!({
            "path": "/Documents",
            "share_type": 3,
            "expire_date": "2026-12-31"
        }))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("confirm_public_link=true"),
        "{err}"
    );
    assert_eq!(fake.share_posts.load(Ordering::SeqCst), 0);

    let with_false = reg
        .get("create_share")
        .unwrap()
        .call(json!({
            "path": "/Documents",
            "share_type": 3,
            "expire_date": "2026-12-31",
            "confirm_public_link": false
        }))
        .await;
    assert!(with_false.is_err());
    assert_eq!(fake.share_posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_password_without_expiry_is_allowed_with_the_confirm() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    reg.get("create_share")
        .unwrap()
        .call(confirmed(json!({ "password": LINK_PASSWORD })))
        .await
        .unwrap();
    let form = fake.last_form.lock().unwrap().clone();
    assert_eq!(
        form.get("password").map(String::as_str),
        Some(LINK_PASSWORD)
    );
    assert!(!form.contains_key("expireDate"));
}

#[tokio::test]
async fn the_audit_line_names_path_rights_expiry_and_password_set_never_the_password() {
    let (fake, base) = spawn_fake().await;
    let path = audit_path("share");
    let _ = std::fs::remove_file(&path);
    let audit = AuditLogger::with_file("nextcloud-mcp", path.clone());
    let reg = registry(&base, Some(audit));
    reg.get("create_share")
        .unwrap()
        .call(confirmed(json!({
            "expire_date": "2026-12-31",
            "password": LINK_PASSWORD
        })))
        .await
        .unwrap();
    let events = read_audit(&path);
    assert_eq!(events.len(), 2, "{events:?}");
    for event in &events {
        let new = &event["details"]["new"];
        assert_eq!(new["path"], "/Documents");
        assert_eq!(new["rights"], 1);
        assert_eq!(new["expire_date"], "2026-12-31");
        assert_eq!(new["password_set"], true);
        let line = event.to_string();
        assert!(
            !line.contains(LINK_PASSWORD),
            "audit line must not hold the password: {line}"
        );
        assert!(new.get("password").is_none());
    }
    let form = fake.last_form.lock().unwrap().clone();
    assert_eq!(
        form.get("password").map(String::as_str),
        Some(LINK_PASSWORD)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn list_files_returns_decoded_names_that_work_in_the_next_call() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    let listed = reg
        .get("list_files")
        .unwrap()
        .call(json!({ "path": "/Documents" }))
        .await
        .unwrap();
    assert_eq!(listed["count"], 2, "the folder itself is not counted");
    let names: Vec<&str> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"My File.txt"), "{names:?}");
    assert!(names.contains(&"Küche.txt"), "{names:?}");
    assert!(
        !names.iter().any(|name| name.contains('%')),
        "names must be decoded: {names:?}"
    );
    assert!(
        listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["name"] != "Documents"),
        "the folder itself is not in the list"
    );

    for name in ["My File.txt", "Küche.txt"] {
        let path = format!("/Documents/{name}");
        let meta = reg
            .get("get_file_metadata")
            .unwrap()
            .call(json!({ "path": path }))
            .await
            .unwrap();
        assert_eq!(meta["metadata"]["name"], name);
    }

    let seen = fake.propfind_paths.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|path| path.contains("My%20File.txt") || path.contains("My File.txt")),
        "the next call must ask for the decoded name, got {seen:?}"
    );
    assert!(
        seen.iter().any(|path| path.contains("K%C3%BCche.txt")
            || path.contains("Küche.txt")
            || path.contains("K%C3%BCche.txt")),
        "the next call must ask for the non-ASCII name, got {seen:?}"
    );
}

#[tokio::test]
async fn an_ocs_error_inside_http_200_is_returned_as_an_error() {
    let (fake, base) = spawn_fake().await;
    *fake.mood.lock().unwrap() = OcsMood::ErrorInside200;
    let reg = registry(&base, None);
    let listed = reg.get("list_shares").unwrap().call(json!({})).await;
    assert!(listed.is_err(), "{listed:?}");
    assert!(listed.unwrap_err().to_string().contains("not found"));

    *fake.mood.lock().unwrap() = OcsMood::Ok;
    let created = reg
        .get("create_share")
        .unwrap()
        .call(confirmed(json!({ "expire_date": "2026-12-31" })))
        .await;
    assert!(created.is_ok(), "{created:?}");

    *fake.mood.lock().unwrap() = OcsMood::ErrorInside200;
    let failed_write = reg
        .get("create_share")
        .unwrap()
        .call(confirmed(json!({ "expire_date": "2026-12-31" })))
        .await;
    assert!(failed_write.is_err(), "{failed_write:?}");
}

#[tokio::test]
async fn confirm_is_not_an_approval_for_a_notifying_share() {
    let (fake, base) = spawn_fake().await;
    let reg = registry(&base, None);
    let err = reg
        .get("create_share")
        .unwrap()
        .call(json!({
            "path": "/Documents",
            "share_type": 0,
            "share_with": "bob",
            "confirm_public_link": true,
            "expire_date": "2026-12-31"
        }))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("refuses shares that notify a person or a group"),
        "{err}"
    );
    assert_eq!(fake.share_posts.load(Ordering::SeqCst), 0);
}
