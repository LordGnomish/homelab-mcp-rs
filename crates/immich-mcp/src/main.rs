use std::sync::Arc;

use mcp_core::error::McpError;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;
use tokio::runtime::Handle;
use tokio::task::block_in_place;

use immich_mcp::client;
use immich_mcp::tools;

const SERVICE_NAME: &str = "immich-mcp";
const DEFAULT_PORT: u16 = 8772;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::ImmichClient::from_env()?);
            // Immich may still be starting itself. Only one that is too old stops the start.
            match block_in_place(|| Handle::current().block_on(client.check_version())) {
                Err(too_old @ McpError::Config(_)) => return Err(too_old),
                Err(error) => tracing::warn!(%error, "the version of Immich is not known"),
                Ok(()) => {}
            }
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::Query;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use axum::{Json, Router};
    use mcp_core::protocol::{validate_tool_arguments, ToolRegistry};
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, BrokenUpstream, MarkedUpstream,
    };
    use serde_json::{json, Value};

    use immich_mcp::client::ImmichClient;
    use immich_mcp::tools::{self, validate_uuid};

    const SAMPLE_ALBUM_ID: &str = "11111111-2222-3333-4444-555555555555";
    const SAMPLE_ASSET_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    /// Tool, arguments, and the request that Immich gets for them.
    const CALLS: &str = r#"[
["list_albums", {"is_shared": true, "is_owned": false}, "GET /api/albums?isShared=true&isOwned=false", null],
["get_album", {"album_id": "11111111-2222-3333-4444-555555555555"},
    "GET /api/albums/11111111-2222-3333-4444-555555555555", null],
["search_assets",
    {"album_id": "11111111-2222-3333-4444-555555555555", "city": "Zermatt", "country": "Switzerland", "asset_type": "VIDEO",
     "taken_after": "2026-07-01T00:00:00Z", "taken_before": "2026-08-01T00:00:00Z", "page": 2, "size": 100},
    "POST /api/search/metadata",
    {"albumIds": ["11111111-2222-3333-4444-555555555555"], "city": "Zermatt", "country": "Switzerland", "type": "VIDEO",
     "takenAfter": "2026-07-01T00:00:00Z", "takenBefore": "2026-08-01T00:00:00Z", "page": 2, "size": 100,
     "withExif": true, "withPeople": true}],
["search_assets", {"query": "lake", "album_id": "11111111-2222-3333-4444-555555555555"}, "POST /api/search/smart",
    {"query": "lake", "albumIds": ["11111111-2222-3333-4444-555555555555"], "page": 1, "size": 25, "withExif": true}],
["get_timeline_buckets", {"visibility": "archive"}, "GET /api/timeline/buckets?visibility=archive", null],
["get_timeline_buckets", {"visibility": "timeline"}, "GET /api/timeline/buckets?visibility=timeline", null],
["get_timeline_buckets", {"visibility": "hidden"}, "GET /api/timeline/buckets?visibility=hidden", null],
["get_timeline_buckets", {"visibility": "locked"}, "GET /api/timeline/buckets?visibility=locked", null]
]"#;

    /// Names and values that Immich knows, as far as these tests need them: from the package
    /// @immich/sdk 3.0.0, read on 24 December 2026. Version 4.0.1 still has all of them.
    fn immich_knows(path: &str, name: &str, value: &Value) -> bool {
        let one_of = |values: &[&str]| values.iter().any(|known| value == known);
        match (path.trim_start_matches("/api/"), name) {
            ("albums", "isShared" | "isOwned") => one_of(&["true", "false"]),
            ("timeline/buckets", "visibility") => {
                one_of(&["archive", "timeline", "hidden", "locked"])
            }
            ("search/smart", "query") => value.is_string(),
            ("search/metadata", "withPeople") => value.is_boolean(),
            ("search/smart" | "search/metadata", name) => match name {
                "albumIds" => value.is_array(),
                "city" | "country" | "takenAfter" | "takenBefore" => value.is_string(),
                "type" => one_of(&["IMAGE", "VIDEO", "AUDIO", "OTHER"]),
                "page" | "size" => value.is_number(),
                "withExif" => value.is_boolean(),
                _ => false,
            },
            (path, "ids") => path.ends_with("/assets") && value.is_array(),
            _ => false,
        }
    }

    /// An Immich that refuses what it does not know, and the requests that it got.
    async fn spawn_mock_immich() -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let app = Router::new().fallback(
            move |method: Method, uri: Uri, Query(query): Query<Value>, body: String| async move {
                let body: Value = serde_json::from_str(&body).unwrap_or_default();
                let request = (format!("{method} {uri}"), body.clone());
                log.lock().unwrap().push(request);
                for sent in [&query, &body].into_iter().filter_map(Value::as_object) {
                    for (name, value) in sent {
                        if !immich_knows(uri.path(), name, value) {
                            let error = format!("Immich does not know {name}={value}");
                            return (StatusCode::BAD_REQUEST, error).into_response();
                        }
                    }
                }
                Json(marked_answer(uri.path())).into_response()
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), requests)
    }

    #[test]
    fn validates_uuids() {
        assert!(validate_uuid(SAMPLE_ALBUM_ID, "album_id").is_ok());
        assert!(validate_uuid("not-a-uuid", "album_id").is_err());
        assert!(validate_uuid("../etc/passwd", "album_id").is_err());
    }

    #[tokio::test]
    async fn registers_all_10_tools_and_executes_read_write() {
        let (base, _) = spawn_mock_immich().await;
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
        for tool in ["get_album", "search_assets"] {
            assert!(reg
                .get(tool)
                .unwrap()
                .call(json!({ "album_id": "invalid" }))
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn immich_gets_exactly_what_was_asked_for() {
        let (base, requests) = spawn_mock_immich().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let calls: Vec<(String, Value, String, Value)> = serde_json::from_str(CALLS).unwrap();
        for (tool, args, request, body) in calls {
            let tool = reg.get(&tool).unwrap();
            validate_tool_arguments(&tool.definition().input_schema, &args).unwrap();
            tool.call(args).await.unwrap();
            assert_eq!(requests.lock().unwrap().split_off(0), [(request, body)]);
        }
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    /// Only what the tools show, with the names and types of @immich/sdk 3.4.3, read on 24 December
    /// 2026. `isPinned` is new in 4.0.0, and `total` is gone there.
    fn marked_answer(path: &str) -> Value {
        let user = json!({ "id": SAMPLE_ASSET_ID, "name": "Alex", "email": "alex@example.com" });
        let album = json!({
            "id": SAMPLE_ALBUM_ID, "albumName": "Alps 2026", "assetCount": 1, "shared": true,
            "isPinned": false, "albumUsers": [{ "role": "owner", "user": user }]
        });
        let asset = json!({
            "id": SAMPLE_ASSET_ID, "type": "VIDEO", "originalFileName": "IMG_0001.MOV", "isTrashed": false,
            "visibility": "timeline", "duration": 12345,
            "exifInfo": { "city": "Zermatt", "make": "Example", "fileSizeInByte": 2841234 },
            "people": [{ "id": SAMPLE_ALBUM_ID, "name": "Kim" }]
        });
        match path.trim_start_matches("/api/") {
            "server/ping" => json!({ "res": "pong" }),
            "server/about" => json!({ "version": "v3.4.3", "licensed": false }),
            "server/statistics" => json!({
                "photos": 1200, "videos": 80, "usageByUser": [{ "userName": "Alex", "photos": 700 }]
            }),
            "albums" => json!([album]),
            "search/smart" | "search/metadata" => json!({ "assets": {
                "total": 1, "count": 1, "nextPage": "2", "nextCursor": "example", "items": [asset]
            } }),
            "people" => json!({ "total": 1, "people": [{ "id": SAMPLE_ASSET_ID, "name": "Kim" }] }),
            "timeline/buckets" => json!([{ "timeBucket": "2026-12-01", "count": 3 }]),
            path if path.ends_with("/assets") => {
                json!([{ "id": SAMPLE_ASSET_ID, "success": true }])
            }
            path if path.starts_with("albums/") => album,
            _ => panic!("no answer for {path}"),
        }
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        let upstream = MarkedUpstream::spawn(marked_answer, &[]).await;
        let client = Arc::new(ImmichClient::new_for_test(
            upstream.base.clone(),
            "example-api-key",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_answers(
            &reg,
            &upstream,
            &[
                ("ping", json!({}), Some("")),
                ("get_server_info", json!({}), Some("")),
                ("get_storage_stats", json!({}), Some("")),
                ("list_albums", json!({}), Some("")),
                (
                    "get_album",
                    json!({ "album_id": SAMPLE_ALBUM_ID }),
                    Some(""),
                ),
                ("search_assets", json!({ "query": "mountains" }), Some("")),
                ("list_people", json!({}), Some("")),
                ("get_timeline_buckets", json!({}), Some("")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(ImmichClient::new_for_test(
            upstream.base.clone(),
            "example-api-key",
        ));
        assert_health(&*client, &upstream, &[]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let id = "11111111-1111-4111-8111-111111111111";
        let args = [
            ("get_album", json!({ "album_id": id })),
            (
                "add_assets_to_album",
                json!({ "album_id": id, "asset_ids": [id] }),
            ),
        ];
        assert_broken_answers(&reg, &upstream, &args).await;
    }
}
