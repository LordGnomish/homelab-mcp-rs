use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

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
            client.require_supported_version_at_start()?;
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

    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, Uri};
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use mcp_core::protocol::{JsonRpcRequest, ToolRegistry};
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, BrokenUpstream, MarkedUpstream,
    };
    use serde_json::{json, Value};

    use immich_mcp::client::ImmichClient;
    use immich_mcp::tools::{self, validate_uuid};
    use immich_mcp::version::SUPPORTED;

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

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    fn marked_answer(path: &str) -> Value {
        let user = json!({ "id": SAMPLE_ASSET_ID, "name": "Alex", "email": "alex@example.com" });
        let album = json!({
            "id": SAMPLE_ALBUM_ID, "albumName": "Alps 2026", "assetCount": 1,
            "albumUsers": [{ "role": "editor", "user": user }]
        });
        let asset = json!({
            "id": SAMPLE_ASSET_ID, "type": "IMAGE", "originalFileName": "IMG_0001.HEIC", "isTrashed": false,
            "exifInfo": { "city": "Zermatt", "make": "Example", "fileSizeInByte": 2841234 },
            "people": [{ "id": SAMPLE_ALBUM_ID, "name": "Kim" }]
        });
        match path.trim_start_matches("/api/") {
            "server/ping" => json!({ "res": "pong" }),
            "server/about" => json!({ "version": "1.120.0", "licensed": false }),
            "server/statistics" => json!({
                "photos": 1200, "videos": 80, "usageByUser": [{ "userName": "Alex", "photos": 700 }]
            }),
            "albums" => json!([album]),
            "search/smart" | "search/metadata" => {
                json!({ "assets": { "total": 1, "count": 1, "nextPage": null, "nextCursor": null, "items": [asset] } })
            }
            "people" => json!({ "total": 1, "people": [{ "id": SAMPLE_ASSET_ID, "name": "Kim" }] }),
            "timeline/buckets" => json!([{ "timeBucket": "2026-12-01", "count": 3 }]),
            "server/version" => json!({ "major": 3, "minor": 4, "patch": 0 }),
            _ => album,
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
                ("get_album", json!({ "album_id": SAMPLE_ALBUM_ID }), None),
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
        assert_health(&*client, &upstream, &[""]).await;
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

    #[derive(Clone, Debug)]
    struct Recorded {
        method: String,
        path: String,
        query: String,
        body: Value,
    }

    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Recorded>>>);

    /// Fake Immich whose answers follow the published v3/v4 shapes (api.immich.app, 2026-12-24).
    async fn spawn_recording_immich() -> (String, Recorder) {
        let recorder = Recorder::default();
        let app = Router::new()
            .fallback(record_and_answer)
            .with_state(recorder.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), recorder)
    }

    async fn record_and_answer(
        State(recorder): State<Recorder>,
        method: Method,
        uri: Uri,
        body: Bytes,
    ) -> Json<Value> {
        let parsed = serde_json::from_slice(&body).unwrap_or(Value::Null);
        recorder.0.lock().unwrap().push(Recorded {
            method: method.to_string(),
            path: uri.path().to_string(),
            query: uri.query().unwrap_or("").to_string(),
            body: parsed.clone(),
        });
        Json(immich_answer(method.as_str(), uri.path(), &parsed))
    }

    fn immich_answer(method: &str, path: &str, body: &Value) -> Value {
        let album = json!({
            "id": SAMPLE_ALBUM_ID,
            "albumName": "Alps 2026",
            "description": "",
            "albumThumbnailAssetId": SAMPLE_ASSET_ID,
            "shared": true,
            "assetCount": 1,
            "createdAt": "2026-12-01T00:00:00.000Z",
            "updatedAt": "2026-12-01T00:00:00.000Z",
            "hasSharedLink": false,
            "isActivityEnabled": true,
            "isPinned": false,
            "albumUsers": [{
                "role": "owner",
                "user": { "id": SAMPLE_ASSET_ID, "name": "Alex", "email": "alex@example.com" }
            }]
        });
        let asset = json!({
            "id": SAMPLE_ASSET_ID,
            "type": "IMAGE",
            "originalFileName": "IMG_0001.HEIC",
            "isFavorite": false,
            "isArchived": false,
            "isTrashed": false,
            "visibility": "timeline"
        });
        match (method, path) {
            ("GET", "/api/server/version") => json!({
                "major": 3, "minor": 4, "patch": 0, "prerelease": null, "featureLevel": 1
            }),
            ("GET", "/api/albums") => json!([album]),
            ("GET", path) if path.starts_with("/api/albums/") => album,
            ("POST", "/api/search/metadata") => {
                assert!(
                    body.get("albumIds").is_some() || body.pointer("/filter/albumIds").is_some(),
                    "album assets must be asked for by album id: {body}"
                );
                json!({
                    "assets": {
                        "total": 1,
                        "count": 1,
                        "nextPage": null,
                        "nextCursor": null,
                        "items": [asset]
                    }
                })
            }
            ("GET", "/api/timeline/buckets") => json!([{ "timeBucket": "2026-12-01", "count": 3 }]),
            _ => json!({ "res": "pong" }),
        }
    }

    fn recorded(recorder: &Recorder) -> Vec<Recorded> {
        recorder.0.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn list_albums_sends_is_shared_and_never_shared() {
        let (base, recorder) = spawn_recording_immich().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let listed = reg
            .get("list_albums")
            .unwrap()
            .call(json!({ "is_shared": true, "is_owned": false }))
            .await
            .unwrap();
        assert_eq!(listed[0]["albumName"], "Alps 2026");
        assert_eq!(listed[0]["shared"], true);

        let calls = recorded(&recorder);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].method, "GET");
        assert_eq!(calls[0].path, "/api/albums");
        assert!(
            calls[0].query.split('&').any(|p| p == "isShared=true"),
            "{}",
            calls[0].query
        );
        assert!(
            calls[0].query.split('&').any(|p| p == "isOwned=false"),
            "{}",
            calls[0].query
        );
        assert!(
            !calls[0]
                .query
                .split('&')
                .any(|p| p == "shared=true" || p.starts_with("shared=")),
            "the old shared query must not be sent: {}",
            calls[0].query
        );

        let old = dispatch(&reg, "list_albums", json!({ "shared": true })).await;
        assert_eq!(old["error"]["code"], -32602, "{old}");
        assert_eq!(
            recorded(&recorder).len(),
            1,
            "a refused call must not go upstream"
        );
    }

    #[tokio::test]
    async fn get_album_loads_assets_by_search_and_sends_no_without_assets() {
        let (base, recorder) = spawn_recording_immich().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let album = reg
            .get("get_album")
            .unwrap()
            .call(json!({ "album_id": SAMPLE_ALBUM_ID }))
            .await
            .unwrap();
        assert_eq!(album["albumName"], "Alps 2026");
        assert_eq!(album["assets"][0]["id"], SAMPLE_ASSET_ID);
        assert_eq!(album["assetsTruncated"], false);
        assert!(album.get("ownerId").is_none());

        let calls = recorded(&recorder);
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(calls[0].method, "GET");
        assert_eq!(calls[0].path, format!("/api/albums/{SAMPLE_ALBUM_ID}"));
        assert!(
            !calls[0].query.contains("withoutAssets"),
            "{}",
            calls[0].query
        );
        assert_eq!(calls[1].method, "POST");
        assert_eq!(calls[1].path, "/api/search/metadata");
        assert_eq!(calls[1].body["albumIds"], json!([SAMPLE_ALBUM_ID]));

        let old = dispatch(
            &reg,
            "get_album",
            json!({ "album_id": SAMPLE_ALBUM_ID, "without_assets": true }),
        )
        .await;
        assert_eq!(old["error"]["code"], -32602, "{old}");
        assert_eq!(
            recorded(&recorder).len(),
            2,
            "a refused call must not go upstream"
        );
    }

    #[tokio::test]
    async fn timeline_sends_visibility_and_neither_size_nor_is_archived() {
        let (base, recorder) = spawn_recording_immich().await;
        let client = Arc::new(ImmichClient::new_for_test(base, "example-api-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let buckets = reg
            .get("get_timeline_buckets")
            .unwrap()
            .call(json!({ "visibility": "TIMELINE" }))
            .await
            .unwrap();
        assert_eq!(buckets[0]["timeBucket"], "2026-12-01");

        let calls = recorded(&recorder);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].path, "/api/timeline/buckets");
        assert!(
            calls[0]
                .query
                .split('&')
                .any(|p| p == "visibility=TIMELINE"),
            "{}",
            calls[0].query
        );
        assert!(
            !calls[0].query.contains("size="),
            "timeline size is gone: {}",
            calls[0].query
        );
        assert!(
            !calls[0].query.contains("isArchived"),
            "isArchived is gone: {}",
            calls[0].query
        );

        for old in [json!({ "size": "DAY" }), json!({ "is_archived": true })] {
            let refused = dispatch(&reg, "get_timeline_buckets", old).await;
            assert_eq!(refused["error"]["code"], -32602, "{refused}");
        }
        assert_eq!(
            recorded(&recorder).len(),
            1,
            "a refused call must not go upstream"
        );
    }

    async fn dispatch(reg: &ToolRegistry, name: &str, arguments: Value) -> Value {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({ "name": name, "arguments": arguments })),
        };
        serde_json::to_value(reg.dispatch("immich-mcp", "0.1.0", req).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn version_check_accepts_three_and_four_and_refuses_two() {
        async fn serve_version(major: u64) -> String {
            let app = Router::new().route(
                "/api/server/version",
                get(move || async move { Json(json!({ "major": major, "minor": 0, "patch": 0 })) }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            format!("http://{addr}")
        }

        for major in [3_u64, 4] {
            let client = ImmichClient::new_for_test(serve_version(major).await, "example-api-key");
            client.require_supported_version().await.unwrap();
        }
        let old = ImmichClient::new_for_test(serve_version(2).await, "example-api-key");
        let err = old
            .require_supported_version()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("2.0.0"), "{err}");
        assert!(err.contains(SUPPORTED), "{err}");
    }
}
