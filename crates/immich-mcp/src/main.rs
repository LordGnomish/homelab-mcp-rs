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

    use axum::middleware::from_fn;
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, BrokenUpstream, MarkedUpstream,
    };
    use serde_json::{json, Value};

    use immich_mcp::client::ImmichClient;
    use immich_mcp::tools::{self, validate_uuid};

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
            )
            .layer(from_fn(|req, next| async move {
                // Extract of Immich v1.132.3 immich-openapi-specs.json, fetched 2026-12-24.
                mcp_core::test_support::check_published("immich", "/api", &[], req, next).await
            }));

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
            "search/smart" => {
                json!({ "assets": { "total": 1, "nextPage": "2", "items": [asset] } })
            }
            "people" => json!({ "total": 1, "people": [{ "id": SAMPLE_ASSET_ID, "name": "Kim" }] }),
            "timeline/buckets" => json!([{ "timeBucket": "2026-12-01", "count": 3 }]),
            _ => {
                let mut album = album;
                album["assets"] = json!([asset]);
                album
            }
        }
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        let upstream =
            MarkedUpstream::spawn_checked(marked_answer, &[], "immich", "/api", &[]).await;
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
}
