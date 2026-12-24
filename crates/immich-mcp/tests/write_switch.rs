use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

async fn spawn_immich_v3() -> String {
    // Form from Immich GET /server/version, published API, fetched 2026-12-24.
    let app = Router::new().route(
        "/api/server/version",
        get(|| async { Json(json!({ "major": 3, "minor": 4, "patch": 0 })) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    let base = spawn_immich_v3().await;
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_immich-mcp"),
        &[
            ("IMMICH_BASE_URL", base.as_str()),
            ("IMMICH_API_KEY", "example-immich-key"),
        ],
        Some("create_album"),
    )
    .await;
}
