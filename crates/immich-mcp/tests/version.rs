//! The start and `/healthz` look at the version of Immich (R12).

use std::time::Duration;

use immich_mcp::client::ImmichClient;
use mcp_core::server::HealthProbe;
use mcp_core::test_support::{run_program, MarkedUpstream};
use serde_json::json;

/// The answers have the form of @immich/sdk 2.7.5 and 3.0.0, read on 24 December 2026.
#[tokio::test]
async fn an_immich_before_version_3_stops_the_start_and_is_not_healthy() {
    let old = |_: &str| json!({ "major": 2, "minor": 7, "patch": 5 });
    let new = |_: &str| json!({ "major": 5, "minor": 0, "patch": 0, "prerelease": null });
    let openapi = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");
    let old = MarkedUpstream::spawn_checked(old, &[], openapi, json!({})).await;
    let new = MarkedUpstream::spawn_checked(new, &[], openapi, json!({})).await;
    let nobody = "http://127.0.0.1:1".to_string();
    for (base, starts, healthy, said) in [
        (old.base, false, false, "Immich 2.7.5 is too old"),
        (new.base, true, true, "starting MCP"),
        (nobody, true, false, "Immich cannot be reached"),
    ] {
        let env = [("IMMICH_BASE_URL", &*base), ("IMMICH_API_KEY", "example")];
        let run = run_program(env!("CARGO_BIN_EXE_immich-mcp"), &env, "ping", json!({}));
        let (answers, exit_code, log) = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .expect("the program hangs");
        assert_eq!(answers.is_some(), starts, "{log}");
        assert_eq!(exit_code == Some(1), !starts, "{log}");
        assert!(log.contains(said), "{log}");

        let client = ImmichClient::new_for_test(base, "example");
        assert_eq!(client.check().await, (true, healthy), "{said}");
    }
}
