//! The real program checks the Immich version at start (R12).

use std::process::Stdio;
use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};

const PROGRAM: &str = env!("CARGO_BIN_EXE_immich-mcp");

async fn spawn_version(answer: Value) -> String {
    let app = Router::new().route(
        "/api/server/version",
        get(move || {
            let answer = answer.clone();
            async move { Json(answer) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Start the program. Returns whether it reached the start line, the exit code and the log.
async fn run_until_start_or_exit(base: &str) -> (bool, Option<i32>, String) {
    let mut child = tokio::process::Command::new(PROGRAM)
        .env_clear()
        .env("MCP_BEARER_TOKEN", "example-token")
        .env("MCP_PORT", "0")
        .env("IMMICH_BASE_URL", base)
        .env("IMMICH_API_KEY", "example-immich-key")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start the program");

    let mut started = false;
    let mut log = String::new();
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let next = tokio::time::timeout_at(deadline, lines.next_line()).await;
        match next {
            Ok(Ok(Some(line))) => {
                let event: Value = serde_json::from_str(&line).unwrap_or_default();
                log.push_str(&line);
                log.push('\n');
                if event["fields"]["message"] == "starting MCP Streamable HTTP server" {
                    started = true;
                    child.start_kill().expect("stop the program");
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) => panic!("log: {err}"),
            Err(_) => {
                child.start_kill().ok();
                break;
            }
        }
    }
    let output = child.wait_with_output().await.expect("program output");
    log.push_str(&String::from_utf8_lossy(&output.stderr));
    (started, output.status.code(), log)
}

#[tokio::test]
async fn the_program_starts_on_immich_3_and_4() {
    for major in [3, 4] {
        // Form from Immich GET /server/version, published API, fetched 2026-12-24.
        let base = spawn_version(json!({ "major": major, "minor": 0, "patch": 0 })).await;
        let (started, _, log) = run_until_start_or_exit(&base).await;
        assert!(started, "Immich {major} must start, log:\n{log}");
    }
}

#[tokio::test]
async fn the_program_refuses_immich_2_and_an_unreadable_version() {
    let old = spawn_version(json!({ "major": 2, "minor": 7, "patch": 5 })).await;
    let (started, code, log) = run_until_start_or_exit(&old).await;
    assert!(!started, "Immich 2 must not start, log:\n{log}");
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("2.7.5"), "{log}");
    assert!(log.contains("Immich 3.0 through 4.x"), "{log}");

    let unread = spawn_version(json!({ "version": "3.4.0" })).await;
    let (started, code, log) = run_until_start_or_exit(&unread).await;
    assert!(
        !started,
        "an unreadable version must not start, log:\n{log}"
    );
    assert_eq!(code, Some(1), "{log}");
    assert!(
        log.contains("The Immich version could not be read"),
        "{log}"
    );
}
