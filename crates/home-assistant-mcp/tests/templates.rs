//! `render_template` is listed and callable only with a clear yes (R25).
//! The real program reads the setting.

use std::process::Stdio;
use std::time::Duration;

use mcp_core::upstream::{send_json, CallKind, Good};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};

const PROGRAM: &str = env!("CARGO_BIN_EXE_home-assistant-mcp");
const TOKEN: &str = "example-token";

/// Start the program, ask for the tool list and call `render_template`.
/// Returns both answers (none if it did not start), the exit code and the log.
async fn run_program(extra: &[(&str, &str)]) -> (Option<(Value, Value)>, Option<i32>, String) {
    let mut command = tokio::process::Command::new(PROGRAM);
    command
        .env_clear()
        .env("MCP_BEARER_TOKEN", TOKEN)
        .env("MCP_PORT", "0")
        .env("HOME_ASSISTANT_TOKEN", TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (name, value) in extra {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("start the program");

    let mut answers = None;
    let mut log = String::new();
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    while let Some(line) = lines.next_line().await.expect("log line") {
        let event: Value = serde_json::from_str(&line).unwrap_or_default();
        if event["fields"]["message"] == "starting MCP Streamable HTTP server" {
            let address = event["fields"]["bind"].as_str().expect("address");
            answers = Some((
                ask(address, "tools/list", json!({})).await,
                ask(
                    address,
                    "tools/call",
                    json!({
                        "name": "render_template",
                        "arguments": { "not_a_field": true }
                    }),
                )
                .await,
            ));
            child.start_kill().expect("stop the program");
        }
        log.push_str(&line);
        log.push('\n');
    }
    let output = child.wait_with_output().await.expect("program output");
    log.push_str(&String::from_utf8_lossy(&output.stderr));
    (answers, output.status.code(), log)
}

async fn ask(address: &str, method: &str, params: Value) -> Value {
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let req = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client")
        .post(format!("http://{address}/mcp"))
        .bearer_auth(TOKEN)
        .json(&request);
    send_json("the program", req, CallKind::Read, Good::default())
        .await
        .expect("json answer")
}

fn listed_names(list: &Value) -> Vec<String> {
    list["result"]["tools"]
        .as_array()
        .expect("tools/list")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name").to_string())
        .collect()
}

#[tokio::test]
async fn the_program_lists_render_template_only_with_the_setting() {
    // value, whether the tool is on. None: the start must stop.
    let cases = [
        (None, Some(false)),
        (Some("no"), Some(false)),
        (Some("false"), Some(false)),
        (Some("0"), Some(false)),
        (Some("yes"), Some(true)),
        (Some("true"), Some(true)),
        (Some("1"), Some(true)),
        (Some("maybe"), None),
        (Some(""), None),
        (Some("on"), None),
    ];

    for (value, expected) in cases {
        let extra: Vec<(&str, &str)> = value
            .map(|value| vec![("HOME_ASSISTANT_TEMPLATES", value)])
            .unwrap_or_default();
        let run = run_program(&extra);
        let (answers, exit_code, log) = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .unwrap_or_else(|_| panic!("program hangs with {value:?}"));
        let case = format!("HOME_ASSISTANT_TEMPLATES={value:?}, log:\n{log}\n");

        let Some(on) = expected else {
            assert!(answers.is_none(), "{case}must not start");
            assert_eq!(exit_code, Some(1), "{case}wrong exit code");
            assert!(
                log.contains("HOME_ASSISTANT_TEMPLATES"),
                "{case}the message must name the setting"
            );
            continue;
        };

        let (list, call) = answers.unwrap_or_else(|| panic!("{case}must start"));
        let names = listed_names(&list);
        assert!(!names.is_empty(), "{case}no tools");
        assert_eq!(
            names.iter().any(|name| name == "render_template"),
            on,
            "{case}listed tools: {names:?}"
        );

        if on {
            // Let through, then stopped by the argument check. Nothing is sent upstream.
            assert_eq!(call["error"]["code"], -32602, "{case}{call}");
        } else {
            assert_eq!(call["error"]["code"], -32601, "{case}{call}");
            assert!(
                call["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("render_template"),
                "{case}{call}"
            );
        }
    }
}

/// A call with a real template is refused when the setting is off, with zero upstream calls.
#[tokio::test]
async fn a_template_call_without_the_setting_sends_nothing() {
    let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
    let run = async {
        let mut child = tokio::process::Command::new(PROGRAM)
            .env_clear()
            .env("MCP_BEARER_TOKEN", TOKEN)
            .env("MCP_PORT", "0")
            .env("HOME_ASSISTANT_TOKEN", TOKEN)
            .env("HOME_ASSISTANT_URL", &base)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start the program");

        let mut log = String::new();
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut call = None;
        while let Some(line) = lines.next_line().await.expect("log line") {
            let event: Value = serde_json::from_str(&line).unwrap_or_default();
            if event["fields"]["message"] == "starting MCP Streamable HTTP server" {
                let address = event["fields"]["bind"].as_str().expect("address");
                call = Some(
                    ask(
                        address,
                        "tools/call",
                        json!({
                            "name": "render_template",
                            "arguments": { "template": "{{ 1 }}" }
                        }),
                    )
                    .await,
                );
                child.start_kill().expect("stop the program");
            }
            log.push_str(&line);
            log.push('\n');
        }
        let output = child.wait_with_output().await.expect("program output");
        log.push_str(&String::from_utf8_lossy(&output.stderr));
        (call, log)
    };
    let (call, log) = tokio::time::timeout(Duration::from_secs(30), run)
        .await
        .unwrap_or_else(|_| panic!("program hangs"));
    let call = call.unwrap_or_else(|| panic!("must start, log:\n{log}"));
    assert_eq!(call["error"]["code"], -32601, "{call}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn a_templates_value_that_is_not_text_stops_the_start() {
    use std::os::unix::ffi::OsStrExt;
    let run = tokio::process::Command::new(PROGRAM)
        .env("HOME_ASSISTANT_TOKEN", TOKEN)
        .env("MCP_BEARER_TOKEN", TOKEN)
        .env("MCP_PORT", "0")
        .env(
            "HOME_ASSISTANT_TEMPLATES",
            std::ffi::OsStr::from_bytes(b"yes\xff"),
        )
        .kill_on_drop(true)
        .output();
    let run = tokio::time::timeout(Duration::from_secs(30), run).await;
    let run = run.expect("the program must not start").unwrap();
    assert!(!run.status.success());
    let said = [run.stdout, run.stderr].concat();
    assert!(String::from_utf8_lossy(&said).contains("HOME_ASSISTANT_TEMPLATES"));
}
