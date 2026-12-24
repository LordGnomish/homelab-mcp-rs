//! `render_template` is listed and callable only with a clear yes (R25).
//! The real program reads the setting.

use std::time::Duration;

use mcp_core::test_support::run_program;
use serde_json::{json, Value};

const PROGRAM: &str = env!("CARGO_BIN_EXE_home-assistant-mcp");
const TOKEN: &str = "example-token";

/// Start the program, ask for the tool list and call `render_template`.
/// Returns both answers (none if it did not start), the exit code and the log.
async fn call_template(
    extra: &[(&str, &str)],
    arguments: Value,
) -> (Option<(Value, Value)>, Option<i32>, String) {
    let env = [extra, &[("HOME_ASSISTANT_TOKEN", TOKEN)]].concat();
    let run = run_program(PROGRAM, &env, "render_template", arguments);
    tokio::time::timeout(Duration::from_secs(30), run)
        .await
        .unwrap_or_else(|_| panic!("program hangs with {extra:?}"))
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
        let (answers, exit_code, log) = call_template(&extra, json!({ "not_a_field": true })).await;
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
    let template = json!({ "template": "{{ 1 }}" });
    let (answers, _, log) = call_template(&[("HOME_ASSISTANT_URL", &base)], template).await;
    let (_, call) = answers.unwrap_or_else(|| panic!("must start, log:\n{log}"));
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
