use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::Uri;
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

use crate::protocol::{JsonRpcRequest, ToolRegistry};
use crate::read_only::{legacy_env_name, ENV_NAME};

/// Stands in a fake upstream wherever a value must not reach an answer.
pub const R5_SECRET_MARKER: &str = "R5SECRETMARKER9f3a";

const SECRET_NAMES: &[&str] = &[
    "x_passphrase",
    "password",
    "wifiPassword",
    "passphrase",
    "wpaPsk",
    "pin_code",
    "api_key",
    "public_key",
    "wgPrivateKey",
    "access_token",
    "Token",
    "client_secret",
    "SecretValue",
];

/// Plants the marker in every object: under names of secrets, and under a name that no list has.
/// Not that one inside the maps of `free`, because there any name may pass.
pub fn plant_markers(value: &mut Value, any_name: bool, free: &[&str]) {
    match value {
        Value::Object(map) => {
            for (name, child) in map.iter_mut() {
                plant_markers(child, any_name || free.contains(&name.as_str()), free);
            }
            for name in SECRET_NAMES {
                map.insert((*name).to_string(), json!(R5_SECRET_MARKER));
            }
            if !any_name {
                map.insert("notOnTheList".to_string(), json!(R5_SECRET_MARKER));
            }
        }
        Value::Array(items) => {
            for item in items {
                plant_markers(item, any_name, free);
            }
        }
        _ => {}
    }
}

/// A fake upstream that answers each path with `answer(path)` and the planted markers. A string
/// goes out as plain text. It remembers what it sent.
pub struct MarkedUpstream {
    pub base: String,
    sent: Arc<Mutex<Vec<Value>>>,
}

impl MarkedUpstream {
    pub async fn spawn(answer: fn(&str) -> Value, free: &'static [&'static str]) -> Self {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&sent);
        let app = Router::new().fallback(any(move |uri: Uri| async move {
            let mut body = answer(uri.path());
            plant_markers(&mut body, false, free);
            log.lock().unwrap().push(body.clone());
            match body {
                Value::String(text) => text.into_response(),
                body => Json(body).into_response(),
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake");
        let base = format!("http://{}", listener.local_addr().expect("local_addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { base, sent }
    }
}

/// `path = value` for every single value, and every list of single values, in a JSON value.
fn leaves(value: &Value, path: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => map
            .iter()
            .for_each(|(name, child)| leaves(child, &format!("{path}.{name}"), out)),
        Value::Array(items) if items.iter().any(|i| i.is_object() || i.is_array()) => {
            items.iter().for_each(|item| leaves(item, path, out));
        }
        _ => out.push(format!("{path} = {value}")),
    }
}

/// Calls the tools as a client does. No answer holds the marker. The third entry of a call says
/// which part of what the upstream sent has to come out in full, as a JSON pointer.
/// Every read tool of the registry has to be in the list.
pub async fn assert_answers(
    reg: &ToolRegistry,
    upstream: &MarkedUpstream,
    calls: &[(&str, Value, Option<&str>)],
) {
    for (name, args, part) in calls {
        upstream.sent.lock().unwrap().clear();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({ "name": name, "arguments": args })),
        };
        let result = reg.dispatch("test", "0.1.0", req).await.unwrap().result;
        let result = result.unwrap_or_else(|| panic!("{name} was refused"));
        assert_eq!(result["isError"], false, "{name} answers with an error");
        assert!(
            !result.to_string().contains(R5_SECRET_MARKER),
            "{name} lets the marker through"
        );
        let Some(part) = part else { continue };
        let text = result["content"][0]["text"].as_str().unwrap();
        let mut shown = Vec::new();
        leaves(&serde_json::from_str(text).unwrap(), "", &mut shown);
        let mut wanted = Vec::new();
        for sent in upstream.sent.lock().unwrap().iter() {
            if let Some(sent) = sent.pointer(part) {
                leaves(sent, "", &mut wanted);
            }
        }
        wanted.retain(|leaf| !leaf.contains(R5_SECRET_MARKER));
        assert!(!wanted.is_empty(), "{name}: nothing was sent at {part}");
        for leaf in wanted {
            assert!(
                shown.iter().any(|shown| shown.ends_with(&leaf)),
                "{name} does not show{leaf}"
            );
        }
    }
    for tool in reg.list().iter().filter(|t| t.annotations.read_only_hint) {
        assert!(
            calls.iter().any(|(name, ..)| *name == tool.name),
            "{} is not in the test",
            tool.name
        );
    }
}

/// Spawn a local TCP listener that counts every incoming connection attempt.
///
/// Useful for proving that invalid tool calls are rejected before any HTTP,
/// PostgreSQL, or IMAP upstream connection is opened.
pub async fn spawn_counting_tcp_upstream() -> (String, u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind counting upstream listener");
    let port = listener.local_addr().expect("listener local_addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    (format!("http://127.0.0.1:{port}"), port, hits)
}

fn sample_valid_value(schema: &Value) -> Value {
    let Some(obj) = schema.as_object() else {
        return json!("example");
    };

    if let Some(Value::Array(variants)) = obj.get("enum") {
        if let Some(first) = variants.first() {
            return first.clone();
        }
    }

    let chosen_type = match obj.get("type") {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Array(types)) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .unwrap_or("null"),
        _ => "string",
    };

    match chosen_type {
        "null" => Value::Null,
        "boolean" => Value::Bool(true),
        "integer" => {
            let min = obj
                .get("minimum")
                .and_then(Value::as_f64)
                .map(|m| m.ceil() as i64)
                .unwrap_or(1);
            json!(min)
        }
        "number" => {
            let min = obj.get("minimum").and_then(Value::as_f64).unwrap_or(1.0);
            json!(min)
        }
        "string" => {
            let min_len = obj.get("minLength").and_then(Value::as_u64).unwrap_or(1) as usize;
            let base = "example";
            if min_len <= base.len() {
                json!(base)
            } else {
                json!("a".repeat(min_len))
            }
        }
        "array" => {
            let min_items = obj.get("minItems").and_then(Value::as_u64).unwrap_or(0) as usize;
            if min_items == 0 {
                json!([])
            } else {
                let item = obj
                    .get("items")
                    .map(sample_valid_value)
                    .unwrap_or_else(|| json!("example"));
                Value::Array(vec![item; min_items])
            }
        }
        "object" => {
            let mut map = Map::new();
            let props = obj.get("properties").and_then(Value::as_object);
            if let Some(Value::Array(required)) = obj.get("required") {
                for req_key in required.iter().filter_map(Value::as_str) {
                    let val = props
                        .and_then(|p| p.get(req_key))
                        .map(sample_valid_value)
                        .unwrap_or_else(|| json!("example"));
                    map.insert(req_key.to_string(), val);
                }
            }
            Value::Object(map)
        }
        _ => json!("example"),
    }
}

fn wrong_type_value(schema: &Value) -> Option<Value> {
    let obj = schema.as_object()?;
    let allowed: Vec<&str> = match obj.get("type") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
        _ => return None,
    };

    if !allowed.contains(&"boolean") {
        Some(Value::Bool(true))
    } else if !allowed.contains(&"string") {
        Some(json!("not-a-boolean"))
    } else if !allowed.contains(&"array") {
        Some(json!([]))
    } else {
        None
    }
}

fn minimal_required_args(schema: &Value) -> Map<String, Value> {
    let mut map = Map::new();
    let Some(obj) = schema.as_object() else {
        return map;
    };
    let props = obj.get("properties").and_then(Value::as_object);
    if let Some(Value::Array(required)) = obj.get("required") {
        for req_key in required.iter().filter_map(Value::as_str) {
            let val = props
                .and_then(|p| p.get(req_key))
                .map(sample_valid_value)
                .unwrap_or_else(|| json!("example"));
            map.insert(req_key.to_string(), val);
        }
    }
    map
}

/// Exercise every registered tool in `reg` against R1 requirements:
/// 1. `tools/list` advertises `additionalProperties: false`.
/// 2. Adding `not_a_field: true` (both alone and alongside required args) returns
///    JSON-RPC error `-32602` naming `not_a_field`, with zero upstream calls.
/// 3. Omitting any required field returns `-32602` with zero upstream calls.
/// 4. Passing a wrong-typed value for any declared property returns `-32602`
///    with zero upstream calls.
pub async fn assert_all_tools_enforce_schema(
    service_name: &str,
    reg: &ToolRegistry,
    upstream_hits: &AtomicUsize,
) {
    let tools = reg.list();
    assert!(
        !tools.is_empty(),
        "{service_name}: registry must have at least one tool"
    );

    for def in &tools {
        assert_eq!(
            def.input_schema.get("additionalProperties"),
            Some(&Value::Bool(false)),
            "{service_name}/{}: tools/list must advertise additionalProperties: false",
            def.name
        );

        // 1a. Unknown field alone
        let resp = reg
            .dispatch(
                service_name,
                "0.1.0",
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(1)),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": def.name,
                        "arguments": { "not_a_field": true }
                    })),
                },
            )
            .await
            .expect("tools/call must return a response");
        let err = resp.error.unwrap_or_else(|| {
            panic!(
                "{service_name}/{}: expected -32602 for unknown field, got result {:?}",
                def.name, resp.result
            )
        });
        assert_eq!(
            err.code, -32602,
            "{service_name}/{}: expected -32602, got {} ({})",
            def.name, err.code, err.message
        );
        assert!(
            err.message.contains("not_a_field"),
            "{service_name}/{}: error message must name 'not_a_field', got: {}",
            def.name,
            err.message
        );

        // 1b. Valid required arguments + unknown field
        let mut with_unknown = minimal_required_args(&def.input_schema);
        with_unknown.insert("not_a_field".to_string(), Value::Bool(true));
        let resp = reg
            .dispatch(
                service_name,
                "0.1.0",
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(2)),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": def.name,
                        "arguments": Value::Object(with_unknown)
                    })),
                },
            )
            .await
            .expect("tools/call must return a response");
        let err = resp.error.unwrap_or_else(|| {
            panic!(
                "{service_name}/{}: expected -32602 for required+not_a_field, got result {:?}",
                def.name, resp.result
            )
        });
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("not_a_field"));

        // 2. Missing each required argument
        if let Some(Value::Array(required)) = def.input_schema.get("required") {
            for req_key in required.iter().filter_map(Value::as_str) {
                let mut missing = minimal_required_args(&def.input_schema);
                missing.remove(req_key);
                let resp = reg
                    .dispatch(
                        service_name,
                        "0.1.0",
                        JsonRpcRequest {
                            jsonrpc: "2.0".to_string(),
                            id: Some(json!(3)),
                            method: "tools/call".to_string(),
                            params: Some(json!({
                                "name": def.name,
                                "arguments": Value::Object(missing)
                            })),
                        },
                    )
                    .await
                    .expect("tools/call must return a response");
                let err = resp.error.unwrap_or_else(|| {
                    panic!(
                        "{service_name}/{}: expected -32602 when omitting required '{req_key}'",
                        def.name
                    )
                });
                assert_eq!(err.code, -32602);
                assert!(
                    err.message.contains(req_key),
                    "{service_name}/{}: error must name missing '{req_key}', got: {}",
                    def.name,
                    err.message
                );
            }
        }

        // 3. Wrong type for each declared property
        if let Some(props) = def
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
        {
            for (prop_name, prop_schema) in props {
                if let Some(bad_val) = wrong_type_value(prop_schema) {
                    let mut wrong = minimal_required_args(&def.input_schema);
                    wrong.insert(prop_name.clone(), bad_val);
                    let resp = reg
                        .dispatch(
                            service_name,
                            "0.1.0",
                            JsonRpcRequest {
                                jsonrpc: "2.0".to_string(),
                                id: Some(json!(4)),
                                method: "tools/call".to_string(),
                                params: Some(json!({
                                    "name": def.name,
                                    "arguments": Value::Object(wrong)
                                })),
                            },
                        )
                        .await
                        .expect("tools/call must return a response");
                    let err = resp.error.unwrap_or_else(|| {
                        panic!(
                            "{service_name}/{}: expected -32602 for wrong type on '{prop_name}'",
                            def.name
                        )
                    });
                    assert_eq!(err.code, -32602);
                }
            }
        }

        // 4. null for every optional field (also nested) is accepted as "not given"
        assert_optional_nulls_accepted(service_name, &def.name, &def.input_schema);

        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            0,
            "{service_name}/{}: upstream must receive ZERO calls on invalid arguments",
            def.name
        );
    }
}

/// Checks that `null` for every optional field is accepted by the argument
/// validator, at the top level and inside nested object properties, while the
/// required fields keep valid values. Uses the validator directly so that no
/// handler (and no upstream) runs.
fn assert_optional_nulls_accepted(service_name: &str, tool: &str, schema: &Value) {
    fn walk(service_name: &str, tool: &str, schema: &Value, path: &mut Vec<String>, root: &Value) {
        let Some(props) = schema.get("properties").and_then(Value::as_object) else {
            return;
        };
        let required: Vec<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|r| r.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for (name, prop_schema) in props {
            if !required.contains(&name.as_str()) {
                let mut args = Value::Object(minimal_required_args(root));
                set_path(&mut args, root, path, name, Value::Null);
                if let Err(e) = crate::protocol::validate_tool_arguments(root, &args) {
                    let full = path
                        .iter()
                        .cloned()
                        .chain(std::iter::once(name.clone()))
                        .collect::<Vec<_>>()
                        .join(".");
                    panic!("{service_name}/{tool}: null for optional '{full}' must be accepted, got: {e}");
                }
            }
            if prop_schema.get("properties").is_some() {
                path.push(name.clone());
                walk(service_name, tool, prop_schema, path, root);
                path.pop();
            }
        }
    }

    /// Insert `value` at `path.name`, creating valid parent objects on the way.
    fn set_path(args: &mut Value, root: &Value, path: &[String], name: &str, value: Value) {
        let mut cur = args;
        let mut cur_schema = root;
        for seg in path {
            let child_schema = &cur_schema["properties"][seg];
            let obj = cur.as_object_mut().expect("parent must be an object");
            let entry = obj
                .entry(seg.clone())
                .or_insert_with(|| Value::Object(minimal_required_args(child_schema)));
            if !entry.is_object() {
                *entry = Value::Object(minimal_required_args(child_schema));
            }
            cur = entry;
            cur_schema = child_schema;
        }
        cur.as_object_mut()
            .expect("target must be an object")
            .insert(name.to_string(), value);
    }

    walk(service_name, tool, schema, &mut Vec::new(), schema);
}

/// Start the real program of a server with each value of the write switch (R3).
///
/// Only `run_service` puts the switch into force, so a registry that a test builds
/// itself proves nothing about the program. `settings` is what the server needs to
/// start. `write_tool` is one of its write tools, `None` if it only reads. The call
/// carries an argument that no tool has, so nothing is ever sent upstream.
pub async fn assert_program_obeys_write_switch(
    program: &str,
    settings: &[(&str, &str)],
    write_tool: Option<&str>,
) {
    let service = Path::new(program)
        .file_stem()
        .and_then(|name| name.to_str())
        .expect("program name");

    // Setting, value, and the expected mode. No mode: the start must stop.
    let mut cases = vec![
        (ENV_NAME, None, Some(true)),
        (ENV_NAME, Some("true"), Some(true)),
        (ENV_NAME, Some("false"), Some(false)),
        (ENV_NAME, Some("maybe"), None),
    ];
    if let Some(old_name) = legacy_env_name(service) {
        cases.push((old_name, Some("true"), Some(true)));
        cases.push((old_name, Some("false"), Some(false)));
    }

    for (name, value, mode) in cases {
        let mut env = settings.to_vec();
        env.extend(value.map(|v| (name, v)));
        let tool = write_tool.unwrap_or("no_such_tool");
        let run = run_program(program, &env, tool, json!({ "not_a_field": true }));
        let (answers, exit_code, log) = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .unwrap_or_else(|_| panic!("{service} with {name}={value:?} hangs"));
        let case = format!("{service} with {name}={value:?}, log:\n{log}\n");

        let Some(read_only) = mode else {
            assert!(answers.is_none(), "{case}must not start");
            assert_eq!(exit_code, Some(1), "{case}wrong exit code");
            assert!(log.contains(name), "{case}the message must name {name}");
            continue;
        };

        let (list, call) = answers.unwrap_or_else(|| panic!("{case}must start"));
        let tools = list["result"]["tools"].as_array().expect("tools/list");
        assert!(!tools.is_empty(), "{case}no tools");
        let lists_writes = tools
            .iter()
            .any(|tool| tool["annotations"]["readOnlyHint"] != true);
        assert_eq!(
            lists_writes,
            !read_only && write_tool.is_some(),
            "{case}write tools listed"
        );
        assert!(
            log.contains(&format!("\"read_only\":{read_only}")),
            "{case}the start line must say which mode is on"
        );
        assert!(
            name == ENV_NAME || log.contains(name),
            "{case}the log must say that {name} is an old name"
        );

        if let Some(tool) = write_tool {
            // -32003: stopped by the switch. -32602: let through, stopped by the argument check.
            let expected = if read_only { -32003 } else { -32602 };
            assert_eq!(call["error"]["code"], expected, "{case}{tool}: {call}");
            let names_setting = call.to_string().contains(ENV_NAME);
            assert_eq!(names_setting, read_only, "{case}{tool}: {call}");
            let audited = log
                .lines()
                .any(|line| line.contains(tool) && line.contains("\"outcome\":\"denied\""));
            assert_eq!(audited, read_only, "{case}audit line for the refused call");
        }
    }
}

/// Start the real program of a server with an audit file that cannot be written (R4).
/// It says so and starts, because reading needs no audit line. A write is refused, and the
/// log does not announce it. `settings` need an upstream that is not there.
pub async fn assert_program_reports_a_bad_audit_file(
    program: &str,
    settings: &[(&str, &str)],
    write_tool: &str,
    arguments: Value,
) {
    let mut env = settings.to_vec();
    env.push((ENV_NAME, "false"));
    env.push(("MCP_AUDIT_LOG_FILE", "/no-such-folder/audit.jsonl"));
    let run = run_program(program, &env, write_tool, arguments);
    let (answers, _, log) = tokio::time::timeout(Duration::from_secs(30), run)
        .await
        .unwrap_or_else(|_| panic!("{program} hangs"));
    let (_, call) = answers.unwrap_or_else(|| panic!("must start, log:\n{log}"));
    assert!(call.to_string().contains("nothing was sent"));
    assert!(
        log.contains("MCP_AUDIT_LOG_FILE cannot be written"),
        "{log}"
    );
    assert!(log.contains("write refused"), "{log}");
    assert!(!log.contains("\"phase\""), "{log}");
}

/// Start `program` with exactly `env`, ask for `tools/list`, call `tool`, stop it.
/// Returns both answers (none if it did not start), the exit code and the whole log.
async fn run_program(
    program: &str,
    env: &[(&str, &str)],
    tool: &str,
    arguments: Value,
) -> (Option<(Value, Value)>, Option<i32>, String) {
    let mut child = tokio::process::Command::new(program)
        .env_clear()
        .envs(env.iter().copied())
        .env("MCP_BEARER_TOKEN", "example-token")
        .env("MCP_PORT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start the program");

    let mut answers = None;
    let mut log = String::new();
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    while let Some(line) = lines.next_line().await.expect("log line") {
        let event: Value = serde_json::from_str(&line).unwrap_or_default();
        if event["fields"]["message"] == "starting MCP Streamable HTTP server" {
            // Port 0 above: the program takes a free port and names it here.
            let address = event["fields"]["bind"].as_str().expect("address");
            let call = json!({ "name": tool, "arguments": arguments });
            answers = Some((
                ask(address, "tools/list", json!({})).await,
                ask(address, "tools/call", call).await,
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
        .bearer_auth("example-token")
        .json(&request);
    let answer = crate::upstream::send(req, crate::upstream::CallKind::Health)
        .await
        .expect("answer");
    serde_json::from_str(&answer.text).expect("json answer")
}

/// Fake upstream that cuts every answer off after the first byte.
pub struct CutOffUpstream {
    pub base: String,
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl CutOffUpstream {
    pub async fn spawn() -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind cut-off");
        let base = format!("http://{}", listener.local_addr().expect("local_addr"));
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                        .await
                        .unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = head.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    log.lock().unwrap().push((method, path));
                    let reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{";
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut socket, reply).await;
                });
            }
        });
        Self { base, requests }
    }

    pub fn clear(&self) {
        self.requests.lock().unwrap().clear();
    }

    pub fn writes_after_a_read(&self) -> bool {
        let reqs = self.requests.lock().unwrap();
        let Some(first) = reqs.first() else {
            return false;
        };
        let first_is_read = first.0 == "GET" || first.0 == "PROPFIND";
        first_is_read
            && reqs
                .iter()
                .skip(1)
                .any(|(method, _)| method != "GET" && method != "PROPFIND")
    }
}

/// Tools that read a list and write it back. A cut-off list must send no write.
const LIST_WRITE_BACK: &[&str] = &[
    "add_custom_rule",
    "assign_document_tags",
    "update_switch_port",
    "set_client_fixed_ip",
    "create_firewall_policy",
    "update_firewall_policy",
    "delete_firewall_policy",
];

/// Every tool gets a cut-off answer. Each one that reads it says error. A tool that reads a list
/// and writes it back sends no write. A read that is only for the audit log may still be followed
/// by the write, because that read does not stop the change.
pub async fn assert_cut_off_answers(
    service_name: &str,
    reg: &ToolRegistry,
    upstream: &CutOffUpstream,
) {
    let tools = reg.list();
    assert!(
        !tools.is_empty(),
        "{service_name}: registry must have at least one tool"
    );
    for def in &tools {
        upstream.clear();
        let args = Value::Object(minimal_required_args(&def.input_schema));
        let result = reg
            .dispatch(
                service_name,
                "0.1.0",
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(1)),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": def.name, "arguments": args })),
                },
            )
            .await
            .expect("tools/call must return a response");
        if let Some(err) = result.error {
            panic!(
                "{}: cut-off call was refused as JSON-RPC: {err:?}",
                def.name
            );
        }
        let body = result.result.expect("tools/call result");
        assert_eq!(
            body["isError"], true,
            "{service_name}/{}: cut-off answer must be an error, got {body}",
            def.name
        );
        if LIST_WRITE_BACK.contains(&def.name.as_str()) {
            assert!(
                !upstream.writes_after_a_read(),
                "{service_name}/{}: a write followed a cut-off read",
                def.name
            );
        }
    }
}
