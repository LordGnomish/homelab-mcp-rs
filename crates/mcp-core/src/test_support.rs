mod audit;

pub use audit::audit_path;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{StatusCode, Uri};
use axum::middleware::{from_fn, Next};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::openapi_check::{check_answer, check_request};
use crate::protocol::{JsonRpcRequest, ToolDefinition, ToolRegistry};
use crate::read_only::{legacy_env_name, ENV_NAME};
use crate::server::HealthProbe;
use crate::upstream::{send_json, CallKind, Good};

/// Serves a fake upstream on a free port. Returns its address.
pub async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake");
    let base = format!("http://{}", listener.local_addr().expect("local_addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    base
}

/// The fake `app`, but a request that does not fit the extracts at `openapi` gets HTTP 400.
pub fn checked(openapi: &str, app: Router) -> Router {
    let openapi = openapi.to_string();
    app.layer(from_fn(move |request: Request, next: Next| {
        let openapi = openapi.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            if let Err(why) = check_request(&openapi, &parts, &body) {
                eprintln!("refused: {why}");
                return (StatusCode::BAD_REQUEST, why).into_response();
            }
            next.run(Request::from_parts(parts, Body::from(body))).await
        }
    }))
}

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
/// goes out as plain text. It remembers what it sent, with the path.
pub struct MarkedUpstream {
    pub base: String,
    sent: Arc<Mutex<Vec<(String, Value)>>>,
    /// The extracts, and a value for each argument whose schema does not name any.
    checks: Option<(String, Value)>,
}

impl MarkedUpstream {
    pub async fn spawn(answer: fn(&str) -> Value, free: &'static [&'static str]) -> Self {
        Self::start(answer, free, None).await
    }

    /// The same fake, but `assert_answers` compares requests and answers with the extracts at `openapi`.
    pub async fn spawn_checked(
        answer: fn(&str) -> Value,
        free: &'static [&'static str],
        openapi: &str,
        more: Value,
    ) -> Self {
        Self::start(answer, free, Some((openapi.to_string(), more))).await
    }

    async fn start(
        answer: fn(&str) -> Value,
        free: &'static [&'static str],
        checks: Option<(String, Value)>,
    ) -> Self {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&sent);
        let mut app = Router::new().fallback(any(move |uri: Uri| async move {
            let mut body = answer(uri.path());
            plant_markers(&mut body, false, free);
            let entry = (uri.path().to_string(), body.clone());
            log.lock().unwrap().push(entry);
            match body {
                Value::String(text) => text.into_response(),
                body => Json(body).into_response(),
            }
        }));
        if let Some((openapi, _)) = &checks {
            app = checked(openapi, app);
        }
        let base = serve(app).await;
        Self { base, sent, checks }
    }
}

/// `path = value` for every single value, and every list of single values, in a JSON value.
pub(crate) fn leaves(value: &Value, path: &str, out: &mut Vec<String>) {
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

/// Calls a tool with all that it takes for each of its arguments: the words of an enum, yes and no, both
/// ends of a number, and for anything else what stands in `args` or in `more`. A request that does not fit
/// the extract is an error. `passed` says for each argument whether a call with it came through.
pub async fn try_arguments<F>(
    tool: &ToolDefinition,
    args: &Value,
    more: &Value,
    passed: &mut BTreeMap<String, bool>,
    call: impl Fn(Value) -> F,
) where
    F: Future<Output = Result<Value, String>>,
{
    let arguments = tool.input_schema["properties"].as_object();
    for (name, rule) in arguments.into_iter().flatten() {
        let mut values = Vec::from_iter(args.get(name).or(more.get(name)));
        values.extend(rule["enum"].as_array().into_iter().flatten());
        let ends = ["minimum", "maximum"];
        values.extend(ends.iter().filter_map(|end| rule.get(end)));
        if rule["type"] == "boolean" {
            values.extend([&Value::Bool(true), &Value::Bool(false)]);
        }
        let passed = passed.entry(format!("{}: {name}", tool.name)).or_default();
        for value in values {
            let mut args = args.clone();
            args[name] = value.clone();
            match call(args).await {
                Ok(_) => *passed = true,
                Err(e) => assert!(!e.contains("HTTP 400"), "{} {name} {value}: {e}", tool.name),
            }
        }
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
    let (tools, mut passed) = (reg.list(), BTreeMap::new());
    for (name, args, part) in calls {
        if let Some((_, more)) = &upstream.checks {
            let (tool, handler) = (tools.iter().find(|t| t.name == *name), reg.get(name));
            let call = |args| {
                let answer = handler.as_ref().unwrap().call(args);
                async { answer.await.map_err(|e| e.to_string()) }
            };
            try_arguments(tool.unwrap(), args, more, &mut passed, call).await;
        }
        upstream.sent.lock().unwrap().clear();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({ "name": name, "arguments": args })),
        };
        let result = reg.dispatch("test", "0.1.0", req).await.unwrap().result;
        let result = result.unwrap_or_else(|| panic!("{name} was refused"));
        assert_eq!(result["isError"], false, "{name}: {result}");
        assert!(
            !result.to_string().contains(R5_SECRET_MARKER),
            "{name} lets the marker through"
        );
        let sent = upstream.sent.lock().unwrap();
        for (path, answer) in sent.iter() {
            if let Some((openapi, _)) = &upstream.checks {
                check_answer(openapi, path, answer).unwrap();
            }
        }
        let Some(part) = part else { continue };
        let text = result["content"][0]["text"].as_str().unwrap();
        let mut shown = Vec::new();
        leaves(&serde_json::from_str(text).unwrap(), "", &mut shown);
        let mut wanted = Vec::new();
        for (_, sent) in sent.iter() {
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
    for tool in tools.iter().filter(|t| t.annotations.read_only_hint) {
        assert!(
            calls.iter().any(|(name, ..)| *name == tool.name),
            "{} is not in the test",
            tool.name
        );
    }
    passed.retain(|_, passed| !*passed);
    assert!(passed.is_empty(), "never came through: {passed:?}");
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

/// An empty folder for one test.
pub fn empty_dir(name: &str) -> PathBuf {
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-dirs");
    let dir = all.join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Like a broken disk: nothing in this folder can be read or written, until the same call comes once more.
pub fn break_or_repair(dir: &Path) {
    let away = dir.with_extension("away");
    if away.exists() {
        std::fs::remove_file(dir).unwrap();
        std::fs::rename(away, dir).unwrap();
    } else {
        std::fs::rename(dir, away).unwrap();
        std::fs::write(dir, "").unwrap();
    }
}

/// Runs openssl and returns its output, for example a new key. No key stands in the repository.
pub fn openssl(args: &[&str]) -> Vec<u8> {
    let run = std::process::Command::new("openssl").args(args).output();
    let run = run.expect("openssl must be available for the tests");
    let error = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "openssl failed: {error}");
    run.stdout
}

/// A new certificate in the form of Bridge 3.27.3 (`NewTLSTemplate` in its `internal/certs/tls.go`, read on 30 December
/// 2026): it is an authority of its own, and 127.0.0.1 is its only name.
pub struct TestCertificate {
    pub pem: String,
    pub sha256: [u8; 32],
    pub server: Arc<rustls::ServerConfig>,
}

pub fn test_certificate() -> TestCertificate {
    let both = openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        "-",
        "-days",
        "1",
        "-subj",
        "/CN=127.0.0.1",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
        "-addext",
        "extendedKeyUsage=serverAuth,clientAuth",
    ]);
    let certificate = CertificateDer::from_pem_slice(&both).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&both).unwrap();
    let both = String::from_utf8(both).unwrap();
    let start = both.find("-----BEGIN CERTIFICATE").unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    TestCertificate {
        pem: both[start..].to_string(),
        sha256: Sha256::digest(&certificate).into(),
        server: Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certificate], key)
                .unwrap(),
        ),
    }
}

/// Start `program` with exactly `env`, ask for `tools/list`, call `tool`, stop it.
/// Returns both answers (none if it did not start), the exit code and the whole log.
pub async fn run_program(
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

/// Asks a server whose token is `example-token`.
pub async fn ask(address: &str, method: &str, params: Value) -> Value {
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let req = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client")
        .post(format!("http://{address}/mcp"))
        .bearer_auth("example-token")
        .json(&request);
    send_json("the program", req, CallKind::Read, Good::default())
        .await
        .expect("json answer")
}

/// A fake upstream that gives every request the same bytes and closes the connection.
pub struct BrokenUpstream {
    pub base: String,
    reply: Arc<Mutex<String>>,
    methods: Arc<Mutex<Vec<String>>>,
}

impl BrokenUpstream {
    pub async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake");
        let base = format!("http://{}", listener.local_addr().expect("local_addr"));
        let upstream = Self {
            base,
            reply: Arc::default(),
            methods: Arc::default(),
        };
        let (reply, methods) = (Arc::clone(&upstream.reply), Arc::clone(&upstream.methods));
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (reply, methods) = (reply.lock().unwrap().clone(), Arc::clone(&methods));
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    let (mut line, mut length) = (String::new(), 0);
                    socket.read_line(&mut line).await.expect("request");
                    if line.is_empty() {
                        return; // the caller has gone before it asked
                    }
                    let method = line.split(' ').next().unwrap_or_default();
                    methods.lock().unwrap().push(method.to_string());
                    while !line.trim().is_empty() {
                        line.clear();
                        socket.read_line(&mut line).await.expect("header");
                        if let Some(value) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            length = value.trim().parse().expect("length");
                        }
                    }
                    let mut body = vec![0; length];
                    socket.read_exact(&mut body).await.expect("body");
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        upstream
    }

    fn answer_with(&self, reply: &str) {
        *self.reply.lock().unwrap() = reply.to_string();
        self.methods.lock().unwrap().clear();
    }

    fn methods(&self) -> Vec<String> {
        self.methods.lock().unwrap().clone()
    }
}

fn reply(header: &str, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nConnection: close\r\n{header}\r\n\r\n{body}")
}

fn whole(body: &str) -> String {
    reply(&format!("Content-Length: {}", body.len()), body)
}

pub const WEB_PAGE: &str = "<!doctype html><title>Sign in</title>";

/// A server is healthy if its upstream answers with data, or with one of the `accepted` texts. One
/// request is enough for that.
pub async fn assert_health(probe: &impl HealthProbe, upstream: &BrokenUpstream, accepted: &[&str]) {
    let [empty, text, page] = ["", "OK\n", WEB_PAGE].map(|text| accepted.contains(&text));
    for (name, reply, healthy) in [
        // Data for all, and a version for immich-mcp.
        ("data", whole(r#"{"major": 3}"#), true),
        ("half the data", reply("Content-Length: 64", "{"), false),
        ("nothing", whole(""), empty),
        ("a plain text", whole("OK\n"), text),
        ("a web page", whole(WEB_PAGE), page),
    ] {
        upstream.answer_with(&reply);
        assert_eq!(probe.check().await, (true, healthy), "{name}");
        assert!(!healthy || upstream.methods().len() == 1, "{name}");
    }
}

/// Tools that ask for several things: each says error if the answer at one of its paths is something
/// else, also if the others are `good`.
pub async fn assert_every_part_is_checked(
    registry: impl Fn(String) -> ToolRegistry,
    good: Value,
    parts: &[(&str, &'static str)],
) {
    for (tool, path) in parts {
        let (good, path) = (good.clone(), *path);
        let app = Router::new().fallback(move |uri: Uri| async move {
            match uri.path().ends_with(path) {
                true => Json(json!({ "example": 1 })),
                false => Json(good),
            }
        });
        let tool_registry = registry(serve(app).await);
        let answer = tool_registry.get(tool).unwrap().call(json!({})).await;
        assert!(answer.is_err(), "{tool}: {path}");
    }
}

/// These write a list back that they have read, so without the list they send nothing.
const LIST_WRITE_BACK: &[&str] = &[
    "assign_document_tags",
    "update_switch_port",
    "set_client_fixed_ip",
    "create_firewall_policy",
    "update_firewall_policy",
    "delete_firewall_policy",
];

/// Gives every tool what is no answer. `args` is for the tools that refuse the sample arguments.
/// A read says error each time. A write says it if nobody can read the answer, and then also that
/// the change may have been made. A tool that writes a list back sends nothing.
pub async fn assert_broken_answers(
    reg: &ToolRegistry,
    upstream: &BrokenUpstream,
    args: &[(&str, Value)],
) {
    let unreadable = [
        reply("Content-Length: 64", "{"),
        reply("Transfer-Encoding: chunked", "1\r\n{\r\n"),
        whole(WEB_PAGE),
        whole(r#"{"data": [{"id": "exam"#),
    ];
    // The last but one has what stands next to the lists of the upstreams, but no list.
    let numbers = r#"{"offset": 7, "hidden": 7, "homePower": 7, "oldest": "a", "infos": ["a"], "assets": {"total": 7},
        "meta": {"pagination": {"page": 7}}, "ocs": {"meta": {"status": "ok", "statuscode": 100}}}"#;
    let empty = ["", "null", "{}", r#"{"example": 1}"#, numbers, "[]"].map(whole);
    for tool in reg.list() {
        let sample = || Value::Object(minimal_required_args(&tool.input_schema));
        let given = args.iter().find(|(name, _)| *name == tool.name);
        let args = given.map_or_else(sample, |(_, args)| args.clone());
        for (number, reply) in unreadable.iter().chain(&empty).enumerate() {
            let case = format!("{} with answer {number}", tool.name);
            // Any text can be a log.
            if tool.name == "list_error_log_summary" && number > 2 {
                continue;
            }
            upstream.answer_with(reply);
            let req = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "tools/call".to_string(),
                params: Some(json!({ "name": tool.name, "arguments": args })),
            };
            let result = reg.dispatch("test", "0.1.0", req).await.unwrap().result;
            let result = result.unwrap_or_else(|| panic!("{case}: refused"));
            // An empty list can be a result. Here it counts that the tool answers at all.
            if reply.ends_with("[]") {
                continue;
            }
            let says_open = result.to_string().contains("the change may have been made");
            let methods = upstream.methods();
            assert!(!methods.is_empty(), "{case}: nothing was sent");
            let is_read = tool.annotations.read_only_hint;
            let only_get = methods.iter().all(|m| m == "GET" || m == "PROPFIND");
            let may_post = ["search_assets", "check_config", "render_template"];
            assert!(
                !is_read || only_get || may_post.contains(&&*tool.name),
                "{case}: a read tool sent {methods:?}"
            );
            let wrote = !is_read && methods.iter().any(|m| m != "GET" && m != "PROPFIND");
            if is_read || number < unreadable.len() {
                assert_eq!(result["isError"], true, "{case}");
            }
            if result["isError"] == true {
                assert_eq!(says_open, wrote, "{case}");
            }
            let needs_a_list = LIST_WRITE_BACK.contains(&tool.name.as_str());
            assert!(!needs_a_list || !wrote, "{case}: a write");
        }
    }
}
