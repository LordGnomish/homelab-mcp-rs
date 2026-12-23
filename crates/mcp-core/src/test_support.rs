use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Map, Value};
use tokio::net::TcpListener;

use crate::protocol::{JsonRpcRequest, ToolRegistry};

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
