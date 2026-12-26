use mcp_core::error::McpError;
use mcp_core::project::{
    field_is_secret, finish, hide_secrets_in_text, in_a_call, known, names_a_secret, not_there,
    project, project_named_list, project_page, project_results_page, secret_values, take_list,
    unpack, REDACTED,
};
use serde_json::{json, Value};

fn upstream(error: McpError) -> (u16, String) {
    match error {
        McpError::Upstream { status, message } => (status, message),
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn secret_classification_and_text_are_characterized() {
    assert_eq!(REDACTED, "[REDACTED]");
    for name in ["password", "apiKey", "sessionId", "doorpin"] {
        assert!(names_a_secret(name), "{name}");
    }
    for name in ["key", "total_tokens", "status_code", "keyboard"] {
        assert!(!names_a_secret(name), "{name}");
    }
    assert!(field_is_secret("x_custom", &json!("value")));
    assert!(field_is_secret("authorization", &json!("Basic abc")));
    assert!(!field_is_secret("password", &json!(null)));
    assert_eq!(in_a_call("code"), "pin");
    assert_eq!(in_a_call("status_code"), "status_code");
    assert_eq!(
        hide_secrets_in_text("got Bearer a.b-c, status 401"),
        "got Bearer [REDACTED], status 401"
    );
    assert_eq!(
        hide_secrets_in_text("https://me:abc@example.com/?token=abc&page=2"),
        "https://me:[REDACTED]@example.com/?token=[REDACTED]&page=2"
    );
    let nested = json!({
        "outer": [{"password": "first"}, {"api_key": "second"}],
        "token_type": "Bearer"
    });
    assert_eq!(secret_values(&nested), vec!["first", "second"]);
}

#[test]
fn nested_projection_and_missing_order_are_characterized() {
    let input = json!({
        "id": 7,
        "nested": {"keep": "yes", "drop": "no"},
        "items": [
            {"name": "a", "secret": "x", "extra": 1},
            {"name": "b", "extra": 2}
        ],
        "description": "password=abc",
        "unknown": {"x": 1}
    });
    let projected = project(input, &["id", "nested.keep", "items.name", "description.~"]);
    let texts = finish(projected, true).unwrap();
    assert_eq!(
        texts,
        vec![
            json!({
                "description": "password=[REDACTED]",
                "id": 7,
                "items": [{"name": "a"}, {"name": "b"}],
                "nested": {"keep": "yes"}
            })
            .to_string(),
            "Not shown, because secret or not on the list of this tool: unknown, items[].{extra,secret}, nested.drop".to_string(),
            "[REDACTED] stands where a secret was taken out.".to_string(),
        ]
    );
}

#[test]
fn pagination_and_list_envelopes_are_characterized() {
    let named = project_named_list(
        json!({"data": [{"id": 1, "noise": "x"}], "count": 1, "trace": "t"}),
        "data",
        &["id"],
        &["count"],
    );
    assert_eq!(
        finish(named, true).unwrap(),
        vec![
            json!({"count": 1, "data": [{"id": 1}]}).to_string(),
            "Not shown, because secret or not on the list of this tool: trace, data[].noise"
                .to_string(),
        ]
    );
    assert_eq!(
        project_named_list(json!(["a", "b"]), "data", &["~"], &[]),
        json!(["a", "b"])
    );

    let page = json!({
        "offset": 0,
        "totalCount": 9,
        "traceId": "t",
        "data": [{"id": "a", "noise": 1}]
    });
    assert_eq!(
        finish(project_page(page, &["id"]), true).unwrap(),
        vec![
            json!({"data": [{"id": "a"}], "offset": 0, "totalCount": 9}).to_string(),
            "Not shown, because secret or not on the list of this tool: traceId, data[].noise"
                .to_string(),
        ]
    );
    assert_eq!(
        project_page(json!([{"id": "a"}]), &["id"]),
        json!([{"id": "a"}])
    );
    assert_eq!(
        project_page(json!({"id": "a"}), &["id"]),
        json!({"id": "a"})
    );
    let results = json!({"count": 1, "next": null, "results": [{"id": 4}]});
    assert_eq!(
        project_results_page(results.clone(), &["id"]).unwrap(),
        results
    );
}

#[test]
fn result_and_error_envelopes_are_characterized() {
    assert_eq!(
        upstream(not_there("widgets")),
        (502, "the answer has no widgets".to_string())
    );
    assert_eq!(
        take_list(
            json!({"data": {"items": [1, {"x": 2}]}}),
            "/data/items",
            "widgets"
        )
        .unwrap(),
        vec![json!(1), json!({"x": 2})]
    );
    for answer in [
        json!({}),
        json!({"data": {"items": {}}}),
        json!({"data": null}),
    ] {
        assert_eq!(
            upstream(take_list(answer, "/data/items", "widgets").unwrap_err()),
            (502, "the answer has no list of widgets".to_string())
        );
    }

    assert_eq!(
        unpack(json!({"data": {"id": 1}, "meta": 2}), "data"),
        json!({"id": 1})
    );
    assert_eq!(unpack(json!({"id": 1}), "data"), json!({"id": 1}));
    assert_eq!(unpack(json!({"data": null}), "data"), Value::Null);

    assert_eq!(known(json!({"id": 1})).unwrap(), json!({"id": 1}));
    assert_eq!(known(json!([])).unwrap(), json!([]));
    for value in [
        json!(null),
        json!({}),
        json!({"x": null}),
        json!([null, {}]),
    ] {
        assert_eq!(
            upstream(known(value).unwrap_err()),
            (
                502,
                "the answer has no field that this tool knows".to_string()
            )
        );
    }

    assert_eq!(
        finish(json!({"ok": true}), true).unwrap(),
        vec!["{\"ok\":true}".to_string()]
    );
    assert_eq!(
        finish(json!(null), false).unwrap(),
        vec!["null".to_string()]
    );
    assert_eq!(
        upstream(finish(json!(null), true).unwrap_err()),
        (
            502,
            "the answer has none of the expected fields".to_string()
        )
    );
    assert_eq!(
        finish(json!({"password": "abc"}), false).unwrap(),
        vec![
            "{}".to_string(),
            "Not shown, because secret or not on the list of this tool: password".to_string(),
        ]
    );
    assert_eq!(
        upstream(finish(project(json!({"message": "busy"}), &["id"]), true).unwrap_err()),
        (
            502,
            "the answer has none of the expected fields, only: message".to_string()
        )
    );
}
