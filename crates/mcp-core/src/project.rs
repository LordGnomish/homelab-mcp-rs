//! Field allowlists and the second-net secret drop for tool answers.

use serde_json::{Map, Value};

const SECRET_FRAGMENTS: &[&str] = &["password", "key", "token", "secret"];

/// True when a JSON object key must not appear in a tool answer.
pub fn key_is_secret(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("x_") {
        return true;
    }
    SECRET_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

/// Recursively drop object keys that start with `x_` or name a password, key, token, or secret.
pub fn drop_secret_keys(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if key_is_secret(k) {
                    continue;
                }
                out.insert(k.clone(), drop_secret_keys(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(drop_secret_keys).collect()),
        other => other.clone(),
    }
}

/// Copy only `fields` from an object. Non-objects are returned unchanged.
pub fn pick_fields(value: &Value, fields: &[&str]) -> Value {
    let Some(obj) = value.as_object() else {
        return value.clone();
    };
    let mut out = Map::new();
    for field in fields {
        if let Some(v) = obj.get(*field) {
            out.insert((*field).to_string(), v.clone());
        }
    }
    Value::Object(out)
}

/// Allowlist `fields`, then drop secret keys from whatever remains.
pub fn project(value: &Value, fields: &[&str]) -> Value {
    drop_secret_keys(&pick_fields(value, fields))
}

/// Project every object in an array. A single object is projected as one item.
pub fn project_each(value: &Value, fields: &[&str]) -> Value {
    match value {
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| project(item, fields)).collect())
        }
        other => project(other, fields),
    }
}

const PAGE_FIELDS: &[&str] = &[
    "offset",
    "limit",
    "count",
    "totalCount",
    "total",
    "page",
    "pageSize",
    "page_size",
    "next",
    "previous",
];

/// Project a bare array, a `{ data: [...] }` page, or a single object.
pub fn project_page(value: &Value, item_fields: &[&str]) -> Value {
    if value.as_array().is_some() {
        return project_each(value, item_fields);
    }
    if let Some(data) = value.get("data") {
        let mut envelope = pick_fields(value, PAGE_FIELDS);
        if let Some(obj) = envelope.as_object_mut() {
            obj.insert("data".to_string(), project_each(data, item_fields));
        }
        return drop_secret_keys(&envelope);
    }
    project(value, item_fields)
}

/// Project `{ list_key: [...], ...extra }` envelopes such as Hetzner list answers.
pub fn project_named_list(
    value: &Value,
    list_key: &str,
    item_fields: &[&str],
    extra_fields: &[&str],
) -> Value {
    if value.as_array().is_some() {
        return project_each(value, item_fields);
    }
    let mut out = pick_fields(value, extra_fields);
    if let Some(obj) = out.as_object_mut() {
        if let Some(list) = value.get(list_key) {
            obj.insert(list_key.to_string(), project_each(list, item_fields));
        }
    }
    drop_secret_keys(&out)
}

/// Project `{ count, next, previous, results }` pages used by Paperless-ngx.
pub fn project_results_page(value: &Value, item_fields: &[&str]) -> Value {
    if value.as_array().is_some() {
        return project_each(value, item_fields);
    }
    let mut out = pick_fields(value, &["count", "next", "previous"]);
    if let Some(obj) = out.as_object_mut() {
        if let Some(results) = value.get("results") {
            obj.insert("results".to_string(), project_each(results, item_fields));
        }
    }
    drop_secret_keys(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MARKER: &str = "R5SECRETMARKER9f3a";

    #[test]
    fn drops_x_prefix_and_secret_name_fragments() {
        let input = json!({
            "name": "edge-01",
            "x_passphrase": MARKER,
            "X_Token": MARKER,
            "password": MARKER,
            "wifiPassword": MARKER,
            "api_key": MARKER,
            "public_key": MARKER,
            "access_token": MARKER,
            "client_secret": MARKER,
            "nested": {
                "safe": "visible",
                "TOKEN": MARKER,
                "items": [{ "id": 1, "SecretValue": MARKER, "x_extra": MARKER }]
            }
        });
        let out = drop_secret_keys(&input);
        let text = out.to_string();
        assert!(
            !text.contains(MARKER),
            "drop_secret_keys left a secret marker in the answer"
        );
        assert_eq!(out["name"], "edge-01");
        assert_eq!(out["nested"]["safe"], "visible");
        assert_eq!(out["nested"]["items"][0]["id"], 1);
        assert!(out.get("x_passphrase").is_none());
        assert!(out.get("password").is_none());
        assert!(out.get("api_key").is_none());
        assert!(out.get("access_token").is_none());
        assert!(out.get("client_secret").is_none());
    }

    #[test]
    fn project_keeps_allowlisted_fields_only() {
        let input = json!({
            "id": "dev-001",
            "name": "example-switch",
            "password": MARKER,
            "x_auth": MARKER,
            "extra": "drop-me"
        });
        let out = project(&input, &["id", "name"]);
        assert_eq!(out, json!({ "id": "dev-001", "name": "example-switch" }));
    }

    #[test]
    fn project_page_handles_envelope_and_array() {
        let page = json!({
            "offset": 0,
            "limit": 25,
            "count": 1,
            "totalCount": 1,
            "password": MARKER,
            "data": [{ "id": "a", "name": "n", "api_key": MARKER, "noise": true }]
        });
        let out = project_page(&page, &["id", "name"]);
        assert_eq!(out["data"][0], json!({ "id": "a", "name": "n" }));
        assert!(out.get("password").is_none());
        assert!(!out.to_string().contains(MARKER));

        let arr = json!([{ "vmid": 100, "name": "haos", "cipassword": MARKER }]);
        let projected = project_page(&arr, &["vmid", "name"]);
        assert_eq!(projected[0]["vmid"], 100);
        assert!(!projected.to_string().contains(MARKER));
    }
}
