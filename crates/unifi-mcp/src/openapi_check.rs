//! Test-only OpenAPI checker for the stored UniFi Network Integration API file.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::Value;

const OPENAPI_JSON: &str = include_str!("../openapi/unifi-network-10.2.105.openapi.json");
const OPENAPI_VERSION: &str = "10.2.105";

fn spec() -> &'static Value {
    static SPEC: OnceLock<Value> = OnceLock::new();
    SPEC.get_or_init(|| {
        let value: Value = serde_json::from_str(OPENAPI_JSON).expect("stored UniFi OpenAPI file");
        let version = value
            .pointer("/info/version")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert_eq!(
            version, OPENAPI_VERSION,
            "stored OpenAPI version must match VERSION"
        );
        value
    })
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

pub fn validate_recorded_request(req: &RecordedRequest) -> Result<(), String> {
    let spec = spec();
    let integration_path = strip_integration_prefix(&req.path)?;
    let (template, path_item) = find_path_item(spec, &integration_path)?;
    let method = req.method.to_ascii_lowercase();
    let operation = path_item
        .get(&method)
        .ok_or_else(|| format!("OpenAPI path {template} has no {method} operation"))?;
    validate_query(operation, &req.query)?;
    if matches!(method.as_str(), "post" | "put" | "patch") {
        let body = req
            .body
            .as_ref()
            .ok_or_else(|| format!("{method} {template} requires a JSON body"))?;
        let schema = operation
            .pointer("/requestBody/content/application~1json/schema")
            .ok_or_else(|| format!("{method} {template} has no JSON request schema"))?;
        validate_schema(spec, schema, body, "$")?;
    } else if req.body.is_some() {
        return Err(format!("{method} {template} must not send a body"));
    }
    Ok(())
}

fn strip_integration_prefix(path: &str) -> Result<String, String> {
    const PREFIX: &str = "/proxy/network/integration";
    path.strip_prefix(PREFIX)
        .map(|rest| {
            if rest.is_empty() {
                "/".to_string()
            } else {
                rest.to_string()
            }
        })
        .ok_or_else(|| format!("path {path} is not a UniFi Integration API path"))
}

fn find_path_item<'a>(spec: &'a Value, path: &str) -> Result<(String, &'a Value), String> {
    let paths = spec
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "OpenAPI file has no paths".to_string())?;
    if let Some(item) = paths.get(path) {
        return Ok((path.to_string(), item));
    }
    for (template, item) in paths {
        if path_matches(template, path) {
            return Ok((template.clone(), item));
        }
    }
    Err(format!("path {path} is not in the stored OpenAPI file"))
}

fn path_matches(template: &str, path: &str) -> bool {
    let t: Vec<&str> = template.split('/').collect();
    let p: Vec<&str> = path.split('/').collect();
    if t.len() != p.len() {
        return false;
    }
    t.iter()
        .zip(p.iter())
        .all(|(ts, ps)| (ts.starts_with('{') && ts.ends_with('}') && !ps.is_empty()) || ts == ps)
}

fn validate_query(operation: &Value, query: &[(String, String)]) -> Result<(), String> {
    let params = operation
        .get("parameters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut allowed: HashMap<String, Value> = HashMap::new();
    for param in params {
        let resolved = resolve_param(spec(), &param)?;
        if resolved.get("in").and_then(Value::as_str) == Some("query") {
            if let Some(name) = resolved.get("name").and_then(Value::as_str) {
                allowed.insert(name.to_string(), resolved);
            }
        }
    }
    for (name, value) in query {
        let Some(param) = allowed.get(name) else {
            return Err(format!("query parameter {name} is not in the OpenAPI file"));
        };
        if let Some(schema) = param.get("schema") {
            let parsed = parse_query_value(schema, value)?;
            validate_schema(spec(), schema, &parsed, &format!("query.{name}"))?;
        }
    }
    Ok(())
}

fn resolve_param(spec: &Value, param: &Value) -> Result<Value, String> {
    if let Some(r) = param.get("$ref").and_then(Value::as_str) {
        resolve_ref(spec, r)
    } else {
        Ok(param.clone())
    }
}

fn parse_query_value(schema: &Value, raw: &str) -> Result<Value, String> {
    let schema = resolve_schema(spec(), schema)?;
    match schema.get("type").and_then(Value::as_str) {
        Some("integer") => raw
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| format!("query value {raw} is not an integer")),
        Some("number") => raw
            .parse::<f64>()
            .map(json_number)
            .map_err(|_| format!("query value {raw} is not a number")),
        Some("boolean") => match raw {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(format!("query value {raw} is not a boolean")),
        },
        _ => Ok(Value::String(raw.to_string())),
    }
}

fn json_number(n: f64) -> Value {
    serde_json::Number::from_f64(n)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn resolve_ref(spec: &Value, reference: &str) -> Result<Value, String> {
    let pointer = reference
        .strip_prefix('#')
        .ok_or_else(|| format!("unsupported $ref {reference}"))?;
    spec.pointer(pointer)
        .cloned()
        .ok_or_else(|| format!("unresolved $ref {reference}"))
}

fn resolve_schema(spec: &Value, schema: &Value) -> Result<Value, String> {
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        resolve_schema(spec, &resolve_ref(spec, r)?)
    } else {
        Ok(schema.clone())
    }
}

fn validate_schema(spec: &Value, schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    let schema = resolve_schema(spec, schema)?;
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            validate_schema(spec, sub, value, path)?;
        }
    }
    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array) {
        let mut ok = false;
        for sub in one_of {
            if validate_schema(spec, sub, value, path).is_ok() {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(format!("{path} matches none of the oneOf schemas"));
        }
    }
    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
        let mut ok = false;
        for sub in any_of {
            if validate_schema(spec, sub, value, path).is_ok() {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(format!("{path} matches none of the anyOf schemas"));
        }
    }
    if let Some(disc) = schema.get("discriminator") {
        let prop = disc
            .get("propertyName")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path} discriminator has no propertyName"))?;
        let tag = value
            .get(prop)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path} is missing discriminator {prop}"))?;
        if let Some(mapping) = disc.get("mapping").and_then(Value::as_object) {
            let mapped = mapping
                .get(tag)
                .or_else(|| mapping.get(&tag.to_ascii_uppercase()))
                .ok_or_else(|| {
                    format!("{path} discriminator {prop} value {tag} is not in the OpenAPI mapping")
                })?;
            validate_schema(spec, mapped, value, path)?;
            return Ok(());
        }
    }
    if let Some(expected) = schema.get("type") {
        check_type(expected, value, path)?;
    }
    if let Some(en) = schema.get("enum").and_then(Value::as_array) {
        if !en.iter().any(|item| item == value) {
            return Err(format!("{path} value {value} is not in the OpenAPI enum"));
        }
    }
    if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
        if let Some(s) = value.as_str() {
            if (s.len() as u64) < min {
                return Err(format!("{path} is shorter than minLength {min}"));
            }
        }
    }
    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
        if let Some(s) = value.as_str() {
            if (s.len() as u64) > max {
                return Err(format!("{path} is longer than maxLength {max}"));
            }
        }
    }
    if let Some(min) = schema.get("minimum").and_then(Value::as_f64) {
        if let Some(n) = value.as_f64() {
            if n < min {
                return Err(format!("{path} is below minimum {min}"));
            }
        }
    }
    if let Some(max) = schema.get("maximum").and_then(Value::as_f64) {
        if let Some(n) = value.as_f64() {
            if n > max {
                return Err(format!("{path} is above maximum {max}"));
            }
        }
    }
    if let Some(obj) = value.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required {
                let Some(name) = key.as_str() else { continue };
                if !obj.contains_key(name) {
                    return Err(format!("{path} is missing required field {name}"));
                }
            }
        }
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            for (key, child) in obj {
                if let Some(child_schema) = props.get(key) {
                    validate_schema(spec, child_schema, child, &format!("{path}.{key}"))?;
                } else if schema.get("additionalProperties") != Some(&Value::Bool(true)) {
                    return Err(format!("{path} has unknown field {key}"));
                }
            }
        }
    }
    if let Some(arr) = value.as_array() {
        if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min {
                return Err(format!("{path} has fewer than minItems {min}"));
            }
        }
        if let Some(max) = schema.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max {
                return Err(format!("{path} has more than maxItems {max}"));
            }
        }
        if let Some(items) = schema.get("items") {
            for (i, item) in arr.iter().enumerate() {
                validate_schema(spec, items, item, &format!("{path}[{i}]"))?;
            }
        }
    }
    Ok(())
}

fn check_type(expected: &Value, value: &Value, path: &str) -> Result<(), String> {
    let types: Vec<&str> = match expected {
        Value::String(s) => vec![s.as_str()],
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
        _ => return Ok(()),
    };
    let actual = match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    if types.contains(&actual) || (actual == "integer" && types.contains(&"number")) {
        Ok(())
    } else {
        Err(format!("{path} expected {expected}, got {actual}"))
    }
}

pub fn parse_query(query: Option<&str>) -> Vec<(String, String)> {
    let Some(raw) = query.filter(|q| !q.is_empty()) else {
        return Vec::new();
    };
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (urlencoding_decode(k), urlencoding_decode(v))
        })
        .collect()
}

fn urlencoding_decode(value: &str) -> String {
    urlencoding::decode(value)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| value.to_string())
}
