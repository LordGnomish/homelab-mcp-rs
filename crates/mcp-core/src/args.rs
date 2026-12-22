use serde_json::Value;

use crate::error::McpError;

/// Extract a required string parameter from tool arguments.
pub fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, McpError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Validation(format!("Missing required string '{key}'")))
}

/// Extract a required integer parameter from tool arguments.
pub fn req_i64(args: &Value, key: &str) -> Result<i64, McpError> {
    args.get(key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| McpError::Validation(format!("Missing required integer '{key}'")))
}

/// Extract an optional string parameter from tool arguments.
pub fn opt_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a string"))),
    }
}

/// Extract an optional integer parameter from tool arguments.
pub fn opt_i64(args: &Value, key: &str) -> Result<Option<i64>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| McpError::Validation(format!("'{key}' must be an integer"))),
    }
}

/// Extract a required boolean parameter from tool arguments.
pub fn req_bool(args: &Value, key: &str) -> Result<bool, McpError> {
    args.get(key)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| McpError::Validation(format!("Missing required boolean '{key}'")))
}

/// Extract an optional boolean parameter from tool arguments.
pub fn opt_bool(args: &Value, key: &str) -> Result<Option<bool>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a boolean"))),
    }
}

/// Extract an optional boolean parameter with a default value.
pub fn opt_bool_or(args: &Value, key: &str, default: bool) -> Result<bool, McpError> {
    Ok(opt_bool(args, key)?.unwrap_or(default))
}

/// Extract an optional list of strings (coercing JSON numbers to strings).
pub fn opt_str_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => {
                        return Err(McpError::Validation(format!(
                            "'{key}' items must be strings or integers"
                        )))
                    }
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(McpError::Validation(format!("'{key}' must be an array"))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn req_str_extracts_and_validates() {
        assert_eq!(req_str(&json!({"a": "hello"}), "a").ok(), Some("hello"));
        assert!(req_str(&json!({}), "a").is_err());
        assert!(req_str(&json!({"a": 42}), "a").is_err());
        assert!(req_str(&json!({"a": null}), "a").is_err());
    }

    #[test]
    fn req_i64_extracts_and_validates() {
        assert_eq!(req_i64(&json!({"n": 7}), "n").ok(), Some(7));
        assert!(req_i64(&json!({}), "n").is_err());
        assert!(req_i64(&json!({"n": "7"}), "n").is_err());
    }

    #[test]
    fn opt_str_handles_missing_null_and_wrong_type() {
        assert_eq!(opt_str(&json!({}), "k").ok(), Some(None));
        assert_eq!(opt_str(&json!({"k": null}), "k").ok(), Some(None));
        assert_eq!(opt_str(&json!({"k": "v"}), "k").ok(), Some(Some("v")));
        assert!(opt_str(&json!({"k": 123}), "k").is_err());
    }

    #[test]
    fn opt_i64_handles_missing_null_and_wrong_type() {
        assert_eq!(opt_i64(&json!({}), "k").ok(), Some(None));
        assert_eq!(opt_i64(&json!({"k": null}), "k").ok(), Some(None));
        assert_eq!(opt_i64(&json!({"k": -5}), "k").ok(), Some(Some(-5)));
        assert!(opt_i64(&json!({"k": "5"}), "k").is_err());
    }

    #[test]
    fn opt_bool_and_or_handle_all_cases() {
        assert_eq!(opt_bool(&json!({}), "b").ok(), Some(None));
        assert_eq!(opt_bool(&json!({"b": null}), "b").ok(), Some(None));
        assert_eq!(opt_bool(&json!({"b": true}), "b").ok(), Some(Some(true)));
        assert!(opt_bool(&json!({"b": "true"}), "b").is_err());

        assert_eq!(opt_bool_or(&json!({}), "b", true).ok(), Some(true));
        assert_eq!(
            opt_bool_or(&json!({"b": false}), "b", true).ok(),
            Some(false)
        );
        assert!(opt_bool_or(&json!({"b": 1}), "b", false).is_err());
    }

    #[test]
    fn opt_str_list_accepts_strings_and_numbers() {
        assert_eq!(opt_str_list(&json!({}), "xs").ok(), Some(None));
        assert_eq!(
            opt_str_list(&json!({"xs": ["a", 42]}), "xs").ok(),
            Some(Some(vec!["a".to_string(), "42".to_string()]))
        );
        assert!(opt_str_list(&json!({"xs": "not-array"}), "xs").is_err());
        assert!(opt_str_list(&json!({"xs": [true]}), "xs").is_err());
    }
}
