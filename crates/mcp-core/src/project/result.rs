use serde_json::Value;

use super::LEFT_OUT;
use crate::error::McpError;

/// The error for an answer without the part that a tool is about.
pub fn not_there(what: &str) -> McpError {
    McpError::Upstream {
        status: 502,
        message: format!("the answer has no {what}"),
    }
}

/// Takes the list at `place`, a JSON pointer, out of an answer. Without it the upstream sent
/// something else, and that is not an empty list.
pub fn take_list(mut answer: Value, place: &str, what: &str) -> Result<Vec<Value>, McpError> {
    match answer.pointer_mut(place).map(Value::take) {
        Some(Value::Array(list)) => Ok(list),
        _ => Err(not_there(&format!("list of {what}"))),
    }
}

/// Takes the part `name` out of an answer, or the whole answer if it is not packed.
pub fn unpack(mut answer: Value, name: &str) -> Value {
    match answer.get_mut(name) {
        Some(part) => part.take(),
        None => answer,
    }
}

/// One part of an answer. If nothing in it is known, the upstream sent something else.
pub fn known(part: Value) -> Result<Value, McpError> {
    if has_nothing(&part) {
        return Err(not_there("field that this tool knows"));
    }
    Ok(part)
}

pub(super) fn has_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(map) => map
            .iter()
            .all(|(name, child)| name == LEFT_OUT || has_nothing(child)),
        Value::Array(items) => !items.is_empty() && items.iter().all(has_nothing),
        _ => false,
    }
}
