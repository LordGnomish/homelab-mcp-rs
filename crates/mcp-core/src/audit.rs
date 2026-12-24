use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::{Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::project::{field_is_secret, hide_secrets_in_text, REDACTED};

#[derive(Debug, Clone)]
pub struct AuditLogger {
    service: String,
    file_path: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct AuditEvent<'a> {
    timestamp: String,
    service: &'a str,
    tool: &'a str,
    target: &'a str,
    action: &'a str,
    outcome: &'a str,
    details: Value,
}

impl AuditLogger {
    pub fn new(service: impl Into<String>) -> Self {
        let file_path = std::env::var("MCP_AUDIT_LOG_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            service: service.into(),
            file_path,
        }
    }

    pub fn with_file(service: impl Into<String>, path: PathBuf) -> Self {
        Self {
            service: service.into(),
            file_path: Some(path),
        }
    }

    /// Hides the same fields as an answer does, and the secrets inside of texts.
    pub fn redact_value(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    // A `code` in a call opens a lock. In an answer it is the number of an error.
                    let is_code = k.eq_ignore_ascii_case("code");
                    if field_is_secret(if is_code { "pin" } else { k }, v) {
                        out.insert(k.clone(), Value::String(REDACTED.to_string()));
                    } else {
                        out.insert(k.clone(), Self::redact_value(v));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.iter().map(Self::redact_value).collect()),
            Value::String(text) => Value::String(hide_secrets_in_text(text)),
            other => other.clone(),
        }
    }

    /// Format a single-line JSON audit event (with automatic secret redaction).
    pub fn format_event(
        &self,
        tool: &str,
        target: &str,
        action: &str,
        outcome: &str,
        details: &Value,
    ) -> String {
        let evt = AuditEvent {
            timestamp: utc_now_rfc3339(),
            service: &self.service,
            tool,
            target,
            action,
            outcome,
            details: Self::redact_value(details),
        };
        serde_json::to_string(&evt)
            .unwrap_or_else(|_| "{\"outcome\":\"audit_serialization_error\"}".to_string())
    }

    /// Emit a single-line structured JSON audit log entry to stdout and optional file.
    pub fn log(&self, tool: &str, target: &str, action: &str, outcome: &str, details: &Value) {
        let line = self.format_event(tool, target, action, outcome, details);
        println!("{line}");
        if let Some(ref path) = self.file_path {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

fn utc_now_rfc3339() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}
