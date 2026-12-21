use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use chrono::Utc;
use serde::Serialize;
use serde_json::{Map, Value};

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
];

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

    /// Recursively redact any JSON object fields whose keys look sensitive.
    pub fn redact_value(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    let lower = k.to_ascii_lowercase();
                    if SENSITIVE_KEY_FRAGMENTS.iter().any(|f| lower.contains(f)) {
                        out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                    } else {
                        out.insert(k.clone(), Self::redact_value(v));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.iter().map(Self::redact_value).collect()),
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
            timestamp: Utc::now().to_rfc3339(),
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
