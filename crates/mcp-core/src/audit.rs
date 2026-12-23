use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::error::McpError;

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
    "code",
    "pin",
    "psk",
    "passphrase",
];

static AUDIT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct AuditLogger {
    service: String,
    file_path: Option<PathBuf>,
}

/// Correlation handle for one write: the `intent` line is already stored.
#[derive(Debug, Clone)]
pub struct AuditTicket {
    id: String,
    tool: String,
    target: String,
    action: String,
}

impl AuditTicket {
    pub fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Debug, Serialize)]
struct AuditEvent<'a> {
    timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phase: Option<&'a str>,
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
        self.format_event_with(None, None, (tool, target, action, outcome), details)
    }

    fn format_event_with(
        &self,
        id: Option<&str>,
        phase: Option<&str>,
        fields: (&str, &str, &str, &str),
        details: &Value,
    ) -> String {
        let (tool, target, action, outcome) = fields;
        let evt = AuditEvent {
            timestamp: utc_now_rfc3339(),
            id,
            phase,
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

    /// Store one line. A configured file that cannot be written is an error.
    fn store_line(&self, line: &str) -> Result<(), McpError> {
        let stdout_ok = {
            let mut out = std::io::stdout();
            writeln!(out, "{line}").and_then(|_| out.flush()).is_ok()
        };
        if let Some(ref path) = self.file_path {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| McpError::Internal(format!("audit log cannot be stored: {e}")))?;
            writeln!(f, "{line}")
                .map_err(|e| McpError::Internal(format!("audit log cannot be stored: {e}")))?;
            f.flush()
                .map_err(|e| McpError::Internal(format!("audit log cannot be stored: {e}")))?;
            f.sync_data()
                .map_err(|e| McpError::Internal(format!("audit log cannot be stored: {e}")))?;
            return Ok(());
        }
        if stdout_ok {
            Ok(())
        } else {
            Err(McpError::Internal("audit log cannot be stored".to_string()))
        }
    }

    /// Emit a single-line structured JSON audit log entry to stdout and optional file.
    /// Used for refused or blocked calls that never reach the upstream.
    pub fn log(&self, tool: &str, target: &str, action: &str, outcome: &str, details: &Value) {
        let line = self.format_event(tool, target, action, outcome, details);
        if let Err(err) = self.store_line(&line) {
            eprintln!("{err}");
        }
    }

    /// Write the `intent` line. The write must not start if this fails.
    pub fn intent(
        &self,
        tool: &str,
        target: &str,
        action: &str,
        details: &Value,
    ) -> Result<AuditTicket, McpError> {
        let id = new_audit_id();
        let line = self.format_event_with(
            Some(&id),
            Some("intent"),
            (tool, target, action, "intent"),
            details,
        );
        self.store_line(&line)?;
        Ok(AuditTicket {
            id,
            tool: tool.to_string(),
            target: target.to_string(),
            action: action.to_string(),
        })
    }

    /// Write the matching `result` line. A store failure is reported, the call already ran.
    pub fn result(&self, ticket: &AuditTicket, outcome: &str, details: &Value) {
        let line = self.format_event_with(
            Some(&ticket.id),
            Some("result"),
            (&ticket.tool, &ticket.target, &ticket.action, outcome),
            details,
        );
        if let Err(err) = self.store_line(&line) {
            eprintln!("{err}");
        }
    }
}

/// Record intent, run the upstream call, then record the result with the same id.
pub async fn run_audited<T, F, Fut>(
    logger: &AuditLogger,
    tool: &str,
    target: &str,
    action: &str,
    details: Value,
    success_outcome: &str,
    call: F,
) -> Result<T, McpError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, McpError>>,
{
    let ticket = logger.intent(tool, target, action, &details)?;
    match call().await {
        Ok(value) => {
            logger.result(&ticket, success_outcome, &details);
            Ok(value)
        }
        Err(err) => {
            let mut err_details = details.clone();
            if let Some(map) = err_details.as_object_mut() {
                map.insert("error".to_string(), json!(err.to_string()));
            } else {
                err_details = json!({ "change": details, "error": err.to_string() });
            }
            logger.result(&ticket, "error", &err_details);
            Err(err)
        }
    }
}

/// Build audit details that name the object and the old and new values.
pub fn change_details(object: Value, old: Value, new: Value) -> Value {
    json!({
        "object": object,
        "old": old,
        "new": new,
    })
}

fn new_audit_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:x}-{seq:x}")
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn temp_audit_path(label: &str) -> PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(format!(
            "mcp-core-{label}-{}-{}.jsonl",
            std::process::id(),
            AUDIT_SEQ.load(Ordering::Relaxed)
        ))
    }

    fn read_events(path: &PathBuf) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn redacts_code_pin_psk_and_passphrase() {
        let payload = json!({
            "code": "123456",
            "wifi_pin": "9999",
            "psk": "example-psk-value",
            "passphrase": "example-passphrase",
            "nested": { "unlock_code": "0000", "safe": "visible" }
        });
        let redacted = AuditLogger::redact_value(&payload);
        assert_eq!(redacted["code"], "[REDACTED]");
        assert_eq!(redacted["wifi_pin"], "[REDACTED]");
        assert_eq!(redacted["psk"], "[REDACTED]");
        assert_eq!(redacted["passphrase"], "[REDACTED]");
        assert_eq!(redacted["nested"]["unlock_code"], "[REDACTED]");
        assert_eq!(redacted["nested"]["safe"], "visible");

        let logger = AuditLogger::new("test-mcp");
        let line = logger.format_event("demo", "obj", "set", "ok", &payload);
        assert!(!line.contains("123456"));
        assert!(!line.contains("9999"));
        assert!(!line.contains("example-psk-value"));
        assert!(!line.contains("example-passphrase"));
        assert!(!line.contains("0000"));
    }

    #[test]
    fn intent_and_result_share_the_same_id() {
        let path = temp_audit_path("pair");
        let _ = std::fs::remove_file(&path);
        let logger = AuditLogger::with_file("test-mcp", path.clone());
        let details = change_details(json!("port-2"), json!({"vlan": 1}), json!({"vlan": 10}));
        let ticket = logger
            .intent("update_switch_port", "port-2", "update", &details)
            .unwrap();
        logger.result(&ticket, "ok", &details);
        let events = read_events(&path);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["phase"], "intent");
        assert_eq!(events[1]["phase"], "result");
        assert_eq!(events[0]["id"], events[1]["id"]);
        assert_eq!(events[0]["id"], ticket.id());
        assert_eq!(events[0]["details"]["old"]["vlan"], 1);
        assert_eq!(events[1]["details"]["new"]["vlan"], 10);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn unwritable_audit_log_refuses_the_write_with_zero_upstream_calls() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&dir).unwrap();
        let logger = AuditLogger::with_file("test-mcp", dir.clone());
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_call = Arc::clone(&hits);
        let err = run_audited(
            &logger,
            "demo_write",
            "obj",
            "set",
            json!({ "new": true }),
            "ok",
            || async move {
                hits_call.fetch_add(1, Ordering::SeqCst);
                Ok(json!({ "ok": true }))
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("audit log cannot be stored"),
            "{err}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }
}
