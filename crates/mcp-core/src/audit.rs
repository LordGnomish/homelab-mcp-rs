use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::Serialize;
use serde_json::{json, Map, Value};
use tokio::sync::OwnedMutexGuard;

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

/// The objects that a call works on at the moment.
static TURNS: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>> = Mutex::new(BTreeMap::new());

#[derive(Debug, Clone)]
pub struct AuditLogger {
    service: String,
    file_path: Option<PathBuf>,
}

/// One write whose `intent` line is stored. `done` or `result` stores the line after it.
/// A ticket that is dropped before that, because the call was cut off, stores it as `unknown`.
#[derive(Debug)]
pub struct AuditTicket {
    logger: AuditLogger,
    id: String,
    tool: String,
    target: String,
    action: String,
    details: Value,
    open: bool,
}

impl AuditTicket {
    /// The write has ended. `extra` is what is known now and was not known before.
    pub fn done<T>(self, res: &Result<T, McpError>, mut extra: Value) {
        let outcome = match res {
            Ok(_) => "ok",
            Err(e) if e.is_final() => "error",
            Err(_) => "unknown",
        };
        if let Err(e) = res {
            extra["error"] = json!(e.to_string());
        }
        self.result(outcome, extra);
    }

    /// Store the `result` line: the details of the `intent` line with `extra` on top.
    pub fn result(mut self, outcome: &str, extra: Value) {
        self.close(outcome, extra);
    }

    fn close(&mut self, outcome: &str, extra: Value) {
        self.open = false;
        if let (Some(details), Value::Object(extra)) = (self.details.as_object_mut(), extra) {
            details.extend(extra);
        }
        self.logger.store_or_warn(self.line("result", outcome));
    }

    fn line(&self, phase: &str, outcome: &str) -> String {
        self.logger.format_event_with(
            Some(&self.id),
            Some(phase),
            (&self.tool, &self.target, &self.action, outcome),
            &self.details,
        )
    }
}

impl Drop for AuditTicket {
    fn drop(&mut self) {
        if self.open {
            let error = "the call was cut off, the change may have been made";
            self.close("unknown", json!({ "error": error }));
        }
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
                    if names_a_secret(k) {
                        out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                    } else {
                        out.insert(k.clone(), Self::redact_value(v));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.iter().map(Self::redact_value).collect()),
            Value::String(text) => Value::String(redact_text(text)),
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
            target: &redact_text(target),
            action,
            outcome,
            details: Self::redact_value(details),
        };
        serde_json::to_string(&evt)
            .unwrap_or_else(|_| "{\"outcome\":\"audit_serialization_error\"}".to_string())
    }

    /// Write one line to the file and then to stdout. Without a file, stdout is the log.
    /// If an `intent` line is not on the disk, it is not printed either: its write never starts.
    fn store(&self, line: &str, intent: bool) -> io::Result<()> {
        let filed = match &self.file_path {
            Some(path) => append(path, line, intent),
            None => Ok(()),
        };
        if intent && filed.is_err() {
            return filed;
        }
        let mut out = io::stdout();
        let printed = writeln!(out, "{line}").and_then(|()| out.flush());
        if self.file_path.is_some() {
            filed
        } else {
            printed
        }
    }

    /// The line gets its own thread, and nobody waits for it longer than a second. A disk that
    /// does not answer must not stop the server, and the caller has to hear about the change.
    fn store_or_warn(&self, line: String) {
        let (logger, (told, stored)) = (self.clone(), mpsc::channel());
        let store = move || drop(told.send(logger.store(&line, false)));
        let thread = std::thread::Builder::new().spawn(store);
        let stored = thread.and_then(|_| {
            let late = "its place does not answer, the line is still waiting";
            let stored = stored.recv_timeout(Duration::from_secs(1));
            stored.unwrap_or_else(|_| Err(io::Error::other(late)))
        });
        if let Err(e) = stored {
            tracing::error!(service = %self.service, error = %e, "an audit line is not stored");
        }
    }

    /// An error if there is a file and it cannot be written.
    pub fn check_file(&self) -> io::Result<()> {
        let Some(path) = &self.file_path else {
            return Ok(());
        };
        // To open a pipe would wait for its reader.
        if std::fs::metadata(path).is_ok_and(|there| !there.is_file() && !there.is_dir()) {
            return Ok(());
        }
        let file = OpenOptions::new().create(true).append(true).open(path);
        file.map(drop)
    }

    /// Emit a single-line structured JSON audit log entry to stdout and optional file.
    /// Used for refused or blocked calls that never reach the upstream.
    pub fn log(&self, tool: &str, target: &str, action: &str, outcome: &str, details: &Value) {
        self.store_or_warn(self.format_event(tool, target, action, outcome, details));
    }

    /// Write the `intent` line. The write must not start if this fails.
    pub async fn intent(
        &self,
        tool: &str,
        target: &str,
        action: &str,
        details: Value,
    ) -> Result<AuditTicket, McpError> {
        let mut ticket = AuditTicket {
            logger: self.clone(),
            id: new_audit_id(),
            tool: tool.to_string(),
            target: target.to_string(),
            action: action.to_string(),
            details,
            open: false,
        };
        // On a thread of its own: a slow disk must not stop the other calls and the time limit.
        let stored = tokio::task::spawn_blocking(move || {
            ticket
                .logger
                .store(&ticket.line("intent", "intent"), true)?;
            ticket.open = true;
            Ok(ticket)
        });
        let stored = stored.await.unwrap_or_else(|e| Err(io::Error::other(e)));
        stored.map_err(|e| {
            tracing::error!(service = %self.service, tool, error = %e, "write refused, its audit line was not stored");
            McpError::Internal(format!("audit log cannot be stored, nothing was sent: {e}"))
        })
    }
}

/// Append a line in one piece, so the lines of calls at the same time do not mix.
fn append(path: &Path, line: &str, sync: bool) -> io::Result<()> {
    static TURN: Mutex<()> = Mutex::new(());
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let before = file.metadata()?;
    if let Err(e) = file.write_all(format!("{line}\n").as_bytes()) {
        // Half a line would make the next one unreadable.
        let _ = file.set_len(before.len());
        return Err(e);
    }
    drop(turn);
    // A pipe or a terminal has no disk behind it.
    if sync && before.is_file() {
        file.sync_data()?;
    }
    Ok(())
}

/// Waits until no other call works on this object. A tool takes its turn before it reads the old
/// value and keeps it to the end, so no other call can change the object in between.
pub async fn turn(object: &str) -> OwnedMutexGuard<()> {
    let turn = {
        let mut turns = TURNS.lock().unwrap_or_else(PoisonError::into_inner);
        // What nobody holds or waits for has no other owner than this list.
        turns.retain(|_, turn| Arc::strong_count(turn) > 1);
        Arc::clone(turns.entry(object.to_string()).or_default())
    };
    turn.lock_owned().await
}

/// The value before a change. It is only read for the log, so a slow or strange answer
/// does not stop the change. The log then says `unknown`, `null` means that there was none.
pub async fn old_value(read: impl Future<Output = Option<Value>>) -> Value {
    let read = tokio::time::timeout(Duration::from_secs(5), read).await;
    read.ok().flatten().unwrap_or_else(|| json!("unknown"))
}

/// What somebody wrote for other people goes into the log only as its length.
pub fn only_length(object: &mut Value, field: &str) {
    if let Some(text) = object.get_mut(field) {
        *text = json!({ "bytes": text.as_str().map(str::len) });
    }
}

/// Whether something with this name holds a secret.
pub fn names_a_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let mut words = lower.split(|c: char| !c.is_ascii_alphabetic());
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|fragment| match *fragment {
            // Words like `shopping` have none.
            "pin" => words.any(|word| word.contains("pin") && !word.ends_with("ping")),
            fragment => lower.contains(fragment),
        })
}

/// Hide the login in an address and the value behind names, as in `token=` or `password: `.
/// In a text `pin` and `code` have to be words, and only a number behind `code` is one to hide.
fn redact_text(text: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        let mut names = SENSITIVE_KEY_FRAGMENTS.to_vec();
        names.retain(|name| !matches!(*name, "code" | "pin"));
        let names = names.join("|").replace('_', "[_-]?");
        let names = format!(r"[\w.-]*(?:{names})[\w.-]*|\b(?:\w+_)?pin(?:_?code)?");
        let is = r#"["']?\s*[:=]\s*"#;
        let value = r#"(?:"[^"]*"?|'[^']*'?|[^\s&"]+)"#;
        Regex::new(&format!(
            r#"(?i)(://)[^/\s"]+(@)|((?:{names}){is}(?:bearer\s+)?|\bbearer\s+){value}|(\bcode{is}["']?)\d{{4,}}"#
        ))
        .expect("valid redaction regex")
    });
    re.replace_all(text, "$1$3$4[REDACTED]$2").into_owned()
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
    use std::io::BufRead;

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
            "nested": { "unlock_code": "0000", "safe": "visible" },
            "shopping_list": "visible"
        });
        let redacted = AuditLogger::redact_value(&payload);
        assert_eq!(redacted["shopping_list"], "visible");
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
    fn a_text_loses_its_secrets_and_nothing_else() {
        for (text, shown) in [
            ("password: example,1 port 5", "password: [REDACTED] port 5"),
            (
                r#"{"password": "example 1", "a": 2}"#,
                r#"{"password": [REDACTED], "a": 2}"#,
            ),
            (
                "Authorization: Bearer example-1",
                "Authorization: Bearer [REDACTED]",
            ),
            ("sent with Bearer example-1", "sent with Bearer [REDACTED]"),
            (
                "Invalid code: 471100 for lab",
                "Invalid code: [REDACTED] for lab",
            ),
            (
                "/a?api-key=example-1&page=2",
                "/a?api-key=[REDACTED]&page=2",
            ),
            ("pincode='example 1'", "pincode=[REDACTED]"),
            (
                "rtsp://alice:example@1@cam.example.com/a",
                "rtsp://[REDACTED]@cam.example.com/a",
            ),
        ] {
            assert_eq!(redact_text(text), shown);
            let line = AuditLogger::new("test-mcp").format_event(text, text, "", "", &json!({}));
            let event: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                event["target"], shown,
                "the target is a text like any other"
            );
        }
        for text in [
            "/[?&]code=[0-9]+/$important",
            "zip_code=12345 barcode=4006381333931 status code: 404",
            "mapping=old->new opinion: good spinning=true",
            r#"["https://a.example.com","bob@example.com"]"#,
        ] {
            assert_eq!(redact_text(text), text);
        }
    }

    #[test]
    fn redacts_logins_and_tokens_inside_a_text() {
        let login = "alice:example-pw";
        let line = AuditLogger::redact_value(&json!({
            "media": format!("https://{login}@media.example.com/a.mp3?token=example-1&t=5"),
            "error": "bad request: wifi_pin=9999 for lab",
            "plain": "set to 5 at https://example.com/a?page=2",
        }));
        let hidden = "https://[REDACTED]@media.example.com/a.mp3?token=[REDACTED]&t=5";
        assert_eq!(line["media"], hidden);
        assert_eq!(line["error"], "bad request: wifi_pin=[REDACTED] for lab");
        assert_eq!(line["plain"], "set to 5 at https://example.com/a?page=2");
    }

    fn lab_change() -> Value {
        json!({ "object": "lab", "old": { "vlan": 1 }, "new": { "vlan": 10 } })
    }

    #[tokio::test]
    async fn each_way_out_of_a_call_has_its_own_result() {
        let path = temp_audit_path("results");
        let logger = AuditLogger::with_file("test-mcp", path.clone());
        let failed = |status| {
            let message = "example".to_string();
            Err::<(), _>(McpError::Upstream { status, message })
        };
        let ended = |status, outcome| {
            let error = json!(format!("upstream HTTP {status}: example"));
            (Some(failed(status)), outcome, error)
        };
        let cases = [
            (Some(Ok(())), "ok", Value::Null),
            // The no is inside the answer.
            ended(200, "error"),
            ended(400, "error"),
            ended(429, "error"),
            ended(302, "unknown"),
            ended(408, "unknown"),
            ended(500, "unknown"),
            ended(504, "unknown"),
            (
                Some(Err(McpError::Internal("not JSON".into()))),
                "unknown",
                json!("internal error: not JSON"),
            ),
            (
                Some(Err(McpError::NotSent("no connection".into()))),
                "error",
                json!("nothing was sent: no connection"),
            ),
            (
                None,
                "unknown",
                json!("the call was cut off, the change may have been made"),
            ),
        ];
        for (answer, outcome, error) in cases {
            let _ = std::fs::remove_file(&path);
            let ticket = logger.intent("demo", "lab", "set", lab_change()).await;
            let ticket = ticket.unwrap();
            let before = read_events(&path);
            match &answer {
                Some(answer) => ticket.done(answer, json!({ "task": 7 })),
                None => drop(ticket),
            }
            let events = read_events(&path);
            assert_eq!(events[..1], before[..]);
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["phase"], "intent");
            assert_eq!(events[1]["phase"], "result");
            assert_eq!(events[0]["id"], events[1]["id"]);
            assert_eq!(events[1]["outcome"], outcome);
            let details = &events[1]["details"];
            assert_eq!(details["old"]["vlan"], 1);
            assert_eq!(details["new"]["vlan"], 10);
            assert_eq!(details["error"], error);
            assert_eq!(details["task"] == 7, answer.is_some());
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn lines_of_calls_at_the_same_time_stay_apart() {
        let path = temp_audit_path("parallel");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        append(&path, "{\"tool\":\"demo\"}", false).unwrap();
                    }
                });
            }
        });
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.lines().all(|line| line == "{\"tool\":\"demo\"}"));
        assert_eq!(text.lines().count(), 4000);
        let _ = std::fs::remove_file(&path);
    }

    /// A shell starts this test again with a limit for the size of a file. Like on a full disk,
    /// only a part of the long line fits. The short lines of another call have to stay.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_line_that_does_not_fit_leaves_nothing_behind() {
        let name = "audit::tests::a_line_that_does_not_fit_leaves_nothing_behind";
        let short = |n: u32| format!("line {n}");
        if let Some(path) = std::env::var_os("AUDIT_TEST_FULL_DISK") {
            let (path, long) = (Path::new(&path), "x".repeat(100_000));
            append(path, &long, true).unwrap_err();
            std::thread::scope(|scope| {
                let all = || (0..2000).for_each(|n| append(path, &short(n), false).unwrap());
                let other = scope.spawn(all);
                while !other.is_finished() {
                    append(path, &long, false).unwrap_err();
                }
            });
            return;
        }
        let path = temp_audit_path("full");
        let run = std::process::Command::new("sh")
            .args([
                "-c",
                "trap '' XFSZ; ulimit -f 64; exec \"$0\" --exact \"$1\"",
            ])
            .arg(std::fs::read_link("/proc/self/exe").unwrap())
            .arg(name)
            .env("AUDIT_TEST_FULL_DISK", &path)
            .output()
            .unwrap();
        assert!(run.status.success(), "{run:?}");
        let expected: String = (0..2000).map(|n| short(n) + "\n").collect();
        assert!(std::fs::read_to_string(&path).unwrap() == expected);
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    fn pipe_without_a_reader(label: &str) -> PathBuf {
        let path = temp_audit_path(label);
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.unwrap().success());
        path
    }

    /// The line waits for a reader, as on a disk that does not answer.
    #[cfg(unix)]
    #[test]
    fn a_stuck_log_holds_up_neither_the_start_nor_an_answer() {
        let path = pipe_without_a_reader("stuck");
        let logger = AuditLogger::with_file("test-mcp", path.clone());
        let (sender, went_on) = mpsc::channel();
        std::thread::spawn(move || {
            logger.check_file().unwrap();
            logger.log("demo", "lab", "set", "blocked", &json!({}));
            sender.send(()).unwrap();
        });
        let went_on = went_on.recv_timeout(Duration::from_secs(10));
        went_on.expect("it waits for the log");
        let mut lines = io::BufReader::new(std::fs::File::open(&path).unwrap()).lines();
        let line = lines.next().unwrap().unwrap();
        assert!(line.contains("\"outcome\":\"blocked\""), "{line}");
        let _ = std::fs::remove_file(&path);
    }

    /// A pipe without a reader keeps the first line waiting, like a disk that does not answer.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_slow_log_stops_neither_the_server_nor_the_time_limit() {
        let path = pipe_without_a_reader("pipe");
        let logger = AuditLogger::with_file("test-mcp", path.clone());
        let (sender, lines) = std::sync::mpsc::channel();
        let pipe = path.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            // Also open for writing, so the pipe has no end between two lines.
            let pipe = OpenOptions::new().read(true).write(true).open(&pipe);
            for line in io::BufReader::new(pipe.unwrap()).lines() {
                let _ = sender.send(line.unwrap());
            }
        });
        let intent = logger.intent("demo", "lab", "set", lab_change());
        let cut = tokio::time::timeout(Duration::from_millis(100), intent).await;
        assert!(cut.is_err(), "the time limit has to come first");
        for expected in ["\"phase\":\"intent\"", "\"outcome\":\"unknown\""] {
            let line = lines.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(line.contains(expected), "{line}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn only_calls_on_the_same_object_wait_for_each_other() {
        let short = |object| tokio::time::timeout(Duration::from_millis(50), turn(object));
        let first = turn("light.a").await;
        assert!(short("light.a").await.is_err());
        assert!(short("light.b").await.is_ok());
        drop(first);
        assert!(short("light.a").await.is_ok());
        let _other = turn("light.c").await;
        assert!(!TURNS.lock().unwrap().contains_key("light.a"));
    }

    #[tokio::test]
    async fn an_old_value_that_does_not_come_is_unknown() {
        assert_eq!(old_value(async { Some(json!(5)) }).await, 5);
        assert_eq!(old_value(async { None }).await, "unknown");
        let never = old_value(std::future::pending());
        let told = tokio::time::timeout(Duration::from_secs(10), never).await;
        assert_eq!(told.unwrap(), "unknown");
    }

    #[tokio::test]
    async fn without_an_intent_line_there_is_no_ticket() {
        let folder = temp_audit_path("folder");
        std::fs::create_dir_all(&folder).unwrap();
        let logger = AuditLogger::with_file("test-mcp", folder.clone());
        assert!(logger.check_file().is_err());
        let refused = logger.intent("demo", "lab", "set", lab_change()).await;
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("audit log cannot be stored, nothing was sent"));
        let _ = std::fs::remove_dir(&folder);
    }
}
