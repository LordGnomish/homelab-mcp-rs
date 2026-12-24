use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::error::McpError;
use crate::project::{field_is_secret, hide_secrets_in_text, in_a_call, REDACTED};

static AUDIT_SEQ: AtomicU64 = AtomicU64::new(1);

/// No answer waits longer than this for a disk that does not respond.
const PATIENCE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct AuditLogger {
    service: String,
    file_path: Option<PathBuf>,
}

/// One write whose `intent` line is stored. `done` or `result` stores the line after it.
/// A ticket that is dropped before that, because the call was cut off, does it by itself.
#[derive(Debug)]
pub struct AuditTicket {
    logger: AuditLogger,
    id: String,
    tool: String,
    target: String,
    action: String,
    details: Value,
    /// Outcome and error of a call that is cut off now.
    if_cut: Option<(&'static str, &'static str)>,
}

impl AuditTicket {
    /// The write has ended. `extra` is what is known now and was not known before.
    pub async fn done<T>(self, res: &Result<T, McpError>, mut extra: Value) {
        let outcome = match res {
            Ok(_) => "ok",
            Err(e) if e.is_final() => "error",
            Err(_) => "unknown",
        };
        if let Err(e) = res {
            extra["error"] = json!(e.to_string());
        }
        self.result(outcome, extra).await;
    }

    /// Store the `result` line: the details of the `intent` line with `extra` on top.
    pub async fn result(mut self, outcome: &str, extra: Value) {
        let (logger, line) = (self.logger.clone(), self.close(outcome, extra));
        let stored = tokio::task::spawn_blocking(move || logger.store_or_warn(&line));
        if tokio::time::timeout(PATIENCE, stored).await.is_err() {
            tracing::error!(service = %self.logger.service, "an audit line is still waiting, its place does not answer");
        }
    }

    fn close(&mut self, outcome: &str, extra: Value) -> String {
        self.if_cut = None;
        if let (Some(details), Value::Object(extra)) = (self.details.as_object_mut(), extra) {
            details.extend(extra);
        }
        self.line("result", outcome)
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
        if let Some((outcome, error)) = self.if_cut {
            let line = self.close(outcome, json!({ "error": error }));
            drop(self.logger.store_in_thread(line));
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

    /// Hides the same fields as an answer does, and the secrets inside of texts.
    pub fn redact_value(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    if field_is_secret(in_a_call(k), v) {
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

    /// One line with this id. Used for a decision or a result that is not a tool call.
    pub fn record(
        &self,
        id: &str,
        tool: &str,
        target: &str,
        action: &str,
        outcome: &str,
        details: &Value,
    ) {
        let line = self.format_event_with(Some(id), None, (tool, target, action, outcome), details);
        self.store_or_warn(&line);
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
            target: &hide_secrets_in_text(target),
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

    fn store_or_warn(&self, line: &str) {
        if let Err(e) = self.store(line, false) {
            tracing::error!(service = %self.service, error = %e, "an audit line is not stored");
        }
    }

    /// Stores a line on a thread of its own. The channel closes when that is done.
    fn store_in_thread(&self, line: String) -> mpsc::Receiver<()> {
        let (logger, (open, closed)) = (self.clone(), mpsc::channel());
        let store = move || {
            logger.store_or_warn(&line);
            drop(open);
        };
        if let Err(e) = std::thread::Builder::new().spawn(store) {
            tracing::error!(service = %self.service, error = %e, "an audit line is not stored");
        }
        closed
    }

    /// Says at the start if the file cannot be written. The server does not wait for its disk.
    pub fn check_file(&self) {
        let (service, Some(path)) = (self.service.clone(), self.file_path.clone()) else {
            return;
        };
        std::thread::spawn(move || {
            if let Err(e) = OpenOptions::new().create(true).append(true).open(path) {
                tracing::error!(%service, error = %e, "MCP_AUDIT_LOG_FILE cannot be written, every write will be refused");
            }
        });
    }

    /// Emit a single-line structured JSON audit log entry to stdout and optional file.
    /// Used for refused or blocked calls that never reach the upstream.
    pub fn log(&self, tool: &str, target: &str, action: &str, outcome: &str, details: &Value) {
        let line = self.format_event(tool, target, action, outcome, details);
        let _ = self.store_in_thread(line).recv_timeout(PATIENCE);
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
            if_cut: None,
        };
        // On a thread of its own: a slow disk must not stop the other calls and the time limit.
        let stored = tokio::task::spawn_blocking(move || {
            ticket
                .logger
                .store(&ticket.line("intent", "intent"), true)?;
            ticket.if_cut = Some(("error", "nothing was sent: the call was cut off before"));
            Ok(ticket)
        });
        let stored = stored.await.unwrap_or_else(|e| Err(io::Error::other(e)));
        let mut ticket = stored.map_err(|e| {
            tracing::error!(service = %self.service, tool, error = %e, "write refused, its audit line was not stored");
            McpError::Internal(format!("audit log cannot be stored, nothing was sent: {e}"))
        })?;
        // From here on the tool can send its write.
        ticket.if_cut = Some((
            "unknown",
            "the call was cut off, the change may have been made",
        ));
        Ok(ticket)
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
    fn redacts_logins_and_tokens_inside_a_text() {
        let login = "alice:example-pw";
        let media = format!("https://{login}@media.example.com/a.mp3?token=example-1&t=5");
        let hidden = "https://alice:[REDACTED]@media.example.com/a.mp3?token=[REDACTED]&t=5";
        let details = json!({ "media": media, "error": "bad request: wifi_pin=9999 for lab" });
        // The target is a text like any other.
        let line = AuditLogger::new("test-mcp").format_event("demo", &media, "set", "ok", &details);
        let line: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(line["target"], hidden);
        assert_eq!(line["details"]["media"], hidden);
        let error = "bad request: wifi_pin=[REDACTED] for lab";
        assert_eq!(line["details"]["error"], error);
    }

    fn lab_change() -> Value {
        json!({ "old": { "vlan": 1 }, "new": { "vlan": 10 } })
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
                Some(answer) => ticket.done(answer, json!({ "task": 7 })).await,
                None => drop(ticket),
            }
            let mut events = read_events(&path);
            for _ in 0..2000 {
                // The line of a cut call comes from another thread.
                if events.len() == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                events = read_events(&path);
            }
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

    /// One thread serves all calls, like in a container with half a CPU.
    #[cfg(unix)]
    #[test]
    fn a_log_that_does_not_answer_holds_up_nobody() {
        let (sender, went_on) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            runtime.unwrap().block_on(use_a_stuck_log());
            sender.send(())
        });
        let went_on = went_on.recv_timeout(Duration::from_secs(60));
        went_on.expect("something waits for the log");
    }

    /// A pipe without a reader keeps the lines waiting, like a disk that does not answer.
    #[cfg(unix)]
    async fn use_a_stuck_log() {
        let (path, pipe) = (temp_audit_path("good"), temp_audit_path("pipe"));
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let logger = AuditLogger::with_file("test-mcp", path.clone());
        let stuck = AuditLogger::with_file("test-mcp", pipe.clone());
        let mut tickets = Vec::new();
        for _ in 0..2 {
            let ticket = logger.intent("demo", "lab", "set", lab_change()).await;
            let mut ticket = ticket.unwrap();
            ticket.logger = stuck.clone();
            tickets.push(ticket);
        }

        stuck.check_file();
        drop(tickets.pop());
        stuck.log("demo", "lab", "set", "blocked", &json!({}));
        let intent = stuck.intent("demo", "lab", "set", lab_change());
        let cut = tokio::time::timeout(Duration::from_millis(100), intent).await;
        assert!(cut.is_err(), "the time limit has to come first");
        let mut answer = Box::pin(tickets.remove(0).done(&Ok(()), Value::Null));
        tokio::select! {
            biased;
            () = &mut answer => panic!("the other calls have waited for the log"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        answer.await;

        // Also open for writing, so the pipe has no end between two lines.
        let reader = OpenOptions::new().read(true).write(true).open(&pipe);
        let lines = io::BufReader::new(reader.unwrap()).lines().take(5);
        let lines = lines.map(|line| serde_json::from_str(&line.unwrap()).unwrap());
        let mut lines: Vec<Value> = lines.collect();
        lines.sort_by_key(|line| line["outcome"].to_string());
        let outcomes = lines.iter().map(|line| line["outcome"].as_str().unwrap());
        assert_eq!(
            outcomes.collect::<Vec<_>>(),
            ["blocked", "error", "intent", "ok", "unknown"]
        );
        let error = "nothing was sent: the call was cut off before";
        assert_eq!(lines[1]["details"]["error"], error);
        let _ = (std::fs::remove_file(&path), std::fs::remove_file(&pipe));
    }

    #[tokio::test]
    async fn an_old_value_that_does_not_come_is_unknown() {
        let never = old_value(std::future::pending());
        let told = tokio::time::timeout(Duration::from_secs(10), never).await;
        assert_eq!(told.unwrap(), "unknown");
    }
}
