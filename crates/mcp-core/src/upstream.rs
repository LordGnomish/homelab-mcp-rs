//! One place that sends a request, reads the answer and checks it.
//!
//! A server keeps its address, its login header and what an answer means.

use std::fmt;
use std::sync::LazyLock;

use axum::body::Bytes;
use regex::Regex;
use reqwest::header::{SET_COOKIE, TRANSFER_ENCODING};
use reqwest::{Method, RequestBuilder, Response};
use serde::de::{Deserializer, SeqAccess, Visitor};
use serde_json::{json, Value};

use crate::error::McpError;
use crate::project::hide_secrets_in_text;

/// The limits for one answer: its text, and the room that it needs as data. One answer at the limit
/// fits the 64 MB of the example containers, as long as a tool does not copy it. `json!` copies each
/// value that it gets, `Value::from_iter` does not.
const MAX_TEXT: usize = 8 * 1024 * 1024;
const MAX_DATA: usize = 48 * 1024 * 1024;
const TOO_LARGE: &str = "answered with more than fits here (8 MiB, or less in many small parts), ask for a smaller part";

/// After a write without a certain end the error says that the change may have been made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    Read,
    Write,
}

/// The kind of a call with this method. A search or a login with POST is a read all the same.
pub fn kind_for_method(method: &Method) -> CallKind {
    match *method {
        Method::GET => CallKind::Read,
        _ => CallKind::Write,
    }
}

/// What a server counts as a good answer next to JSON, after a write or for a health check. A read
/// gets `null` for it, so a tool finds nothing there and says error.
#[derive(Default)]
pub struct Good {
    /// What a write shows for an empty answer.
    pub empty: Option<Value>,
    /// The field that shows a plain text.
    pub text: Option<&'static str>,
}

/// An answer whose body is still to be read.
pub struct Answer {
    system: &'static str,
    kind: CallKind,
    response: Response,
}

/// Sends the request. `system` stands in the errors.
#[allow(clippy::disallowed_methods)]
pub async fn send(
    system: &'static str,
    req: RequestBuilder,
    kind: CallKind,
) -> Result<Answer, McpError> {
    match req.send().await {
        Ok(response) => Ok(Answer {
            system,
            kind,
            response,
        }),
        Err(e) => Err(kind.error(McpError::no_answer(system, &e))),
    }
}

/// Sends the request and reads the answer as data.
pub async fn send_json(
    system: &'static str,
    req: RequestBuilder,
    kind: CallKind,
    good: Good,
) -> Result<Value, McpError> {
    let answer = send(system, req, kind).await?;
    answer.success(short).await?.json(good).await
}

/// The page of an error in one short line without secrets.
pub fn short(page: &str) -> String {
    let words: Vec<&str> = page.split_whitespace().collect();
    let line = hide_secrets_in_text(&words.join(" "));
    line.chars().take(400).collect()
}

/// An upstream can name the address of itself or of a device in its message.
fn without_addresses(page: &str) -> String {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
        let url = r#"[a-z][a-z0-9+.-]*://[^\s"'<>\\]+"#;
        let ip = r"\b(?:\d{1,3}\.){3}\d{1,3}\b(?::\d+)?|\[[0-9a-f:.]+\]:\d+";
        Regex::new(&format!("(?i){url}|{ip}")).expect("static regex")
    });
    ADDRESS.replace_all(page, "[address]").into_owned()
}

impl CallKind {
    fn error(self, error: McpError) -> McpError {
        match self {
            CallKind::Read => error,
            CallKind::Write => error.after_write(),
        }
    }
}

impl Answer {
    pub fn status(&self) -> u16 {
        self.response.status().as_u16()
    }

    pub fn cookie(&self) -> Option<&str> {
        self.response.headers().get(SET_COOKIE)?.to_str().ok()
    }

    /// The answer, or an error that keeps the status. `reason` makes its text of the page that came
    /// with it. A web page says no more than the status.
    pub async fn success(
        mut self,
        reason: impl FnOnce(&str) -> String + Send,
    ) -> Result<Self, McpError> {
        let status = self.response.status();
        if status.is_success() {
            return Ok(self);
        }
        let mut page = Vec::new();
        let first_part = |piece: Bytes| {
            page.extend_from_slice(&piece);
            page.len() < 64 * 1024
        };
        // The status is certain, also if the page was cut off.
        let _ = self.read(first_part).await;
        let page = String::from_utf8_lossy(&page);
        let page = page.trim_start();
        let is_web_page = page.starts_with('<') && !page.starts_with("<?xml");
        let page = without_addresses(if is_web_page { "" } else { page });
        let reason = match reason(&page) {
            empty if empty.is_empty() => status.canonical_reason().unwrap_or("error").to_string(),
            reason => reason,
        };
        Err(self.error(status.as_u16(), reason))
    }

    /// The answer as data.
    pub async fn json(mut self, good: Good) -> Result<Value, McpError> {
        let body = self.body().await?;
        let text = body.trim();
        if data_size(text) > MAX_DATA {
            return Err(self.broken(TOO_LARGE));
        }
        if let Ok(data) = serde_json::from_str(text) {
            return Ok(data);
        }
        let good = match text.chars().next() {
            None => good.empty,
            // Neither a web page nor the first half of some data is a plain text.
            Some('<' | '{' | '[') => None,
            Some(_) => {
                let text: String = text.chars().take(500).collect();
                good.text.map(|field| json!({ "ok": true, field: text }))
            }
        };
        match (good, self.kind) {
            (Some(good), CallKind::Write) => Ok(good),
            (Some(_), CallKind::Read) => Ok(Value::Null),
            (None, _) => Err(self.not_data(text)),
        }
    }

    /// Hands over the entries of a list one after the other. Next to the text only what `each` keeps
    /// needs room.
    pub async fn each(mut self, each: impl FnMut(Value) + Send) -> Result<(), McpError> {
        let body = self.body().await?;
        let mut list = serde_json::Deserializer::from_str(&body);
        let read = list.deserialize_seq(Each(each)).and_then(|()| list.end());
        read.map_err(|_| self.not_data(&body))
    }

    /// The answer as a text. A text does not show that its end is missing, so the upstream has to
    /// say where it ends.
    pub async fn text(mut self) -> Result<String, McpError> {
        self.has_an_end()?;
        self.body().await
    }

    /// Hands over the lines of a text while it comes. Only what `each` keeps needs room, so the text
    /// can be larger than the limit.
    pub async fn lines(mut self, mut each: impl FnMut(&str) + Send) -> Result<(), McpError> {
        self.has_an_end()?;
        let mut rest = Vec::new();
        self.read(|piece| {
            rest.extend_from_slice(&piece);
            if let Some(end) = rest.iter().rposition(|byte| *byte == b'\n') {
                let lines = String::from_utf8_lossy(&rest[..=end]);
                lines.lines().for_each(&mut each);
                rest.drain(..=end);
            }
            rest.len() <= MAX_TEXT
        })
        .await?;
        String::from_utf8_lossy(&rest).lines().for_each(each);
        Ok(())
    }

    /// The whole body. What is no UTF-8 is replaced, so one odd letter does not cost the rest.
    pub async fn body(&mut self) -> Result<String, McpError> {
        let (mut pieces, mut length) = (Vec::new(), 0);
        self.read(|piece| {
            // A piece needs some room, however small it is.
            length += piece.len().max(64);
            pieces.push(without_its_buffer(piece));
            length <= MAX_TEXT
        })
        .await?;
        Ok(String::from_utf8(pieces.concat())
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Reads piece by piece. `fits` says whether there is room for more.
    async fn read(&mut self, mut fits: impl FnMut(Bytes) -> bool + Send) -> Result<(), McpError> {
        loop {
            let what = match self.response.chunk().await {
                Ok(Some(piece)) => match fits(piece) {
                    true => continue,
                    false => TOO_LARGE,
                },
                Ok(None) => return Ok(()),
                Err(e) if e.is_timeout() => "did not send the whole answer in time",
                Err(_) => "answered, but the answer was cut off",
            };
            return Err(self.broken(what));
        }
    }

    fn has_an_end(&self) -> Result<(), McpError> {
        let in_chunks = self.response.headers().contains_key(TRANSFER_ENCODING);
        match self.response.content_length() {
            None if !in_chunks => Err(self.broken("did not say where its answer ends")),
            _ => Ok(()),
        }
    }

    fn not_data(&self, text: &str) -> McpError {
        self.broken(match text.trim_start().chars().next() {
            None => "gave an empty answer",
            Some('<') => "answered with a web page, not with data",
            Some(_) => "gave an answer that is not the expected data",
        })
    }

    fn broken(&self, what: &str) -> McpError {
        self.error(502, format!("{} {what}", self.system))
    }

    fn error(&self, status: u16, message: String) -> McpError {
        self.kind.error(McpError::Upstream { status, message })
    }
}

/// A piece keeps the whole buffer that it came in, so a small one is copied. A large one is not:
/// that would need the room twice, and there can be many calls at once.
fn without_its_buffer(piece: Bytes) -> Bytes {
    match piece.len() {
        0..4096 => Bytes::copy_from_slice(&piece),
        _ => piece,
    }
}

/// The room that JSON needs as data, a little more than measured. Many small objects need far more
/// than their text.
fn data_size(json: &str) -> usize {
    let mut before = 0;
    let room = |byte| {
        let is_name = before == b'"';
        before = byte;
        match byte {
            b'{' => 640,
            b'[' => 110,
            b',' => 70,
            b':' if is_name => 60,
            _ => 1,
        }
    };
    json.bytes().map(room).sum()
}

struct Each<F>(F);

impl<'de, F: FnMut(Value)> Visitor<'de> for Each<F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut list: A) -> Result<(), A::Error> {
        while let Some(entry) = list.next_element()? {
            (self.0)(entry);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Asks an upstream that sends these pieces one by one. Then it closes the connection, or it
    /// waits for longer than the time limit.
    async fn ask(kind: CallKind, pieces: &[&[u8]], closes: bool) -> Result<Answer, McpError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pieces: Vec<Vec<u8>> = pieces.iter().map(|piece| piece.to_vec()).collect();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read(&mut [0; 1024]).await;
            for piece in pieces {
                let _ = socket.write_all(&piece).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if !closes {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
        let limit = Duration::from_millis(if closes { 10_000 } else { 300 });
        let req = reqwest::Client::new().get(url).timeout(limit);
        send("Lab", req, kind).await
    }

    fn with_length(status: u16, length: usize, body: impl AsRef<[u8]>) -> Vec<u8> {
        let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n\r\n");
        [head.as_bytes(), body.as_ref()].concat()
    }

    async fn whole(kind: CallKind, status: u16, body: impl AsRef<[u8]>) -> Answer {
        let reply = with_length(status, body.as_ref().len(), body);
        ask(kind, &[&reply], true).await.unwrap()
    }

    /// The text of the error. After a write it says that the change may have been made.
    fn text_of<T>(kind: CallKind, result: Result<T, McpError>) -> String {
        let error = result.err().expect("an error");
        assert!(!error.is_final());
        let text = error.to_string();
        let says_open = text.ends_with("; the change may have been made");
        assert_eq!(says_open, kind == CallKind::Write);
        text
    }

    const KINDS: [CallKind; 2] = [CallKind::Read, CallKind::Write];

    #[tokio::test]
    async fn only_data_and_what_the_server_names_is_an_answer() {
        let good = || Good {
            empty: Some(json!("done")),
            text: Some("raw"),
        };
        for (body, says, named) in [
            ("", "empty", Some(json!("done"))),
            (
                "OK\n",
                "expected data",
                Some(json!({ "ok": true, "raw": "OK" })),
            ),
            ("<p>Sign in</p>", "web page", None),
            (r#"{"a": "#, "expected data", None),
            ("[1", "expected data", None),
        ] {
            for kind in KINDS {
                let answer = whole(kind, 200, body).await.json(Good::default()).await;
                assert!(text_of(kind, answer).contains(says));
                let answer = whole(kind, 200, body).await.json(good()).await;
                assert!(match (&named, kind) {
                    (None, _) => text_of(kind, answer).contains(says),
                    (Some(named), CallKind::Write) => answer.unwrap() == *named,
                    (Some(_), CallKind::Read) => answer.unwrap().is_null(),
                });
            }
        }
        // One letter in another character set costs this letter.
        let answer = whole(CallKind::Read, 200, b" {\"a\": \"K\xfcche\"}").await;
        assert!(answer.json(good()).await.unwrap()["a"] == "K\u{fffd}che");
    }

    #[tokio::test]
    async fn an_answer_without_its_end_is_an_error() {
        let chunk: &[u8] = b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n[1,2]\r\n";
        for kind in KINDS {
            for reply in [&with_length(200, 9, "[1,2]"), chunk] {
                let cut_off = ask(kind, &[reply], true).await.unwrap().body().await;
                assert!(text_of(kind, cut_off).contains("Lab answered, but the answer was cut off"));
                let slow = ask(kind, &[reply], false).await.unwrap().body().await;
                assert!(text_of(kind, slow).contains("in time"));
            }
            let none = ask(kind, &[], true).await;
            assert!(text_of(kind, none).contains("Lab ended the connection"));
        }
        // Data shows its end by itself, a text does not.
        let reply: &[u8] = b"HTTP/1.1 200 X\r\nConnection: close\r\n\r\n[1,2]";
        let answer = || async { ask(CallKind::Read, &[reply], true).await.unwrap() };
        assert!(answer().await.json(Good::default()).await.is_ok());
        assert!(answer().await.text().await.is_err());
        assert!(answer().await.lines(|_| ()).await.is_err());
    }

    #[tokio::test]
    async fn an_error_keeps_its_status_and_says_why_in_one_short_line() {
        let long = "x".repeat(MAX_TEXT + 1);
        for (missing, page, why) in [
            (0, &b""[..], "Forbidden"),
            (0, b"locked\n", "locked"),
            (9, b"locked by", "locked by"),
            (0, b"verf\xfcgbar", "verf\u{fffd}gbar"),
            (0, b"<html>Sign in</html>", "Forbidden"),
            (0, b"<?xml version='1.0'?><m/>", "<?xml version='1.0'?><m/>"),
            (0, b"pin=example,\r\n line", "pin=[REDACTED], line"),
            (0, b"'http://box/a?b' 192.0.2.9:80", "'[address]' [address]"),
            (0, long.as_bytes(), &long[..400]),
        ] {
            let reply = with_length(403, page.len() + missing, page);
            let answer = ask(CallKind::Write, &[&reply], true).await.unwrap();
            let error = answer.success(short).await.err().unwrap();
            let is_right = error.to_string() == format!("upstream HTTP 403: {why}");
            assert!(is_right, "a page of {} bytes", page.len());
        }
        let failed = whole(CallKind::Write, 500, "").await.success(short).await;
        assert!(text_of(CallKind::Write, failed).contains("HTTP 500: Internal Server Error"));
    }

    #[tokio::test]
    async fn an_answer_has_to_fit_as_text_and_as_data() {
        let many = |part: &str, count| vec![part; count].join(",");
        let objects = format!("[{}]", many(r#"{"a":0}"#, 66_000));
        let lists = format!("[{}]", many("[]", 300_000));
        let names = format!("{{{}}}", many(r#""a":0"#, 400_000));
        let text = " ".repeat(MAX_TEXT) + "1";
        for body in [&objects, &lists, &names, &text] {
            let answer = whole(CallKind::Read, 200, body).await;
            let error = text_of(CallKind::Read, answer.json(Good::default()).await);
            assert!(error.contains("ask for a smaller part"));
        }
        let pieces = "1\r\n1\r\n".repeat(200_000) + "0\r\n\r\n";
        let reply = format!("HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n{pieces}");
        let answer = ask(CallKind::Read, &[reply.as_bytes()], true).await;
        let error = text_of(CallKind::Read, answer.unwrap().body().await);
        assert!(error.contains("ask for a smaller part"));
        // One entry after the other is never too much.
        let (mut count, answer) = (0, whole(CallKind::Read, 200, &objects).await);
        answer
            .each(|entry| count += entry["a"].is_i64() as u32)
            .await
            .unwrap();
        assert_eq!(count, 66_000);
    }

    #[test]
    fn a_small_piece_does_not_keep_its_buffer() {
        let buffer = Bytes::from(vec![0; 8192]);
        for (length, is_kept) in [(100, false), (8000, true)] {
            let piece = buffer.slice(..length);
            let after = without_its_buffer(piece.clone());
            assert!(after == piece);
            assert_eq!(after.as_ptr() == piece.as_ptr(), is_kept);
        }
    }

    #[tokio::test]
    async fn only_a_whole_list_has_entries() {
        for (body, says) in [
            ("", "empty"),
            ("<p>", "web"),
            ("{}", "data"),
            ("[1,2", "data"),
            ("[1] 2", "data"),
        ] {
            let answer = whole(CallKind::Read, 200, body).await.each(|_| ()).await;
            assert!(text_of(CallKind::Read, answer).contains(says));
        }
    }

    #[tokio::test]
    async fn lines_come_one_by_one_and_need_no_room() {
        let text = "a\r\n\n\nK\u{fc}che\nlast";
        let reply = with_length(200, text.len(), text);
        let (first, second) = reply.split_at(reply.len() - 13);
        let mut lines = Vec::new();
        let answer = ask(CallKind::Read, &[first, second], true).await.unwrap();
        let each = |line: &str| lines.push(line.to_string());
        answer.lines(each).await.unwrap();
        assert!(lines.iter().eq(text.lines()));

        let (mut count, text) = (0, "one line\n".repeat(MAX_TEXT / 8));
        let answer = whole(CallKind::Read, 200, &text).await;
        answer.lines(|_| count += 1).await.unwrap();
        assert_eq!(count, MAX_TEXT / 8);
        let endless = whole(CallKind::Read, 200, "x".repeat(MAX_TEXT + 1)).await;
        assert!(endless.lines(|_| ()).await.is_err());
    }
}
