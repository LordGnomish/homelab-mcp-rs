//! One place that sends a request, reads the answer and checks it.
//!
//! A server keeps its address, its login header and what an answer means.

use serde_json::Value;

use crate::error::McpError;
use crate::project::hide_secrets_in_text;

/// Shared limit for one upstream answer. It fits the 64 MB of the example containers.
pub const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

const ERROR_TEXT_CHARS: usize = 240;

/// What the call is for. A read, a write and a health check do not treat every answer the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    Read,
    Write,
    Health,
}

/// Status and body of one upstream answer, after the size and cut-off checks.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub ok: bool,
    pub text: String,
    /// First `Set-Cookie` header, if the upstream sent one.
    pub set_cookie: Option<String>,
}

impl Answer {
    pub fn success(&self) -> bool {
        self.ok
    }
}

/// Send the request and read the answer. A cut-off or too large body is an error.
pub async fn send(req: reqwest::RequestBuilder, kind: CallKind) -> Result<Answer, McpError> {
    let mut resp = req.send().await.map_err(|e| transport_error(e, kind))?;
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let expected = resp.content_length();
    if expected.is_some_and(|len| len > MAX_ANSWER_BYTES as u64) {
        return Err(too_large(kind, status.as_u16()));
    }

    let mut buf = Vec::new();
    loop {
        match read_chunk(&mut resp).await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > MAX_ANSWER_BYTES {
                    return Err(too_large(kind, status.as_u16()));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err(cut_off(kind, status.as_u16())),
        }
    }
    if expected.is_some_and(|len| (buf.len() as u64) < len) {
        return Err(cut_off(kind, status.as_u16()));
    }

    let text = String::from_utf8(buf).map_err(|_| wrong_format(kind, status.as_u16()))?;
    Ok(Answer {
        status: status.as_u16(),
        ok: status.is_success(),
        text,
        set_cookie,
    })
}

#[allow(clippy::disallowed_methods)]
async fn read_chunk(resp: &mut reqwest::Response) -> Result<Option<Vec<u8>>, reqwest::Error> {
    Ok(resp.chunk().await?.map(|chunk| chunk.to_vec()))
}

/// JSON of a successful answer. Empty is an error for a read. Write and health keep today's empty
/// value, which the caller passes in `empty`.
pub fn parse_json(answer: &Answer, kind: CallKind, empty: Value) -> Result<Value, McpError> {
    let trimmed = answer.text.trim();
    if trimmed.is_empty() {
        return match kind {
            CallKind::Read => Err(empty_read(answer.status)),
            CallKind::Write | CallKind::Health => Ok(empty),
        };
    }
    serde_json::from_str(trimmed).map_err(|_| wrong_format(kind, answer.status))
}

/// Text of a successful answer. Empty is an error for a read.
pub fn parse_text(answer: &Answer, kind: CallKind) -> Result<String, McpError> {
    if answer.text.trim().is_empty() && kind == CallKind::Read {
        return Err(empty_read(answer.status));
    }
    Ok(answer.text.clone())
}

/// HTTP error that keeps the status of the upstream. The text is short and holds no secret.
pub fn status_error(answer: &Answer) -> McpError {
    McpError::Upstream {
        status: answer.status,
        message: short_text(&answer.text, answer.status),
    }
}

pub fn short_text(text: &str, status: u16) -> String {
    let hidden = hide_secrets_in_text(text.trim());
    let excerpt: String = hidden
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(ERROR_TEXT_CHARS)
        .collect();
    if excerpt.is_empty() {
        reqwest::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("error")
            .to_string()
    } else {
        excerpt
    }
}

fn transport_error(e: reqwest::Error, kind: CallKind) -> McpError {
    let message = if e.is_timeout() {
        maybe_write(kind, "the upstream did not answer in time")
    } else {
        maybe_write(kind, "no complete answer from the upstream")
    };
    McpError::Upstream {
        status: if e.is_timeout() { 504 } else { 502 },
        message,
    }
}

fn cut_off(kind: CallKind, status: u16) -> McpError {
    McpError::Upstream {
        status: if status == 0 { 502 } else { status },
        message: maybe_write(kind, "the answer was cut off"),
    }
}

fn too_large(kind: CallKind, status: u16) -> McpError {
    McpError::Upstream {
        status: if status == 0 { 502 } else { status },
        message: maybe_write(kind, "the answer is larger than the limit"),
    }
}

fn wrong_format(kind: CallKind, status: u16) -> McpError {
    McpError::Upstream {
        status,
        message: maybe_write(kind, "the answer is not in the expected format"),
    }
}

fn empty_read(status: u16) -> McpError {
    McpError::Upstream {
        status,
        message: "the answer is empty".to_string(),
    }
}

fn maybe_write(kind: CallKind, message: &str) -> String {
    if kind == CallKind::Write {
        format!("{message}; the change may have been made")
    } else {
        message.to_string()
    }
}

/// Kind of a call from its HTTP method. Health checks pass [`CallKind::Health`] themselves.
pub fn kind_for_method(method: &reqwest::Method) -> CallKind {
    if method == reqwest::Method::GET || method.as_str() == "PROPFIND" {
        CallKind::Read
    } else {
        CallKind::Write
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn spawn_raw(reply: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
                let _ = tokio::io::AsyncWriteExt::write_all(&mut socket, reply).await;
            }
        });
        base
    }

    #[tokio::test]
    async fn a_cut_off_answer_is_an_error() {
        let base = spawn_raw(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{",
        )
        .await;
        let err = send(
            reqwest::Client::new().get(format!("{base}/")),
            CallKind::Read,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("cut off") || err.to_string().contains("no complete answer"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_too_large_answer_is_an_error() {
        let body = "x".repeat(MAX_ANSWER_BYTES + 1);
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            let _ = tokio::io::AsyncWriteExt::write_all(&mut socket, reply.as_bytes()).await;
        });
        let err = send(
            reqwest::Client::new().get(format!("{base}/")),
            CallKind::Read,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("larger than the limit"), "{err}");
    }

    #[test]
    fn a_read_refuses_an_empty_answer() {
        let answer = Answer {
            status: 200,
            ok: true,
            text: "  ".to_string(),
            set_cookie: None,
        };
        assert!(parse_json(&answer, CallKind::Read, Value::Null).is_err());
        assert!(parse_json(&answer, CallKind::Write, Value::Null).is_ok());
        assert!(parse_json(&answer, CallKind::Health, Value::Null).is_ok());
    }

    #[test]
    fn a_write_error_says_the_change_may_have_been_made() {
        let err = cut_off(CallKind::Write, 200);
        assert!(err.to_string().contains("may have been made"), "{err}");
        let err = cut_off(CallKind::Read, 200);
        assert!(!err.to_string().contains("may have been made"), "{err}");
    }

    #[test]
    fn error_text_hides_secrets_and_stays_short() {
        let text = format!("password=super-secret {}", "x".repeat(400));
        let short = short_text(&text, 500);
        assert!(!short.contains("super-secret"), "{short}");
        assert!(short.len() < 300, "{short}");
    }
}
