use std::sync::Arc;
use std::time::Duration;

use mail_parser::{Address, HeaderValue, MessageParser, MimeHeaders};
use mcp_core::error::McpError;
use rustls::ClientConfig;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::{ProtonConfig, TlsMode};
use crate::validate::{format_imap_quoted, strip_html_to_text};

fn upstream_err(message: impl Into<String>) -> McpError {
    McpError::Upstream {
        status: 502,
        message: message.into(),
    }
}

const MAX_LINE_BYTES: usize = 64 * 1024;
/// SEARCH responses list matching UIDs on one line. A large mailbox can exceed
/// `MAX_LINE_BYTES`; keep a higher bounded cap so listing/search stay usable
/// without accepting unbounded IMAP lines.
const MAX_SEARCH_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_LITERAL_BYTES: usize = 25 * 1024 * 1024;
const MAX_UNTAGGED_ITEMS: usize = 10_000;
const MAX_MOVE_CHUNK: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct MailboxInfo {
    pub name: String,
    pub delimiter: Option<String>,
    pub flags: Vec<String>,
    pub selectable: bool,
    pub messages: Option<u64>,
    pub unseen: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageSummary {
    pub uid: u32,
    pub uid_validity: u32,
    pub mailbox: String,
    pub subject: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub date: Option<String>,
    pub internal_date: Option<String>,
    pub size_bytes: Option<u64>,
    pub flags: Vec<String>,
    pub seen: bool,
    pub flagged: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentMeta {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullMessage {
    pub uid: u32,
    pub uid_validity: u32,
    pub mailbox: String,
    pub subject: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub reply_to: Vec<String>,
    pub date: Option<String>,
    pub internal_date: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub size_bytes: Option<u64>,
    pub flags: Vec<String>,
    pub seen: bool,
    pub flagged: bool,
    pub body_text: String,
    pub body_source: String,
    pub body_truncated: bool,
    pub attachments: Vec<AttachmentMeta>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchCriteria {
    pub from: Option<String>,
    pub subject: Option<String>,
    pub text: Option<String>,
    pub since_imap: Option<String>,
    pub before_imap: Option<String>,
    pub unseen_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DraftResult {
    pub mailbox: String,
    pub appended: bool,
    pub uid_validity: Option<u32>,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListedMessages {
    pub uid_validity: u32,
    pub messages: Vec<MessageSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MoveResult {
    pub source_mailbox: String,
    pub destination_mailbox: String,
    pub uid: u32,
    pub uid_validity: u32,
    pub moved: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MoveManyResult {
    pub source_mailbox: String,
    pub destination_mailbox: String,
    pub uid_validity: u32,
    pub requested_uids: Vec<u32>,
    pub moved_uids: Vec<u32>,
    pub unmoved_uids: Vec<u32>,
    pub moved_count: usize,
    pub moved: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlagsResult {
    pub mailbox: String,
    pub uid: u32,
    pub uid_validity: u32,
    pub flags: Vec<String>,
    pub seen: bool,
    pub flagged: bool,
}

#[derive(Debug)]
struct UntaggedItem {
    lines: Vec<String>,
    literals: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct CommandResponse {
    untagged: Vec<UntaggedItem>,
    status_line: String,
}

/// Pure-Rust async IMAP4rev1 session over pinned `rustls` TLS.
pub struct ImapSession {
    reader: BufReader<TlsStream<TcpStream>>,
    timeout: Duration,
    tag_counter: u32,
}

/// Read a single CRLF-terminated line directly from a raw TCP stream (unbuffered) so STARTTLS
/// upgrade never loses bytes buffered ahead of the TLS ClientHello.
async fn read_raw_line(stream: &mut TcpStream, timeout: Duration) -> Result<String, McpError> {
    tokio::time::timeout(timeout, async {
        let mut buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.map_err(|e| {
                upstream_err(format!("IMAP connection read failed during handshake: {e}"))
            })?;
            if n == 0 {
                return Err(upstream_err(
                    "IMAP server closed connection during handshake".to_string(),
                ));
            }
            buf.push(byte[0]);
            if buf.len() > MAX_LINE_BYTES {
                return Err(upstream_err(
                    "IMAP handshake line exceeded maximum allowed size".to_string(),
                ));
            }
            if byte[0] == b'\n' {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_string())
    })
    .await
    .map_err(|_| upstream_err("Timed out waiting for IMAP server handshake".to_string()))?
}

fn line_limit_for_prefix(buf: &[u8]) -> usize {
    if buf.starts_with(b"* SEARCH") {
        MAX_SEARCH_LINE_BYTES
    } else {
        MAX_LINE_BYTES
    }
}

async fn read_buffered_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    timeout: Duration,
) -> Result<String, McpError> {
    tokio::time::timeout(timeout, async {
        let mut buf = Vec::with_capacity(256);
        loop {
            let available = reader
                .fill_buf()
                .await
                .map_err(|e| upstream_err(format!("IMAP read error: {e}")))?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Err(upstream_err(
                        "IMAP server closed connection unexpectedly".to_string(),
                    ));
                }
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&available[..=pos]);
                reader.consume(pos + 1);
                break;
            }
            buf.extend_from_slice(available);
            let consumed = available.len();
            reader.consume(consumed);
            if buf.len() > line_limit_for_prefix(&buf) {
                return Err(upstream_err(
                    "IMAP response line exceeded maximum allowed size".to_string(),
                ));
            }
        }
        if buf.len() > line_limit_for_prefix(&buf) {
            return Err(upstream_err(
                "IMAP response line exceeded maximum allowed size".to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_string())
    })
    .await
    .map_err(|_| upstream_err("Timed out reading IMAP response".to_string()))?
}

/// Newest-first IMAP sequence window for a mailbox with `exists` messages.
///
/// `offset` skips that many of the newest messages. Returns `None` when the
/// mailbox is empty or `offset` is past the last message.
pub fn newest_sequence_range(exists: u32, limit: usize, offset: usize) -> Option<(u32, u32)> {
    if exists == 0 || limit == 0 {
        return None;
    }
    let offset_u32 = u32::try_from(offset).unwrap_or(u32::MAX);
    if offset_u32 >= exists {
        return None;
    }
    let end = exists - offset_u32;
    let limit_u32 = u32::try_from(limit).unwrap_or(u32::MAX);
    let start = end.saturating_sub(limit_u32.saturating_sub(1)).max(1);
    Some((start, end))
}

/// Format a UID set for IMAP commands, compressing consecutive runs as ranges.
pub fn format_uid_set(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut parts = Vec::new();
    let mut range_start = sorted[0];
    let mut prev = sorted[0];
    for &uid in &sorted[1..] {
        if uid == prev.saturating_add(1) {
            prev = uid;
            continue;
        }
        parts.push(format_uid_range(range_start, prev));
        range_start = uid;
        prev = uid;
    }
    parts.push(format_uid_range(range_start, prev));
    parts.join(",")
}

fn format_uid_range(start: u32, end: u32) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}:{end}")
    }
}

/// Split UIDs into IMAP command chunks of at most `chunk_size`.
pub fn chunk_uids(uids: &[u32], chunk_size: usize) -> Vec<Vec<u32>> {
    if uids.is_empty() || chunk_size == 0 {
        return Vec::new();
    }
    uids.chunks(chunk_size).map(|c| c.to_vec()).collect()
}

pub fn parse_exists_count(lines: &[String]) -> Option<u32> {
    for line in lines {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("* ") else {
            continue;
        };
        let Some(num) = rest.strip_suffix(" EXISTS") else {
            continue;
        };
        if let Ok(n) = num.parse::<u32>() {
            return Some(n);
        }
    }
    None
}

fn parse_trailing_literal_len(line: &str) -> Option<usize> {
    if !line.ends_with('}') {
        return None;
    }
    let open = line.rfind('{')?;
    let digits = &line[open + 1..line.len() - 1];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

impl ImapSession {
    /// Connect to Proton Mail Bridge over TCP, enforce TLS (STARTTLS or Implicit TLS) with
    /// pinned certificate verification, and authenticate with `LOGIN`.
    pub async fn connect_and_login(
        config: &ProtonConfig,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self, McpError> {
        let addr = config.imap_addr();
        let timeout = config.timeout;

        let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| upstream_err(format!("Timed out connecting to IMAP at {addr}")))?
            .map_err(|e| upstream_err(format!("Failed to connect to IMAP at {addr}: {e}")))?;

        let server_name = config.tls_server_name()?;
        let connector = TlsConnector::from(tls_config);

        let tls_stream = match config.tls_mode {
            TlsMode::ImplicitTls => {
                let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| upstream_err("TLS handshake timed out".to_string()))?
                    .map_err(|e| upstream_err(format!("TLS handshake failed: {e}")))?;
                let mut reader = BufReader::new(tls);
                let greeting = read_buffered_line(&mut reader, timeout).await?;
                if !greeting.starts_with("* OK") && !greeting.starts_with("* PREAUTH") {
                    return Err(upstream_err(format!(
                        "Unexpected IMAP greeting: {greeting}"
                    )));
                }
                tls = reader.into_inner();
                tls
            }
            TlsMode::StartTls => {
                let greeting = read_raw_line(&mut tcp, timeout).await?;
                if !greeting.starts_with("* OK") {
                    return Err(upstream_err(format!(
                        "Unexpected IMAP greeting before STARTTLS: {greeting}"
                    )));
                }

                tokio::time::timeout(timeout, tcp.write_all(b"A0000 STARTTLS\r\n"))
                    .await
                    .map_err(|_| upstream_err("STARTTLS write timed out".to_string()))?
                    .map_err(|e| upstream_err(format!("STARTTLS write failed: {e}")))?;

                loop {
                    let line = read_raw_line(&mut tcp, timeout).await?;
                    if line.starts_with("A0000 OK") {
                        break;
                    }
                    if line.starts_with("A0000 ") {
                        return Err(upstream_err(format!(
                            "IMAP server rejected STARTTLS: {line}"
                        )));
                    }
                }

                tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| upstream_err("STARTTLS TLS handshake timed out".to_string()))?
                    .map_err(|e| upstream_err(format!("STARTTLS TLS handshake failed: {e}")))?
            }
        };

        let mut session = Self {
            reader: BufReader::new(tls_stream),
            timeout,
            tag_counter: 0,
        };

        session.login(&config.username, &config.password).await?;
        Ok(session)
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter += 1;
        format!("A{:04}", self.tag_counter)
    }

    async fn write_all_timeout(&mut self, bytes: &[u8]) -> Result<(), McpError> {
        let timeout = self.timeout;
        let inner = self.reader.get_mut();
        tokio::time::timeout(timeout, async {
            inner.write_all(bytes).await?;
            inner.flush().await
        })
        .await
        .map_err(|_| upstream_err("Timed out writing to IMAP server".to_string()))?
        .map_err(|e| upstream_err(format!("IMAP write failed: {e}")))
    }

    async fn read_exact_timeout(&mut self, len: usize) -> Result<Vec<u8>, McpError> {
        if len > MAX_LITERAL_BYTES {
            return Err(upstream_err(format!(
                "IMAP literal of {len} bytes exceeds safety cap ({MAX_LITERAL_BYTES} bytes)"
            )));
        }
        let timeout = self.timeout;
        let mut buf = vec![0u8; len];
        tokio::time::timeout(timeout, self.reader.read_exact(&mut buf))
            .await
            .map_err(|_| upstream_err("Timed out reading IMAP literal".to_string()))?
            .map_err(|e| upstream_err(format!("IMAP literal read failed: {e}")))?;
        Ok(buf)
    }

    async fn read_tagged_response(&mut self, tag: &str) -> Result<CommandResponse, McpError> {
        let ok_prefix = format!("{tag} OK");
        let no_prefix = format!("{tag} NO");
        let bad_prefix = format!("{tag} BAD");
        let mut untagged = Vec::new();

        loop {
            let line = read_buffered_line(&mut self.reader, self.timeout).await?;

            if line.starts_with(&ok_prefix) {
                return Ok(CommandResponse {
                    untagged,
                    status_line: line,
                });
            }
            if line.starts_with(&no_prefix) || line.starts_with(&bad_prefix) {
                return Err(upstream_err(format!("IMAP command failed: {line}")));
            }

            if line.starts_with('*') {
                if untagged.len() >= MAX_UNTAGGED_ITEMS {
                    return Err(upstream_err(
                        "IMAP response exceeded maximum untagged item cap".to_string(),
                    ));
                }
                let mut item = UntaggedItem {
                    lines: vec![line],
                    literals: Vec::new(),
                };
                while let Some(lit_len) =
                    parse_trailing_literal_len(item.lines.last().map(String::as_str).unwrap_or(""))
                {
                    let data = self.read_exact_timeout(lit_len).await?;
                    item.literals.push(data);
                    let cont = read_buffered_line(&mut self.reader, self.timeout).await?;
                    item.lines.push(cont);
                }
                untagged.push(item);
            }
        }
    }

    async fn command(&mut self, cmd: &str) -> Result<CommandResponse, McpError> {
        let tag = self.next_tag();
        let wire = format!("{tag} {cmd}\r\n");
        self.write_all_timeout(wire.as_bytes()).await?;
        self.read_tagged_response(&tag).await
    }

    /// Execute a command that includes one or more synchronous IMAP literals (`{N}\r\n<bytes>`).
    /// `segments` has N+1 string pieces interleaved with N literal payloads.
    async fn command_with_literals(
        &mut self,
        segments: &[String],
        literals: &[&[u8]],
    ) -> Result<CommandResponse, McpError> {
        debug_assert_eq!(segments.len(), literals.len() + 1);
        let tag = self.next_tag();

        let first = format!("{tag} {}{{{}}}\r\n", segments[0], literals[0].len());
        self.write_all_timeout(first.as_bytes()).await?;

        for i in 0..literals.len() {
            // Wait for server continuation `+ ...`
            loop {
                let line = read_buffered_line(&mut self.reader, self.timeout).await?;
                if line.starts_with('+') {
                    break;
                }
                if line.starts_with(&format!("{tag} ")) {
                    return Err(upstream_err(format!(
                        "IMAP server rejected literal continuation: {line}"
                    )));
                }
            }
            self.write_all_timeout(literals[i]).await?;
            if i + 1 < literals.len() {
                let next_seg = format!("{}{{{}}}\r\n", segments[i + 1], literals[i + 1].len());
                self.write_all_timeout(next_seg.as_bytes()).await?;
            } else {
                let tail = format!("{}\r\n", segments[i + 1]);
                self.write_all_timeout(tail.as_bytes()).await?;
            }
        }

        self.read_tagged_response(&tag).await
    }

    async fn login(&mut self, username: &str, password: &str) -> Result<(), McpError> {
        if username.is_ascii() && password.is_ascii() {
            let u = format_imap_quoted(username)?;
            let p = format_imap_quoted(password)?;
            // Never include credentials in any error message.
            let tag = self.next_tag();
            let wire = format!("{tag} LOGIN {u} {p}\r\n");
            self.write_all_timeout(wire.as_bytes()).await?;
            self.read_tagged_response(&tag).await.map_err(|_| {
                upstream_err("IMAP LOGIN failed (check Bridge credentials)".to_string())
            })?;
            Ok(())
        } else {
            self.command_with_literals(
                &["LOGIN ".to_string(), " ".to_string(), String::new()],
                &[username.as_bytes(), password.as_bytes()],
            )
            .await
            .map_err(|_| {
                upstream_err("IMAP LOGIN failed (check Bridge credentials)".to_string())
            })?;
            Ok(())
        }
    }

    pub async fn noop(&mut self) -> Result<(), McpError> {
        self.command("NOOP").await?;
        Ok(())
    }

    pub async fn logout(mut self) {
        let _ = self.command("LOGOUT").await;
    }

    fn encode_mailbox_arg(mailbox: &str) -> Result<String, McpError> {
        if mailbox.is_ascii() {
            format_imap_quoted(mailbox)
        } else {
            Err(McpError::Validation(
                "Non-ASCII mailbox names should be passed via literal".to_string(),
            ))
        }
    }

    async fn mailbox_command(
        &mut self,
        verb: &str,
        mailbox: &str,
    ) -> Result<CommandResponse, McpError> {
        if let Ok(quoted) = Self::encode_mailbox_arg(mailbox) {
            self.command(&format!("{verb} {quoted}")).await
        } else {
            self.command_with_literals(&[format!("{verb} "), String::new()], &[mailbox.as_bytes()])
                .await
        }
    }

    pub async fn list_mailboxes(&mut self) -> Result<Vec<MailboxInfo>, McpError> {
        let resp = self.command(r#"LIST "" "*""#).await?;
        let mut mailboxes = Vec::new();
        for item in &resp.untagged {
            if let Some(mb) = parse_list_item(item) {
                mailboxes.push(mb);
            }
        }

        for mb in &mut mailboxes {
            if !mb.selectable {
                continue;
            }
            let status_resp = if let Ok(quoted) = Self::encode_mailbox_arg(&mb.name) {
                self.command(&format!("STATUS {quoted} (MESSAGES UNSEEN)"))
                    .await
            } else {
                self.command_with_literals(
                    &["STATUS ".to_string(), " (MESSAGES UNSEEN)".to_string()],
                    &[mb.name.as_bytes()],
                )
                .await
            };
            if let Ok(sr) = status_resp {
                for item in &sr.untagged {
                    if let Some((messages, unseen)) = parse_status_counts(&item.lines.join(" ")) {
                        mb.messages = Some(messages);
                        mb.unseen = Some(unseen);
                        break;
                    }
                }
            }
        }

        Ok(mailboxes)
    }

    pub async fn mailbox_exists(&mut self, mailbox: &str) -> Result<bool, McpError> {
        let resp = if let Ok(quoted) = Self::encode_mailbox_arg(mailbox) {
            self.command(&format!(r#"LIST "" {quoted}"#)).await?
        } else {
            self.command_with_literals(
                &[r#"LIST "" "#.to_string(), String::new()],
                &[mailbox.as_bytes()],
            )
            .await?
        };
        Ok(resp
            .untagged
            .iter()
            .filter_map(parse_list_item)
            .any(|m| m.name == mailbox && m.selectable))
    }

    pub async fn list_messages(
        &mut self,
        mailbox: &str,
        limit: usize,
        unseen_only: bool,
        offset: usize,
    ) -> Result<ListedMessages, McpError> {
        let examine = self.mailbox_command("EXAMINE", mailbox).await?;
        let exists = parse_exists_from_response(&examine).ok_or_else(|| {
            upstream_err("IMAP EXAMINE did not report a mailbox EXISTS count".to_string())
        })?;
        let uid_validity = require_uid_validity(&examine)?;

        if unseen_only {
            let search_resp = self.command("UID SEARCH UNSEEN").await?;
            let mut uids = parse_search_uids(&search_resp);
            if uids.is_empty() {
                return Ok(ListedMessages {
                    uid_validity,
                    messages: Vec::new(),
                });
            }
            uids.sort_unstable_by(|a, b| b.cmp(a));
            if offset >= uids.len() {
                return Ok(ListedMessages {
                    uid_validity,
                    messages: Vec::new(),
                });
            }
            let uids: Vec<u32> = uids.into_iter().skip(offset).take(limit).collect();
            let messages = self.fetch_summaries(mailbox, uid_validity, &uids).await?;
            return Ok(ListedMessages {
                uid_validity,
                messages,
            });
        }

        let Some((start, end)) = newest_sequence_range(exists, limit, offset) else {
            return Ok(ListedMessages {
                uid_validity,
                messages: Vec::new(),
            });
        };
        let messages = self
            .fetch_summaries_by_sequence(mailbox, uid_validity, start, end)
            .await?;
        Ok(ListedMessages {
            uid_validity,
            messages,
        })
    }

    pub async fn search_messages(
        &mut self,
        mailbox: &str,
        criteria: &SearchCriteria,
        limit: usize,
    ) -> Result<ListedMessages, McpError> {
        let examine = self.mailbox_command("EXAMINE", mailbox).await?;
        let uid_validity = require_uid_validity(&examine)?;

        let needs_utf8_literal = [
            criteria.from.as_deref(),
            criteria.subject.as_deref(),
            criteria.text.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| !s.is_ascii());

        let search_resp = if needs_utf8_literal {
            let mut segments = vec!["UID SEARCH CHARSET UTF-8".to_string()];
            let mut literals: Vec<&[u8]> = Vec::new();

            if criteria.unseen_only {
                segments[0].push_str(" UNSEEN");
            }
            if let Some(ref since) = criteria.since_imap {
                segments[0].push_str(&format!(" SINCE {since}"));
            }
            if let Some(ref before) = criteria.before_imap {
                segments[0].push_str(&format!(" BEFORE {before}"));
            }
            for (kw, val) in [
                ("FROM", criteria.from.as_deref()),
                ("SUBJECT", criteria.subject.as_deref()),
                ("TEXT", criteria.text.as_deref()),
            ] {
                if let Some(v) = val {
                    if let Some(last) = segments.last_mut() {
                        last.push_str(&format!(" {kw} "));
                    }
                    literals.push(v.as_bytes());
                    segments.push(String::new());
                }
            }
            if literals.is_empty() {
                self.command(&segments[0]).await?
            } else {
                self.command_with_literals(&segments, &literals).await?
            }
        } else {
            let mut parts = vec!["UID SEARCH".to_string()];
            if criteria.unseen_only {
                parts.push("UNSEEN".to_string());
            }
            if let Some(ref since) = criteria.since_imap {
                parts.push(format!("SINCE {since}"));
            }
            if let Some(ref before) = criteria.before_imap {
                parts.push(format!("BEFORE {before}"));
            }
            if let Some(ref from) = criteria.from {
                parts.push(format!("FROM {}", format_imap_quoted(from)?));
            }
            if let Some(ref subject) = criteria.subject {
                parts.push(format!("SUBJECT {}", format_imap_quoted(subject)?));
            }
            if let Some(ref text) = criteria.text {
                parts.push(format!("TEXT {}", format_imap_quoted(text)?));
            }
            if parts.len() == 1 {
                parts.push("ALL".to_string());
            }
            self.command(&parts.join(" ")).await?
        };

        let mut uids = parse_search_uids(&search_resp);
        if uids.is_empty() {
            return Ok(ListedMessages {
                uid_validity,
                messages: Vec::new(),
            });
        }
        uids.sort_unstable_by(|a, b| b.cmp(a));
        uids.truncate(limit);
        let messages = self.fetch_summaries(mailbox, uid_validity, &uids).await?;
        Ok(ListedMessages {
            uid_validity,
            messages,
        })
    }

    async fn fetch_summaries(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageSummary>, McpError> {
        let uid_set = uids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let cmd = format!(
            "UID FETCH {uid_set} (UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
        );
        let resp = self.command(&cmd).await?;
        let mut summaries = Vec::new();
        for item in &resp.untagged {
            if let Some(s) = parse_fetch_summary(mailbox, uid_validity, item) {
                summaries.push(s);
            }
        }
        // Sort newest UID first to match requested order.
        summaries.sort_unstable_by_key(|a| std::cmp::Reverse(a.uid));
        Ok(summaries)
    }

    async fn fetch_summaries_by_sequence(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        start: u32,
        end: u32,
    ) -> Result<Vec<MessageSummary>, McpError> {
        let cmd = format!(
            "FETCH {start}:{end} (UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
        );
        let resp = self.command(&cmd).await?;
        let mut summaries = Vec::new();
        for item in &resp.untagged {
            if let Some(s) = parse_fetch_summary(mailbox, uid_validity, item) {
                summaries.push(s);
            }
        }
        summaries.sort_unstable_by_key(|a| std::cmp::Reverse(a.uid));
        Ok(summaries)
    }

    pub async fn get_message(
        &mut self,
        mailbox: &str,
        uid: u32,
        max_body_bytes: usize,
    ) -> Result<FullMessage, McpError> {
        let examine = self.mailbox_command("EXAMINE", mailbox).await?;
        let uid_validity = require_uid_validity(&examine)?;
        let cmd = format!("UID FETCH {uid} (UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])");
        let resp = self.command(&cmd).await?;
        for item in &resp.untagged {
            if let Some(msg) = parse_fetch_full(mailbox, uid, uid_validity, item, max_body_bytes) {
                return Ok(msg);
            }
        }
        Err(McpError::Validation(format!(
            "Message UID {uid} not found in mailbox '{mailbox}'"
        )))
    }

    pub async fn append_draft(
        &mut self,
        drafts_mailbox: &str,
        rfc5322_bytes: &[u8],
    ) -> Result<DraftResult, McpError> {
        let resp = if let Ok(quoted) = Self::encode_mailbox_arg(drafts_mailbox) {
            self.command_with_literals(
                &[format!("APPEND {quoted} (\\Draft \\Seen) "), String::new()],
                &[rfc5322_bytes],
            )
            .await?
        } else {
            self.command_with_literals(
                &[
                    "APPEND ".to_string(),
                    " (\\Draft \\Seen) ".to_string(),
                    String::new(),
                ],
                &[drafts_mailbox.as_bytes(), rfc5322_bytes],
            )
            .await?
        };

        let (uid_validity, uid) = parse_appenduid(&resp.status_line);
        Ok(DraftResult {
            mailbox: drafts_mailbox.to_string(),
            appended: true,
            uid_validity,
            uid,
        })
    }

    pub async fn move_message(
        &mut self,
        source_mailbox: &str,
        uid: u32,
        uid_validity: u32,
        destination_mailbox: &str,
    ) -> Result<MoveResult, McpError> {
        if source_mailbox == destination_mailbox {
            return Err(McpError::Validation(
                "destination_mailbox must differ from source_mailbox".to_string(),
            ));
        }
        if !self.mailbox_exists(destination_mailbox).await? {
            return Err(McpError::Validation(format!(
                "Destination mailbox '{destination_mailbox}' does not exist"
            )));
        }

        let selected = self.mailbox_command("SELECT", source_mailbox).await?;
        require_matching_uid_validity(&selected, uid_validity)?;
        let exists = self.command(&format!("UID FETCH {uid} (UID)")).await?;
        let found = exists
            .untagged
            .iter()
            .any(|item| parse_fetch_uid(&item.lines.join(" ")) == Some(uid));
        if !found {
            return Err(McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{source_mailbox}'"
            )));
        }

        // RFC 6851 atomic UID MOVE — never issues permanent EXPUNGE.
        if let Ok(dest_quoted) = Self::encode_mailbox_arg(destination_mailbox) {
            self.command(&format!("UID MOVE {uid} {dest_quoted}"))
                .await?;
        } else {
            self.command_with_literals(
                &[format!("UID MOVE {uid} "), String::new()],
                &[destination_mailbox.as_bytes()],
            )
            .await?;
        }

        Ok(MoveResult {
            source_mailbox: source_mailbox.to_string(),
            destination_mailbox: destination_mailbox.to_string(),
            uid,
            uid_validity,
            moved: true,
        })
    }

    pub async fn move_messages(
        &mut self,
        source_mailbox: &str,
        uids: &[u32],
        uid_validity: u32,
        destination_mailbox: &str,
    ) -> Result<MoveManyResult, McpError> {
        if source_mailbox == destination_mailbox {
            return Err(McpError::Validation(
                "destination_mailbox must differ from source_mailbox".to_string(),
            ));
        }
        if uids.is_empty() {
            return Err(McpError::Validation(
                "uids must contain at least one UID".to_string(),
            ));
        }
        if uids.len() > MAX_MOVE_CHUNK {
            return Err(McpError::Validation(format!(
                "uids cannot exceed {MAX_MOVE_CHUNK} messages per call"
            )));
        }
        if !self.mailbox_exists(destination_mailbox).await? {
            return Err(McpError::Validation(format!(
                "Destination mailbox '{destination_mailbox}' does not exist"
            )));
        }

        let selected = self.mailbox_command("SELECT", source_mailbox).await?;
        require_matching_uid_validity(&selected, uid_validity)?;
        let uid_set = format_uid_set(uids);
        let exists = self.command(&format!("UID FETCH {uid_set} (UID)")).await?;
        let mut found: Vec<u32> = exists
            .untagged
            .iter()
            .filter_map(|item| parse_fetch_uid(&item.lines.join(" ")))
            .collect();
        found.sort_unstable();
        found.dedup();
        let mut wanted = uids.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        if found != wanted {
            return Err(McpError::Validation(format!(
                "One or more UIDs were not found in mailbox '{source_mailbox}'"
            )));
        }

        for chunk in chunk_uids(&wanted, MAX_MOVE_CHUNK) {
            let chunk_set = format_uid_set(&chunk);
            if let Ok(dest_quoted) = Self::encode_mailbox_arg(destination_mailbox) {
                self.command(&format!("UID MOVE {chunk_set} {dest_quoted}"))
                    .await?;
            } else {
                self.command_with_literals(
                    &[format!("UID MOVE {chunk_set} "), String::new()],
                    &[destination_mailbox.as_bytes()],
                )
                .await?;
            }
        }

        let after = self.command(&format!("UID FETCH {uid_set} (UID)")).await?;
        let mut unmoved_uids: Vec<u32> = after
            .untagged
            .iter()
            .filter_map(|item| parse_fetch_uid(&item.lines.join(" ")))
            .collect();
        unmoved_uids.sort_unstable();
        unmoved_uids.dedup();
        let moved_uids: Vec<u32> = wanted
            .iter()
            .copied()
            .filter(|uid| !unmoved_uids.contains(uid))
            .collect();

        Ok(MoveManyResult {
            source_mailbox: source_mailbox.to_string(),
            destination_mailbox: destination_mailbox.to_string(),
            uid_validity,
            requested_uids: wanted,
            moved_count: moved_uids.len(),
            moved: unmoved_uids.is_empty(),
            moved_uids,
            unmoved_uids,
        })
    }

    pub async fn set_flags(
        &mut self,
        mailbox: &str,
        uid: u32,
        uid_validity: u32,
        seen: Option<bool>,
        flagged: Option<bool>,
    ) -> Result<FlagsResult, McpError> {
        if seen.is_none() && flagged.is_none() {
            return Err(McpError::Validation(
                "At least one of 'seen' or 'flagged' must be specified".to_string(),
            ));
        }

        let selected = self.mailbox_command("SELECT", mailbox).await?;
        require_matching_uid_validity(&selected, uid_validity)?;
        let exists = self.command(&format!("UID FETCH {uid} (UID)")).await?;
        let found = exists
            .untagged
            .iter()
            .any(|item| parse_fetch_uid(&item.lines.join(" ")) == Some(uid));
        if !found {
            return Err(McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{mailbox}'"
            )));
        }

        if let Some(s) = seen {
            let op = if s { "+FLAGS.SILENT" } else { "-FLAGS.SILENT" };
            self.command(&format!("UID STORE {uid} {op} (\\Seen)"))
                .await?;
        }
        if let Some(f) = flagged {
            let op = if f { "+FLAGS.SILENT" } else { "-FLAGS.SILENT" };
            self.command(&format!("UID STORE {uid} {op} (\\Flagged)"))
                .await?;
        }

        let after = self
            .command(&format!("UID FETCH {uid} (UID FLAGS)"))
            .await?;
        let flags = after
            .untagged
            .iter()
            .find_map(|item| parse_fetch_flags(&item.lines.join(" ")))
            .unwrap_or_default();
        let is_seen = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"));
        let is_flagged = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Flagged"));

        Ok(FlagsResult {
            mailbox: mailbox.to_string(),
            uid,
            uid_validity,
            flags,
            seen: is_seen,
            flagged: is_flagged,
        })
    }
}

fn parse_list_item(item: &UntaggedItem) -> Option<MailboxInfo> {
    let first = item.lines.first()?.as_str();
    let rest = first.strip_prefix("* LIST ")?;
    let open_paren = rest.find('(')?;
    let close_paren = rest[open_paren..].find(')')? + open_paren;
    let flags_str = &rest[open_paren + 1..close_paren];
    let flags: Vec<String> = flags_str
        .split_whitespace()
        .map(ToString::to_string)
        .collect();
    let selectable = !flags.iter().any(|f| f.eq_ignore_ascii_case("\\Noselect"));

    let after_flags = rest[close_paren + 1..].trim_start();
    let (delimiter, after_delim) = if let Some(stripped) = after_flags.strip_prefix("NIL") {
        (None, stripped.trim_start())
    } else {
        let stripped = after_flags.strip_prefix('"')?;
        let end = stripped.find('"')?;
        (
            Some(stripped[..end].to_string()),
            stripped[end + 1..].trim_start(),
        )
    };

    let name = if after_delim.starts_with('{') && !item.literals.is_empty() {
        String::from_utf8_lossy(&item.literals[0]).to_string()
    } else if after_delim.starts_with('"') {
        unescape_imap_quoted(after_delim)?
    } else {
        after_delim.trim().to_string()
    };

    if name.is_empty() {
        return None;
    }

    Some(MailboxInfo {
        name,
        delimiter,
        flags,
        selectable,
        messages: None,
        unseen: None,
    })
}

fn unescape_imap_quoted(raw: &str) -> Option<String> {
    let mut chars = raw.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_status_counts(line: &str) -> Option<(u64, u64)> {
    if !line.starts_with("* STATUS ") {
        return None;
    }
    let open = line.rfind('(')?;
    let close = line.rfind(')')?;
    if close <= open {
        return None;
    }
    let tokens: Vec<&str> = line[open + 1..close].split_whitespace().collect();
    let mut messages = None;
    let mut unseen = None;
    let mut i = 0;
    while i + 1 < tokens.len() {
        if tokens[i].eq_ignore_ascii_case("MESSAGES") {
            messages = tokens[i + 1].parse().ok();
        } else if tokens[i].eq_ignore_ascii_case("UNSEEN") {
            unseen = tokens[i + 1].parse().ok();
        }
        i += 2;
    }
    Some((messages?, unseen?))
}

fn parse_exists_from_response(resp: &CommandResponse) -> Option<u32> {
    let mut lines = Vec::new();
    for item in &resp.untagged {
        lines.extend(item.lines.iter().cloned());
    }
    parse_exists_count(&lines)
}

pub fn parse_uid_validity(lines: &[String]) -> Option<u32> {
    for line in lines {
        let upper = line.to_ascii_uppercase();
        let Some(idx) = upper.find("UIDVALIDITY ") else {
            continue;
        };
        let digits: String = line[idx + 12..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(n) = digits.parse::<u32>() {
            if n > 0 {
                return Some(n);
            }
        }
    }
    None
}

fn parse_uid_validity_from_response(resp: &CommandResponse) -> Option<u32> {
    let mut lines = Vec::new();
    for item in &resp.untagged {
        lines.extend(item.lines.iter().cloned());
    }
    lines.push(resp.status_line.clone());
    parse_uid_validity(&lines)
}

fn require_uid_validity(resp: &CommandResponse) -> Result<u32, McpError> {
    parse_uid_validity_from_response(resp).ok_or_else(|| {
        upstream_err("IMAP mailbox selection did not report UIDVALIDITY".to_string())
    })
}

fn require_matching_uid_validity(resp: &CommandResponse, expected: u32) -> Result<u32, McpError> {
    let actual = require_uid_validity(resp)?;
    if actual != expected {
        return Err(McpError::Validation(
            "uid_validity does not match the selected mailbox".to_string(),
        ));
    }
    Ok(actual)
}

fn parse_search_uids(resp: &CommandResponse) -> Vec<u32> {
    let mut uids = Vec::new();
    for item in &resp.untagged {
        for line in &item.lines {
            if let Some(rest) = line.strip_prefix("* SEARCH") {
                for tok in rest.split_whitespace() {
                    if let Ok(uid) = tok.parse::<u32>() {
                        if uid > 0 && !uids.contains(&uid) {
                            uids.push(uid);
                        }
                    }
                }
            }
        }
    }
    uids
}

fn parse_fetch_uid(meta: &str) -> Option<u32> {
    let upper = meta.to_ascii_uppercase();
    let idx = upper.find("UID ")?;
    meta[idx + 4..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse::<u32>()
        .ok()
}

fn parse_fetch_size(meta: &str) -> Option<u64> {
    let upper = meta.to_ascii_uppercase();
    let idx = upper.find("RFC822.SIZE ")?;
    meta[idx + 12..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse::<u64>()
        .ok()
}

fn parse_fetch_internal_date(meta: &str) -> Option<String> {
    let upper = meta.to_ascii_uppercase();
    let idx = upper.find(r#"INTERNALDATE ""#)?;
    let rest = &meta[idx + 14..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn parse_fetch_flags(meta: &str) -> Option<Vec<String>> {
    let upper = meta.to_ascii_uppercase();
    let idx = upper.find("FLAGS (")?;
    let rest = &meta[idx + 7..];
    let end = rest.find(')')?;
    let flags = rest[..end]
        .split_whitespace()
        .map(ToString::to_string)
        .collect();
    Some(flags)
}

fn parse_appenduid(status_line: &str) -> (Option<u32>, Option<u32>) {
    let upper = status_line.to_ascii_uppercase();
    if let Some(idx) = upper.find("APPENDUID ") {
        let rest = &status_line[idx + 10..];
        let trimmed = rest.split(']').next().unwrap_or(rest);
        let mut parts = trimmed.split_whitespace();
        let validity = parts.next().and_then(|s| s.parse::<u32>().ok());
        let uid = parts.next().and_then(|s| s.parse::<u32>().ok());
        return (validity, uid);
    }
    (None, None)
}

fn format_addresses(addr: Option<&Address<'_>>) -> Vec<String> {
    let Some(a) = addr else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in a.iter() {
        match (item.name(), item.address()) {
            (Some(name), Some(email)) if !name.trim().is_empty() => {
                out.push(format!("{} <{}>", name.trim(), email.trim()));
            }
            (_, Some(email)) => out.push(email.trim().to_string()),
            (Some(name), None) => out.push(name.trim().to_string()),
            (None, None) => {}
        }
    }
    out
}

fn parse_fetch_summary(
    mailbox: &str,
    uid_validity: u32,
    item: &UntaggedItem,
) -> Option<MessageSummary> {
    let meta = item.lines.join(" ");
    if !meta.to_ascii_uppercase().contains(" FETCH ") {
        return None;
    }
    let uid = parse_fetch_uid(&meta)?;
    let flags = parse_fetch_flags(&meta).unwrap_or_default();
    let seen = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"));
    let flagged = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Flagged"));
    let internal_date = parse_fetch_internal_date(&meta);
    let size_bytes = parse_fetch_size(&meta);

    let raw_headers = item.literals.first().map(Vec::as_slice).unwrap_or_default();
    let parsed = MessageParser::default().parse(raw_headers);

    let (subject, from, to, date) = match parsed {
        Some(msg) => (
            msg.subject().unwrap_or("(no subject)").to_string(),
            format_addresses(msg.from()),
            format_addresses(msg.to()),
            msg.date().map(|d| d.to_rfc3339()),
        ),
        None => (
            "(unparsed subject)".to_string(),
            Vec::new(),
            Vec::new(),
            None,
        ),
    };

    Some(MessageSummary {
        uid,
        uid_validity,
        mailbox: mailbox.to_string(),
        subject,
        from,
        to,
        date,
        internal_date,
        size_bytes,
        flags,
        seen,
        flagged,
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn parse_fetch_full(
    mailbox: &str,
    requested_uid: u32,
    uid_validity: u32,
    item: &UntaggedItem,
    max_body_bytes: usize,
) -> Option<FullMessage> {
    let meta = item.lines.join(" ");
    if !meta.to_ascii_uppercase().contains(" FETCH ") {
        return None;
    }
    let uid = parse_fetch_uid(&meta).unwrap_or(requested_uid);
    let flags = parse_fetch_flags(&meta).unwrap_or_default();
    let seen = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"));
    let flagged = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Flagged"));
    let internal_date = parse_fetch_internal_date(&meta);
    let size_bytes = parse_fetch_size(&meta);

    let raw_message = item.literals.first()?;
    let parsed = MessageParser::default().parse(raw_message)?;

    let plain_part = parsed
        .text_bodies()
        .find(|p| p.is_content_type("text", "plain"))
        .and_then(|p| p.text_contents());
    let (raw_body, body_source) = if let Some(text) = plain_part {
        (text.to_string(), "text/plain".to_string())
    } else if let Some(html) = parsed.body_html(0) {
        (strip_html_to_text(&html), "text/html_stripped".to_string())
    } else {
        (String::new(), "empty".to_string())
    };
    let (body_text, body_truncated) = truncate_utf8(&raw_body, max_body_bytes);

    let in_reply_to = match parsed.in_reply_to() {
        HeaderValue::Text(s) => Some(s.to_string()),
        HeaderValue::TextList(list) => list.first().map(ToString::to_string),
        _ => None,
    };

    let mut attachments = Vec::new();
    for att in parsed.attachments() {
        let filename = att
            .attachment_name()
            .unwrap_or("unnamed-attachment")
            .to_string();
        let mime_type = att
            .content_type()
            .map(|ct| {
                if let Some(sub) = ct.subtype() {
                    format!("{}/{sub}", ct.ctype())
                } else {
                    ct.ctype().to_string()
                }
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let size_bytes = att.contents().len();
        attachments.push(AttachmentMeta {
            filename,
            mime_type,
            size_bytes,
        });
    }

    Some(FullMessage {
        uid,
        uid_validity,
        mailbox: mailbox.to_string(),
        subject: parsed.subject().unwrap_or("(no subject)").to_string(),
        from: format_addresses(parsed.from()),
        to: format_addresses(parsed.to()),
        cc: format_addresses(parsed.cc()),
        reply_to: format_addresses(parsed.reply_to()),
        date: parsed.date().map(|d| d.to_rfc3339()),
        internal_date,
        message_id: parsed.message_id().map(|id| format!("<{id}>")),
        in_reply_to,
        size_bytes,
        flags,
        seen,
        flagged,
        body_text,
        body_source,
        body_truncated,
        attachments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_sequence_range_covers_empty_small_and_large_mailboxes() {
        assert_eq!(newest_sequence_range(0, 20, 0), None);
        assert_eq!(newest_sequence_range(10, 0, 0), None);
        assert_eq!(newest_sequence_range(10, 20, 0), Some((1, 10)));
        assert_eq!(newest_sequence_range(10, 5, 0), Some((6, 10)));
        assert_eq!(newest_sequence_range(10, 5, 5), Some((1, 5)));
        assert_eq!(newest_sequence_range(10, 5, 8), Some((1, 2)));
        assert_eq!(newest_sequence_range(10, 5, 10), None);
        assert_eq!(newest_sequence_range(40_000, 20, 0), Some((39_981, 40_000)));
        assert_eq!(
            newest_sequence_range(40_000, 20, 20),
            Some((39_961, 39_980))
        );
        assert_eq!(newest_sequence_range(13_000, 50, 0), Some((12_951, 13_000)));
    }

    #[test]
    fn format_uid_set_compresses_consecutive_ranges() {
        assert_eq!(format_uid_set(&[]), "");
        assert_eq!(format_uid_set(&[7]), "7");
        assert_eq!(format_uid_set(&[3, 1, 2]), "1:3");
        assert_eq!(format_uid_set(&[1, 2, 3, 5, 8, 9, 10]), "1:3,5,8:10");
        assert_eq!(format_uid_set(&[4, 4, 5]), "4:5");
    }

    #[test]
    fn chunk_uids_respects_batch_bounds() {
        assert!(chunk_uids(&[], 500).is_empty());
        assert!(chunk_uids(&[1, 2, 3], 0).is_empty());
        assert_eq!(chunk_uids(&[1, 2, 3], 500), vec![vec![1, 2, 3]]);
        let many: Vec<u32> = (1..=501).collect();
        let chunks = chunk_uids(&many, 500);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 500);
        assert_eq!(chunks[1], vec![501]);
    }

    #[test]
    fn parse_exists_count_reads_untagged_exists() {
        assert_eq!(
            parse_exists_count(&["* 40000 EXISTS".to_string(), "* 0 RECENT".to_string()]),
            Some(40_000)
        );
        assert_eq!(parse_exists_count(&["* 0 EXISTS".to_string()]), Some(0));
        assert_eq!(parse_exists_count(&["* OK ready".to_string()]), None);
    }

    #[test]
    fn parse_uid_validity_reads_select_response() {
        assert_eq!(
            parse_uid_validity(&["* OK [UIDVALIDITY 7] UIDs valid".to_string()]),
            Some(7)
        );
        assert_eq!(parse_uid_validity(&["* OK ready".to_string()]), None);
    }
}
