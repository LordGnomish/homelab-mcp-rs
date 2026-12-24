use std::sync::Arc;
use std::time::Duration;

use base64::engine::{general_purpose, GeneralPurpose};
use base64::{alphabet, Engine};
use mail_parser::MessageParser;
use mcp_core::error::McpError;
use rustls::ClientConfig;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::{ProtonConfig, TlsMode};
use crate::validate::{format_imap_quoted, strip_html_to_text, MAX_MOVE_UIDS};

fn upstream_err(message: impl Into<String>) -> McpError {
    McpError::Upstream {
        status: 502,
        message: message.into(),
    }
}

/// No answer came, so nobody knows whether the command was carried out.
fn no_answer(message: String) -> McpError {
    McpError::Upstream {
        status: 504,
        message,
    }
}

/// Bridge answered NO or BAD, so nothing has changed. Only for a move that is not certain.
fn refused(line: &str) -> McpError {
    McpError::Upstream {
        status: 400,
        message: format!("IMAP command failed: {line}"),
    }
}

const MAX_LINE_BYTES: usize = 64 * 1024;
/// SEARCH responses list matching UIDs on one line. A large mailbox can exceed
/// `MAX_LINE_BYTES`; keep a higher bounded cap so listing/search stay usable
/// without accepting unbounded IMAP lines.
const MAX_SEARCH_LINE_BYTES: usize = 2 * 1024 * 1024;
/// BODYSTRUCTURE lists all parts of a mail on one line, about 450 bytes for a photo with a
/// long name. In memory a part takes many times as much.
const MAX_STRUCTURE_LINE_BYTES: usize = 512 * 1024;
/// ENVELOPE holds every receiver of a mail on one line. A list with very many addresses
/// exceeds the default line cap.
const MAX_ENVELOPE_LINE_BYTES: usize = 512 * 1024;
const MAX_LITERAL_BYTES: usize = 25 * 1024 * 1024;
/// Only the beginning of a longer text is loaded. An answer holds at most 512 KiB of it, and
/// decoding takes many times its size in memory.
const MAX_TEXT_PART_BYTES: usize = 1024 * 1024;
/// Bridge refuses more than 64 levels since 3.27, older versions pass on what the sender wrote.
const MAX_LIST_DEPTH: usize = 100;
const MAX_UNTAGGED_ITEMS: usize = 10_000;
const MAX_DATES_PER_FETCH: usize = 5_000;
/// Bridge passes one `UID MOVE` on to Proton in calls of 150 messages. With the
/// same number per command, one answer stands for one call, so a failure leaves
/// at most this many messages in doubt.
const MAX_MOVE_CHUNK: usize = 150;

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
    /// Calculated from the size on the server, so a few bytes may be missing.
    pub size_bytes: Option<usize>,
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
    /// True only if the message is no longer in the source mailbox.
    pub moved: bool,
    /// What the server answered if the move failed, or why the message is still there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MoveManyResult {
    pub source_mailbox: String,
    pub destination_mailbox: String,
    pub uid_validity: u32,
    pub requested_uids: Vec<u32>,
    /// No longer in the source mailbox, because of this call.
    pub moved_uids: Vec<u32>,
    /// Still in the source mailbox, or never sent because an earlier part failed.
    pub unmoved_uids: Vec<u32>,
    /// Sent, but the server reported an error or did not answer. Bridge may have
    /// moved them all the same and shows it only after its next sync.
    pub unknown_uids: Vec<u32>,
    pub moved_count: usize,
    pub moved: bool,
    /// What the server answered if the move failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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
    } else if buf.starts_with(b" BODYSTRUCTURE ") {
        MAX_STRUCTURE_LINE_BYTES
    } else if buf.starts_with(b" ENVELOPE ") || fetch_line_may_hold_envelope(buf) {
        MAX_ENVELOPE_LINE_BYTES.max(MAX_STRUCTURE_LINE_BYTES)
    } else {
        MAX_LINE_BYTES
    }
}

/// A FETCH line can carry ENVELOPE, and after a header literal the rest of that answer can
/// carry ENVELOPE and BODYSTRUCTURE together. Until the line is long enough to tell, keep
/// the higher cap so a short prefix is not refused.
fn fetch_line_may_hold_envelope(buf: &[u8]) -> bool {
    if !buf.starts_with(b"* ") {
        return false;
    }
    buf.windows(7).any(|w| w.eq_ignore_ascii_case(b" FETCH ")) || buf.len() < 32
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
                .map_err(|e| no_answer(format!("IMAP read error: {e}")))?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Err(no_answer(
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
    .map_err(|_| no_answer("Timed out reading IMAP response".to_string()))?
}

/// One page of UIDs by arrival date, newest first.
///
/// UIDs and sequence numbers do not tell the age: the first sync of Bridge runs
/// from the newest message to the oldest, so old mail has the high numbers.
fn newest_first(mut dated: Vec<(i64, u32)>, limit: usize, offset: usize) -> Vec<u32> {
    dated.sort_unstable_by(|a, b| b.cmp(a));
    dated.dedup();
    let page = dated.into_iter().skip(offset).take(limit);
    page.map(|(_, uid)| uid).collect()
}

fn parse_dated_uids(resp: &CommandResponse) -> Vec<(i64, u32)> {
    let lines = resp.untagged.iter().map(|item| item.lines.join(" "));
    lines
        .filter_map(|line| {
            let date = parse_fetch_internal_date(&line)?;
            Some((internal_date_seconds(&date), parse_fetch_uid(&line)?))
        })
        .collect()
}

/// `26-Jun-2025 08:15:00 +0200` in seconds since 1970. An unreadable date counts as oldest.
fn internal_date_seconds(date: &str) -> i64 {
    mail_parser::DateTime::parse_rfc822(&date.trim().replacen('-', " ", 2))
        .map_or(i64::MIN, |date| date.to_timestamp())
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

fn utf7_err() -> McpError {
    McpError::Validation("mailbox name is not valid IMAP modified UTF-7".to_string())
}

/// The base64 of folder names, RFC 3501 5.1.3: a comma instead of the slash, no padding.
const FOLDER_BASE64: GeneralPurpose =
    GeneralPurpose::new(&alphabet::IMAP_MUTF7, general_purpose::NO_PAD);

fn flush_utf7_run(run: &mut String, out: &mut String) {
    if run.is_empty() {
        return;
    }
    let mut bytes = Vec::with_capacity(run.len() * 2);
    for unit in run.encode_utf16() {
        bytes.extend_from_slice(&unit.to_be_bytes());
    }
    out.push('&');
    out.push_str(&FOLDER_BASE64.encode(&bytes));
    out.push('-');
    run.clear();
}

/// Encode a Unicode mailbox name as IMAP modified UTF-7 (RFC 3501 §5.1.3).
pub fn encode_imap_utf7(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut run = String::new();
    for ch in name.chars() {
        if ch == '&' {
            flush_utf7_run(&mut run, &mut out);
            out.push_str("&-");
        } else if ch.is_ascii() && (' '..='~').contains(&ch) {
            flush_utf7_run(&mut run, &mut out);
            out.push(ch);
        } else {
            run.push(ch);
        }
    }
    flush_utf7_run(&mut run, &mut out);
    out
}

/// Decode an IMAP modified UTF-7 mailbox name to Unicode (RFC 3501 §5.1.3).
pub fn decode_imap_utf7(name: &str) -> Result<String, McpError> {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            if ch.is_ascii() && (' '..='~').contains(&ch) {
                out.push(ch);
                continue;
            }
            return Err(utf7_err());
        }
        if chars.peek() == Some(&'-') {
            chars.next();
            out.push('&');
            continue;
        }
        let mut b64 = String::new();
        loop {
            match chars.next() {
                Some('-') => break,
                Some(c) => b64.push(c),
                None => return Err(utf7_err()),
            }
        }
        let bytes = FOLDER_BASE64.decode(&b64).map_err(|_| utf7_err())?;
        if bytes.len() % 2 != 0 {
            return Err(utf7_err());
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        let decoded = String::from_utf16(&units).map_err(|_| utf7_err())?;
        if decoded
            .chars()
            .any(|c| c == '&' || (c.is_ascii() && (' '..='~').contains(&c)))
        {
            return Err(utf7_err());
        }
        out.push_str(&decoded);
    }
    Ok(out)
}

/// A value in an IMAP list. NIL is an empty text.
#[derive(Debug)]
enum ImapVal {
    Text(String),
    List(Vec<ImapVal>),
}

fn text_at(list: &[ImapVal], at: usize) -> &str {
    match list.get(at) {
        Some(ImapVal::Text(text)) => text,
        _ => "",
    }
}

fn list_at(list: &[ImapVal], at: usize) -> &[ImapVal] {
    match list.get(at) {
        Some(ImapVal::List(list)) => list,
        _ => &[],
    }
}

/// Reads the list at the start of `input`. The sender of a mail decides how deep it goes, so
/// this is a loop with a limit and not a recursion.
fn parse_imap_list(input: &str) -> Option<Vec<ImapVal>> {
    let mut input = input.strip_prefix('(')?;
    let mut open = vec![Vec::new()];
    loop {
        input = input.trim_start();
        let value = if let Some(rest) = input.strip_prefix('(') {
            if open.len() == MAX_LIST_DEPTH {
                return None;
            }
            open.push(Vec::new());
            input = rest;
            continue;
        } else if let Some(rest) = input.strip_prefix(')') {
            let done = open.pop()?;
            if open.is_empty() {
                return Some(done);
            }
            input = rest;
            ImapVal::List(done)
        } else if input.starts_with('"') {
            let (text, rest) = unescape_imap_quoted(input)?;
            input = rest;
            ImapVal::Text(text)
        } else {
            let (atom, rest) = input.split_at(input.find([' ', '(', ')'])?);
            input = rest;
            ImapVal::Text(if atom == "NIL" { "" } else { atom }.to_string())
        };
        open.last_mut()?.push(value);
    }
}

/// The value of `key` in a list of names and values.
fn param<'a>(list: &'a [ImapVal], key: &str) -> &'a str {
    let mut names = (0..list.len()).step_by(2);
    let found = names.find(|at| text_at(list, *at) == key);
    found.map_or("", |at| text_at(list, at + 1))
}

/// One part of a mail that has no parts of its own.
#[derive(Debug)]
struct BodyLeaf {
    number: String,
    charset: String,
    encoding: String,
    /// Plain text or HTML that is not marked as an attachment.
    readable: bool,
    /// Below a multipart/alternative. Other texts there are only another form of the same.
    alternative: bool,
    file: AttachmentMeta,
}

/// Finds the leaves in a BODYSTRUCTURE. `place` is the number of the multipart with a dot.
///
/// An attached mail is one leaf. Bridge writes the parts inside of it as if they belonged to
/// the outer mail, only with the subtype `rfc822`, and gives no size for it.
fn collect_body_leaves(part: &[ImapVal], place: &str, alternative: bool, out: &mut Vec<BodyLeaf>) {
    let is_list = |at: &usize| matches!(part.get(*at), Some(ImapVal::List(_)));
    let children = (0..part.len()).take_while(is_list).count();
    let subtype = text_at(part, children);
    if children > 0 && subtype != "rfc822" {
        let alternative = alternative || subtype == "alternative";
        for at in 0..children {
            let place = format!("{place}{}.", at + 1);
            collect_body_leaves(list_at(part, at), &place, alternative, out);
        }
        return;
    }

    let params_at = if children > 0 { children + 1 } else { 2 };
    let params = list_at(part, params_at);
    // The last list. A text and an attached mail have more fields before it than other parts.
    let mut after_params = params_at + 1..part.len();
    let disposition = after_params
        .rfind(is_list)
        .map_or(&[][..], |at| list_at(part, at));
    let attachment = text_at(disposition, 0) == "attachment";
    let name = match param(list_at(disposition, 1), "filename") {
        "" => param(params, "name"),
        name => name,
    };
    let mime_type = match text_at(part, 0) {
        "" if children > 0 => "message/rfc822".to_string(),
        // Bridge could not read the type. Without one a part is plain text (RFC 2045 5.2).
        "" if name.is_empty() => "text/plain".to_string(),
        "" => "application/octet-stream".to_string(),
        kind => format!("{kind}/{}", text_at(part, 1)),
    };
    let encoding = text_at(part, 5);
    let mut size_bytes = text_at(part, 6).parse::<usize>().ok();
    if encoding.eq_ignore_ascii_case("base64") {
        // 78 characters with their line end stand for 57 bytes of the file.
        size_bytes = size_bytes.map(|size| size * 57 / 78);
    }
    out.push(BodyLeaf {
        number: place.strip_suffix('.').unwrap_or("1").to_string(),
        charset: param(params, "charset").to_string(),
        encoding: encoding.to_string(),
        readable: !attachment && matches!(mime_type.as_str(), "text/plain" | "text/html"),
        alternative,
        file: AttachmentMeta {
            filename: decode_name(name),
            mime_type,
            size_bytes,
        },
    });
}

/// Bridge writes names with letters outside ASCII as encoded words, the same as in a subject.
fn decode_name(name: &str) -> String {
    let header = format!("Subject: {name}\r\n\r\n");
    let parsed = MessageParser::default().parse(&header);
    let name = parsed.as_ref().and_then(|mail| mail.subject());
    name.unwrap_or("unnamed-attachment").to_string()
}

/// The mail parser knows all charsets and encodings, so it gets the part as a small mail.
fn decode_text_part(leaf: &BodyLeaf, raw: &[u8]) -> String {
    let header = format!(
        "Content-Type: {}; charset=\"{}\"\r\nContent-Transfer-Encoding: {}\r\n\r\n",
        leaf.file.mime_type, leaf.charset, leaf.encoding
    );
    let mail = [header.as_bytes(), raw].concat();
    let parsed = MessageParser::default().parse(&mail);
    let part = parsed.as_ref().and_then(|mail| mail.parts.first());
    let text = part.and_then(|part| part.text_contents());
    text.unwrap_or_default().to_string()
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
                return Err(refused(&line));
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
                    return Err(refused(&line));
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
        format_imap_quoted(&encode_imap_utf7(mailbox))
    }

    async fn mailbox_command(
        &mut self,
        verb: &str,
        mailbox: &str,
    ) -> Result<CommandResponse, McpError> {
        let quoted = Self::encode_mailbox_arg(mailbox)?;
        self.command(&format!("{verb} {quoted}")).await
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
            let quoted = Self::encode_mailbox_arg(&mb.name)?;
            let status_resp = self
                .command(&format!("STATUS {quoted} (MESSAGES UNSEEN)"))
                .await;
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
        // LIST treats `*` and `%` as wildcards, even inside a quoted name. The full list
        // is the only way to ask whether this exact folder is there.
        let resp = self.command(r#"LIST "" "*""#).await?;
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

        let dated = if unseen_only {
            let search_resp = self.command("UID SEARCH UNSEEN").await?;
            self.fetch_dates(&parse_search_uids(&search_resp)).await?
        } else {
            self.fetch_all_dates(exists).await?
        };
        let uids = newest_first(dated, limit, offset);
        let messages = self.fetch_summaries(mailbox, uid_validity, &uids).await?;
        Ok(ListedMessages {
            uid_validity,
            messages,
        })
    }

    /// Arrival dates of `uids`, read in blocks.
    async fn fetch_dates(&mut self, uids: &[u32]) -> Result<Vec<(i64, u32)>, McpError> {
        let mut dated = Vec::new();
        for chunk in chunk_uids(uids, MAX_DATES_PER_FETCH) {
            let set = format_uid_set(&chunk);
            let cmd = format!("UID FETCH {set} (UID INTERNALDATE)");
            dated.extend(parse_dated_uids(&self.command(&cmd).await?));
        }
        Ok(dated)
    }

    /// Arrival dates of the whole mailbox, read in blocks of sequence numbers.
    async fn fetch_all_dates(&mut self, exists: u32) -> Result<Vec<(i64, u32)>, McpError> {
        let mut dated = Vec::new();
        for start in (1..=exists).step_by(MAX_DATES_PER_FETCH) {
            let end = exists.min(start.saturating_add(MAX_DATES_PER_FETCH as u32 - 1));
            let cmd = format!("FETCH {start}:{end} (UID INTERNALDATE)");
            dated.extend(parse_dated_uids(&self.command(&cmd).await?));
        }
        Ok(dated)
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

        let dated = self.fetch_dates(&parse_search_uids(&search_resp)).await?;
        let uids = newest_first(dated, limit, 0);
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
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let uid_set = format_uid_set(uids);
        let cmd = format!("UID FETCH {uid_set} (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)");
        let resp = self.command(&cmd).await?;
        // In the order of `uids`, without lines about other messages.
        let mut summaries = Vec::new();
        for item in &resp.untagged {
            if let Some(s) = parse_fetch_summary(mailbox, uid_validity, item) {
                if let Some(place) = uids.iter().position(|uid| *uid == s.uid) {
                    summaries.push((place, s));
                }
            }
        }
        summaries.sort_by_key(|(place, _)| *place);
        Ok(summaries.into_iter().map(|(_, s)| s).collect())
    }

    pub async fn get_message(
        &mut self,
        mailbox: &str,
        uid: u32,
        max_body_bytes: usize,
    ) -> Result<FullMessage, McpError> {
        let examine = self.mailbox_command("EXAMINE", mailbox).await?;
        let uid_validity = require_uid_validity(&examine)?;
        // RFC822.HEADER is the header of this mail in every case, also if its type is
        // message/rfc822. Sender, receivers, subject and date come from ENVELOPE, the same
        // values Bridge itself uses. The header literal stays, so a mail whose header Bridge
        // cannot read still has a place for the rest of the answer.
        let cmd = format!(
            "UID FETCH {uid} (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE RFC822.HEADER BODYSTRUCTURE)"
        );
        let resp = self.command(&cmd).await?;
        let item = answer_for(&resp, uid).ok_or_else(|| {
            McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{mailbox}'"
            ))
        })?;
        let answer = item.lines.join(" ");
        let structure = answer
            .split_once("BODYSTRUCTURE ")
            .and_then(|(_, list)| parse_imap_list(list))
            .ok_or_else(|| {
                upstream_err("The structure of this mail is too deep or cannot be read".to_string())
            })?;
        let mut leaves = Vec::new();
        collect_body_leaves(&structure, "", false, &mut leaves);

        // Bridge puts the text of the mail first. A text behind it is a file or a footer.
        let shown = leaves.iter().position(|leaf| leaf.readable);
        let mut text = (String::new(), false);
        if let Some(leaf) = shown.map(|at| &leaves[at]) {
            let number = &leaf.number;
            let cmd = format!("UID FETCH {uid} (UID BODY.PEEK[{number}]<0.{MAX_TEXT_PART_BYTES}>)");
            let resp = self.command(&cmd).await?;
            let answer = answer_for(&resp, uid)
                .ok_or_else(|| upstream_err("IMAP FETCH did not return the text".to_string()))?;
            let raw = &answer.literals[0];
            let cut = raw.len() >= MAX_TEXT_PART_BYTES;
            text = (decode_text_part(leaf, raw), cut);
        }
        parse_fetch_full(
            mailbox,
            uid_validity,
            item,
            &leaves,
            shown,
            text,
            max_body_bytes,
        )
        .ok_or_else(|| upstream_err("IMAP FETCH did not return a usable envelope".to_string()))
    }

    pub async fn append_draft(
        &mut self,
        drafts_mailbox: &str,
        rfc5322_bytes: &[u8],
    ) -> Result<DraftResult, McpError> {
        let quoted = Self::encode_mailbox_arg(drafts_mailbox)?;
        let resp = self
            .command_with_literals(
                &[format!("APPEND {quoted} (\\Draft \\Seen) "), String::new()],
                &[rfc5322_bytes],
            )
            .await?;

        let (uid_validity, uid) = parse_appenduid(&resp.status_line);
        Ok(DraftResult {
            mailbox: drafts_mailbox.to_string(),
            appended: true,
            uid_validity,
            uid,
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
        if uids.len() > MAX_MOVE_UIDS {
            return Err(McpError::Validation(format!(
                "uids cannot exceed {MAX_MOVE_UIDS} messages per call"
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
        let mut wanted = uids.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let found = fetched_uids(&exists, &wanted);
        if found != wanted {
            let missing: Vec<u32> = wanted
                .iter()
                .copied()
                .filter(|uid| !found.contains(uid))
                .collect();
            return Err(McpError::Validation(format!(
                "Nothing was moved. These UIDs are not in mailbox '{source_mailbox}': {}",
                format_uid_set(&missing)
            )));
        }

        let mut moved_uids = Vec::new();
        let mut unmoved_uids = Vec::new();
        let mut unknown_uids = Vec::new();
        let mut error = None;
        for chunk in chunk_uids(&wanted, MAX_MOVE_CHUNK) {
            if error.is_some() {
                unmoved_uids.extend(chunk);
                continue;
            }
            match self.move_chunk(&chunk, destination_mailbox).await {
                Ok(left) => {
                    moved_uids.extend(chunk.iter().filter(|uid| !left.contains(uid)));
                    unmoved_uids.extend(left);
                }
                Err(e) => {
                    error = Some(format!(
                        "The outcome is not certain for {}. Bridge may show a move only after \
                         its next sync, list '{source_mailbox}' again in a minute. Cause: {e}",
                        format_uid_set(&chunk)
                    ));
                    unknown_uids.extend(chunk);
                }
            }
        }
        if error.is_none() && !unmoved_uids.is_empty() {
            error = Some(format!(
                "Bridge said OK, but {} is still in '{source_mailbox}'. \
                 A target under Labels/ only adds the label",
                format_uid_set(&unmoved_uids)
            ));
        }

        Ok(MoveManyResult {
            source_mailbox: source_mailbox.to_string(),
            destination_mailbox: destination_mailbox.to_string(),
            uid_validity,
            requested_uids: wanted,
            moved_count: moved_uids.len(),
            moved: unmoved_uids.is_empty() && unknown_uids.is_empty(),
            moved_uids,
            unmoved_uids,
            unknown_uids,
            error,
        })
    }

    /// Sends one `UID MOVE` and returns the UIDs that are still in the source.
    /// An error means that nobody can say yet what happened to this chunk.
    async fn move_chunk(
        &mut self,
        chunk: &[u32],
        destination_mailbox: &str,
    ) -> Result<Vec<u32>, McpError> {
        let uid_set = format_uid_set(chunk);
        let dest_quoted = Self::encode_mailbox_arg(destination_mailbox)?;
        let answer = self
            .command(&format!("UID MOVE {uid_set} {dest_quoted}"))
            .await?;
        let (copied, all) = (copied_count(&answer), chunk.len());
        if copied < all {
            return Err(upstream_err(format!(
                "only {copied} of {all} messages were still there"
            )));
        }
        let after = self.command(&format!("UID FETCH {uid_set} (UID)")).await?;
        Ok(fetched_uids(&after, chunk))
    }

    /// The flags of a message as the selected mailbox shows them now.
    /// A server may add lines about other messages at any time, they do not count.
    async fn flags_of(&mut self, uid: u32) -> Result<Vec<String>, McpError> {
        let cmd = format!("UID FETCH {uid} (UID FLAGS)");
        let resp = self.command(&cmd).await?;
        let lines = resp.untagged.iter().map(|item| item.lines.join(" "));
        lines
            .filter(|line| parse_fetch_uid(line) == Some(uid))
            .find_map(|line| parse_fetch_flags(&line))
            .ok_or_else(|| no_answer(format!("no flags were reported for message UID {uid}")))
    }

    /// Whether a message is seen and flagged, before a change.
    pub async fn read_flags(
        &mut self,
        mailbox: &str,
        uid: u32,
        uid_validity: u32,
    ) -> Result<(bool, bool), McpError> {
        let examined = self.mailbox_command("EXAMINE", mailbox).await?;
        require_matching_uid_validity(&examined, uid_validity)?;
        let flags = self.flags_of(uid).await?;
        Ok((has_flag(&flags, "\\Seen"), has_flag(&flags, "\\Flagged")))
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

        let selected = self.mailbox_command("SELECT", mailbox).await;
        let selected = selected.map_err(McpError::before_write)?;
        require_matching_uid_validity(&selected, uid_validity).map_err(McpError::before_write)?;
        let exists = self.command(&format!("UID FETCH {uid} (UID)")).await;
        let exists = exists.map_err(McpError::before_write)?;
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
            let stored = self
                .command(&format!("UID STORE {uid} {op} (\\Flagged)"))
                .await;
            if let (Err(McpError::Upstream { status, message }), Some(s)) = (&stored, seen) {
                return Err(McpError::Upstream {
                    status: *status,
                    message: format!("seen is {s} now, but flagged failed: {message}"),
                });
            }
            stored?;
        }

        let unread = |e| {
            no_answer(format!(
                "the flags were set, but could not be read back: {e}"
            ))
        };
        let flags = self.flags_of(uid).await.map_err(unread)?;
        Ok(FlagsResult {
            mailbox: mailbox.to_string(),
            uid,
            uid_validity,
            seen: has_flag(&flags, "\\Seen"),
            flagged: has_flag(&flags, "\\Flagged"),
            flags,
        })
    }
}

fn has_flag(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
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

    let wire_name = if after_delim.starts_with('{') && !item.literals.is_empty() {
        String::from_utf8_lossy(&item.literals[0]).to_string()
    } else if after_delim.starts_with('"') {
        unescape_imap_quoted(after_delim)?.0
    } else {
        after_delim.trim().to_string()
    };

    if wire_name.is_empty() {
        return None;
    }
    let name = decode_imap_utf7(&wire_name).unwrap_or(wire_name);

    Some(MailboxInfo {
        name,
        delimiter,
        flags,
        selectable,
        messages: None,
        unseen: None,
    })
}

/// Reads the quoted string at the start of `raw`. Returns it and what follows.
fn unescape_imap_quoted(raw: &str) -> Option<(String, &str)> {
    let raw = raw.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for (at, ch) in raw.char_indices() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some((out, &raw[at + 1..]));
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

/// The requested UIDs that a FETCH answer names, sorted and without duplicates.
/// A server may add lines about other messages at any time, they do not count.
fn fetched_uids(resp: &CommandResponse, requested: &[u32]) -> Vec<u32> {
    let mut uids: Vec<u32> = resp
        .untagged
        .iter()
        .filter_map(|item| parse_fetch_uid(&item.lines.join(" ")))
        .filter(|uid| requested.contains(uid))
        .collect();
    uids.sort_unstable();
    uids.dedup();
    uids
}

/// How many messages a `UID MOVE` has put into the target, from `* OK [COPYUID 1 101:103 7:9]`.
/// Bridge answers OK also if somebody else has moved them before, and then they are missing there.
fn copied_count(resp: &CommandResponse) -> usize {
    let lines = resp.untagged.iter().flat_map(|item| &item.lines);
    let codes = lines.filter_map(|line| Some(line.split_once("[COPYUID ")?.1));
    let targets = codes.filter_map(|code| code.split([' ', ']']).nth(2));
    let ranges = targets.flat_map(|set| set.split(','));
    let count = |range: &str| {
        let (first, last) = range.split_once(':').unwrap_or((range, range));
        let ends = first.parse::<usize>().ok().zip(last.parse::<usize>().ok());
        ends.map_or(0, |(first, last)| last.abs_diff(first) + 1)
    };
    ranges.map(count).sum()
}

/// Reads the response code of `* OK [UIDVALIDITY n]` or `<tag> OK [UIDVALIDITY n]`.
/// Two different numbers in one answer count as no number.
pub fn parse_uid_validity(lines: &[String]) -> Option<u32> {
    let mut found = None;
    for line in lines {
        let upper = line.to_ascii_uppercase();
        let Some(number) = upper
            .split_once(' ')
            .and_then(|(_, rest)| rest.trim_start().strip_prefix("OK [UIDVALIDITY "))
            .and_then(|rest| rest.split_once(']'))
            .and_then(|(number, _)| number.trim().parse::<u32>().ok())
            .filter(|number| *number > 0)
        else {
            continue;
        };
        if found.is_some_and(|earlier| earlier != number) {
            return None;
        }
        found = Some(number);
    }
    found
}

fn require_uid_validity(resp: &CommandResponse) -> Result<u32, McpError> {
    let mut lines: Vec<String> = resp
        .untagged
        .iter()
        .filter_map(|item| item.lines.first().cloned())
        .collect();
    lines.push(resp.status_line.clone());
    parse_uid_validity(&lines).ok_or_else(|| {
        upstream_err("IMAP mailbox selection did not report one clear UIDVALIDITY".to_string())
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
                        if uid > 0 {
                            uids.push(uid);
                        }
                    }
                }
            }
        }
    }
    uids.sort_unstable();
    uids.dedup();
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

fn decode_rfc2047(value: &str) -> String {
    if !value.contains("=?") {
        return value.to_string();
    }
    let header = format!("Subject: {value}\r\n\r\n");
    MessageParser::default()
        .parse(&header)
        .and_then(|mail| mail.subject().map(str::to_string))
        .unwrap_or_else(|| value.to_string())
}

fn format_envelope_date(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    Some(
        mail_parser::DateTime::parse_rfc822(raw)
            .map(|date| date.to_rfc3339())
            .unwrap_or_else(|| raw.to_string()),
    )
}

fn bracket_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        Some(trimmed.to_string())
    } else {
        Some(format!("<{trimmed}>"))
    }
}

/// Addresses of one ENVELOPE field. Bridge writes `(name NIL mailbox host)`. A group starts
/// with an empty host and ends with both mailbox and host empty.
fn format_envelope_addresses(list: &[ImapVal]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        let ImapVal::List(addr) = item else {
            continue;
        };
        let name = decode_rfc2047(text_at(addr, 0));
        let mailbox = text_at(addr, 2);
        let host = text_at(addr, 3);
        if host.is_empty() {
            if mailbox.is_empty() && !name.trim().is_empty() {
                out.push(name.trim().to_string());
            }
            continue;
        }
        let email = if mailbox.is_empty() {
            host.to_string()
        } else {
            format!("{mailbox}@{host}")
        };
        if name.trim().is_empty() {
            out.push(email);
        } else {
            out.push(format!("{} <{}>", name.trim(), email));
        }
    }
    out
}

struct EnvelopeFields {
    subject: String,
    from: Vec<String>,
    to: Vec<String>,
    cc: Vec<String>,
    reply_to: Vec<String>,
    date: Option<String>,
    message_id: Option<String>,
    in_reply_to: Option<String>,
}

fn parse_envelope(meta: &str) -> Option<EnvelopeFields> {
    let upper = meta.to_ascii_uppercase();
    let at = upper.find("ENVELOPE ")?;
    let list = parse_imap_list(meta[at + 9..].trim_start())?;
    let subject = decode_rfc2047(text_at(&list, 1));
    Some(EnvelopeFields {
        subject: if subject.is_empty() {
            "(no subject)".to_string()
        } else {
            subject
        },
        from: format_envelope_addresses(list_at(&list, 2)),
        reply_to: format_envelope_addresses(list_at(&list, 4)),
        to: format_envelope_addresses(list_at(&list, 5)),
        cc: format_envelope_addresses(list_at(&list, 6)),
        date: format_envelope_date(text_at(&list, 0)),
        in_reply_to: bracket_id(text_at(&list, 8)),
        message_id: bracket_id(text_at(&list, 9)),
    })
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

    let envelope = parse_envelope(&meta)?;

    Some(MessageSummary {
        uid,
        uid_validity,
        mailbox: mailbox.to_string(),
        subject: envelope.subject,
        from: envelope.from,
        to: envelope.to,
        date: envelope.date,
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

/// The line about this message that brings a literal. A server may add lines about other
/// messages at any time, they do not count.
fn answer_for(resp: &CommandResponse, uid: u32) -> Option<&UntaggedItem> {
    let mut items = resp.untagged.iter().filter(|i| !i.literals.is_empty());
    items.find(|item| parse_fetch_uid(&item.lines.join(" ")) == Some(uid))
}

fn parse_fetch_full(
    mailbox: &str,
    uid_validity: u32,
    item: &UntaggedItem,
    leaves: &[BodyLeaf],
    shown: Option<usize>,
    (text, cut): (String, bool),
    max_body_bytes: usize,
) -> Option<FullMessage> {
    let meta = item.lines.first()?;
    let uid = parse_fetch_uid(meta)?;
    let flags = parse_fetch_flags(meta).unwrap_or_default();
    let seen = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"));
    let flagged = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Flagged"));
    let internal_date = parse_fetch_internal_date(meta);
    let size_bytes = parse_fetch_size(meta);
    let envelope = parse_envelope(&item.lines.join(" "))?;

    let stripped;
    let plain;
    let (raw_body, body_source) = match shown.map(|at| leaves[at].file.mime_type.as_str()) {
        Some("text/html") => {
            stripped = strip_html_to_text(&text);
            (&stripped, "text/html_stripped")
        }
        Some(_) => {
            plain = crate::validate::decode_html_entities(&text);
            (&plain, "text/plain")
        }
        None => (&text, "empty"),
    };
    let (body_text, body_truncated) = truncate_utf8(raw_body, max_body_bytes);

    let mut attachments = Vec::new();
    for (at, leaf) in leaves.iter().enumerate() {
        if Some(at) != shown && !(leaf.readable && leaf.alternative) {
            attachments.push(leaf.file.clone());
        }
    }

    Some(FullMessage {
        uid,
        uid_validity,
        mailbox: mailbox.to_string(),
        subject: envelope.subject,
        from: envelope.from,
        to: envelope.to,
        cc: envelope.cc,
        reply_to: envelope.reply_to,
        date: envelope.date,
        internal_date,
        message_id: envelope.message_id,
        in_reply_to: envelope.in_reply_to,
        size_bytes,
        flags,
        seen,
        flagged,
        body_text,
        body_source: body_source.to_string(),
        body_truncated: body_truncated || cut,
        attachments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_first_sorts_by_date_with_time_zone() {
        let dated: Vec<(i64, u32)> = [
            ("26-Jun-2025 08:15:00 +0200", 1), // 06:15 UTC
            ("26-Jun-2025 07:00:00 +0000", 2),
            (" 1-Jan-2024 00:00:00 +0000", 9),
            ("not a date", 10),
        ]
        .iter()
        .map(|(date, uid)| (internal_date_seconds(date), *uid))
        .collect();
        assert_eq!(newest_first(dated.clone(), 10, 0), vec![2, 1, 9, 10]);
        assert_eq!(newest_first(dated.clone(), 2, 1), vec![1, 9]);
        assert!(newest_first(dated, 2, 4).is_empty());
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
        assert_eq!(
            parse_uid_validity(&["A0003 OK [uidvalidity 8] SELECT completed".to_string()]),
            Some(8)
        );
    }

    #[test]
    fn parse_uid_validity_ignores_other_lines_and_contradictions() {
        let lines = |all: &[&str]| -> Vec<String> { all.iter().map(|l| l.to_string()).collect() };
        for other in [
            "* STATUS \"Archive\" (MESSAGES 0 UIDVALIDITY 7)",
            "* OK mailbox rebuilt, old UIDVALIDITY 7 is gone",
        ] {
            assert_eq!(parse_uid_validity(&lines(&[other])), None);
            let with_code = lines(&[other, "* OK [UIDVALIDITY 8] UIDs valid"]);
            assert_eq!(parse_uid_validity(&with_code), Some(8));
        }
        let two = lines(&["* OK [UIDVALIDITY 7] old", "* OK [UIDVALIDITY 8] new"]);
        assert_eq!(parse_uid_validity(&two), None);
    }

    #[test]
    fn imap_modified_utf7_round_trips_non_ascii_folder_names() {
        for name in [
            "INBOX",
            "Rechnungen/Übersicht",
            "Arşiv",
            "Foo&Bar",
            "A&B/Übersicht",
            "~peter/mail/台北/日本語",
        ] {
            let encoded = encode_imap_utf7(name);
            assert!(
                encoded.is_ascii(),
                "{name} must encode to ASCII, got {encoded}"
            );
            assert_eq!(decode_imap_utf7(&encoded).unwrap(), name);
        }
        assert_eq!(
            encode_imap_utf7("Rechnungen/Übersicht"),
            "Rechnungen/&ANw-bersicht"
        );
        assert_eq!(encode_imap_utf7("Arşiv"), "Ar&AV8-iv");
        assert_eq!(encode_imap_utf7("Foo&Bar"), "Foo&-Bar");
        assert_eq!(
            encode_imap_utf7("~peter/mail/台北/日本語"),
            "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
        );
        assert_eq!(decode_imap_utf7("Foo&-Bar").unwrap(), "Foo&Bar");
        assert!(decode_imap_utf7("&Jjo!").is_err());
        assert!(decode_imap_utf7("plain&").is_err());
    }

    /// Line recorded from the IMAP server of Bridge (gluon), with example.com addresses.
    /// Same shape as gluon's envelope test: quoted date and subject, NIL for empty fields.
    #[test]
    fn envelope_from_bridge_gives_sender_receivers_subject_and_date() {
        let line = concat!(
            r#"* 1 FETCH (UID 7 FLAGS (\Seen) INTERNALDATE "03-Apr-2021 15:13:53 +0000" RFC822.SIZE 120 "#,
            r#"ENVELOPE ("Sat, 03 Apr 2021 15:13:53 +0000" "this is currently a draft" "#,
            r#"(("Alice" NIL "alice" "example.com")) (("Alice" NIL "alice" "example.com")) "#,
            r#"(("Alice" NIL "alice" "example.com")) (("Bob" NIL "bob" "example.com")) NIL NIL NIL "#,
            r#""<msg7@example.com>"))"#
        );
        let envelope = parse_envelope(line).unwrap();
        assert_eq!(envelope.subject, "this is currently a draft");
        assert_eq!(envelope.from, vec!["Alice <alice@example.com>"]);
        assert_eq!(envelope.to, vec!["Bob <bob@example.com>"]);
        assert_eq!(envelope.date.as_deref(), Some("2021-04-03T15:13:53Z"));
        assert_eq!(envelope.message_id.as_deref(), Some("<msg7@example.com>"));
        assert!(envelope.cc.is_empty());
    }

    #[test]
    fn envelope_line_limit_is_above_the_default_imap_line() {
        let prefix = b"* 1 FETCH (UID 1 FLAGS () ENVELOPE (";
        assert!(line_limit_for_prefix(prefix) > MAX_LINE_BYTES);
        assert!(line_limit_for_prefix(b" ENVELOPE (") > MAX_LINE_BYTES);
        assert_eq!(
            line_limit_for_prefix(b"* OK [UIDVALIDITY 1] the UIDs of this mailbox are valid"),
            MAX_LINE_BYTES
        );
        let many = "((NIL NIL \"user\" \"example.com\"))".repeat(3_000);
        assert!(many.len() > MAX_LINE_BYTES);
        assert!(many.len() < MAX_ENVELOPE_LINE_BYTES);
    }

    #[test]
    fn a_folder_name_that_cannot_be_decoded_is_shown_as_it_came() {
        for (sent, shown) in [("Foo&-Bar", "Foo&Bar"), ("Foo&Bar", "Foo&Bar")] {
            let item = UntaggedItem {
                lines: vec![format!(r#"* LIST () "/" "{sent}""#)],
                literals: Vec::new(),
            };
            assert_eq!(parse_list_item(&item).unwrap().name, shown);
        }
    }
}
