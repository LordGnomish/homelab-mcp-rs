use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use mail_parser::{Address, HeaderValue, MessageParser};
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

const MAX_LINE_BYTES: usize = 64 * 1024;
/// SEARCH responses list matching UIDs on one line. A large mailbox can exceed
/// `MAX_LINE_BYTES`; keep a higher bounded cap so listing/search stay usable
/// without accepting unbounded IMAP lines.
const MAX_SEARCH_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_LITERAL_BYTES: usize = 25 * 1024 * 1024;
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
    /// True only if the message is no longer in the source mailbox.
    pub moved: bool,
    /// What the server answered if it refused the move.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MoveManyResult {
    pub source_mailbox: String,
    pub destination_mailbox: String,
    pub uid_validity: u32,
    pub requested_uids: Vec<u32>,
    /// No longer in the source mailbox.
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

fn modified_utf7_b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .trim_end_matches('=')
        .replace('/', ",")
}

fn modified_utf7_b64_decode(input: &str) -> Result<Vec<u8>, McpError> {
    if input.is_empty()
        || !input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b',')
    {
        return Err(utf7_err());
    }
    let mut padded = input.replace(',', "/");
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|_| utf7_err())
}

fn flush_utf7_run(run: &mut String, out: &mut String) {
    if run.is_empty() {
        return;
    }
    let mut bytes = Vec::with_capacity(run.len() * 2);
    for unit in run.encode_utf16() {
        bytes.extend_from_slice(&unit.to_be_bytes());
    }
    out.push('&');
    out.push_str(&modified_utf7_b64_encode(&bytes));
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
        let bytes = modified_utf7_b64_decode(&b64)?;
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

#[derive(Debug, Clone)]
enum ImapVal {
    Nil,
    Atom(String),
    Str(String),
    List(Vec<ImapVal>),
}

impl ImapVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Atom(s) | Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_usize(&self) -> Option<usize> {
        self.as_str()?.parse().ok()
    }
}

fn skip_imap_ws(input: &str, i: &mut usize) {
    while let Some(ch) = input[*i..].chars().next() {
        if ch == ' ' || ch == '\t' {
            *i += ch.len_utf8();
        } else {
            break;
        }
    }
}

fn parse_imap_quoted_at(input: &str, i: &mut usize) -> Option<String> {
    let mut chars = input[*i..].chars();
    if chars.next()? != '"' {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    let mut escaped = false;
    for ch in chars {
        *i += ch.len_utf8();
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

fn parse_imap_value(input: &str, i: &mut usize) -> Option<ImapVal> {
    skip_imap_ws(input, i);
    let rest = input.get(*i..)?;
    let first = rest.chars().next()?;
    if first == '(' {
        *i += 1;
        let mut items = Vec::new();
        loop {
            skip_imap_ws(input, i);
            if input.get(*i..)?.starts_with(')') {
                *i += 1;
                return Some(ImapVal::List(items));
            }
            items.push(parse_imap_value(input, i)?);
        }
    }
    if first == '"' {
        return parse_imap_quoted_at(input, i).map(ImapVal::Str);
    }
    let start = *i;
    while let Some(ch) = input[*i..].chars().next() {
        if ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '!' | '#'
                    | '$'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '.'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
                    | '@'
            )
        {
            *i += ch.len_utf8();
        } else {
            break;
        }
    }
    if *i == start {
        return None;
    }
    let atom = input[start..*i].to_string();
    if atom.eq_ignore_ascii_case("NIL") {
        Some(ImapVal::Nil)
    } else {
        Some(ImapVal::Atom(atom))
    }
}

fn parse_imap_list_at(input: &str, start: usize) -> Option<ImapVal> {
    let mut i = start;
    parse_imap_value(input, &mut i)
}

fn imap_param_map(val: &ImapVal) -> Vec<(String, String)> {
    let ImapVal::List(items) = val else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < items.len() {
        if let (Some(k), Some(v)) = (items[i].as_str(), items[i + 1].as_str()) {
            out.push((k.to_string(), v.to_string()));
        }
        i += 2;
    }
    out
}

fn param_lookup<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[derive(Debug, Clone)]
struct BodyLeaf {
    media_type: String,
    subtype: String,
    charset: Option<String>,
    encoding: String,
    size_bytes: usize,
    filename: Option<String>,
    attachment: bool,
}

#[derive(Debug, Clone)]
enum BodyNode {
    Leaf(BodyLeaf),
    Multipart { parts: Vec<BodyNode> },
}

fn parse_disposition(val: Option<&ImapVal>) -> (bool, Option<String>) {
    let Some(ImapVal::List(items)) = val else {
        return (false, None);
    };
    let kind = items.first().and_then(ImapVal::as_str).unwrap_or("");
    let attachment = kind.eq_ignore_ascii_case("ATTACHMENT");
    let filename = items
        .get(1)
        .map(imap_param_map)
        .and_then(|params| param_lookup(&params, "FILENAME").map(ToString::to_string));
    (attachment, filename)
}

fn parse_body_node(val: &ImapVal) -> Option<BodyNode> {
    let ImapVal::List(items) = val else {
        return None;
    };
    if items.is_empty() {
        return None;
    }
    if items.iter().all(|item| matches!(item, ImapVal::List(_)))
        || (items.len() >= 2
            && items[..items.len() - 1]
                .iter()
                .all(|item| matches!(item, ImapVal::List(_)))
            && items.last().and_then(ImapVal::as_str).is_some())
    {
        let mut parts = Vec::new();
        for item in items {
            if matches!(item, ImapVal::List(_)) {
                parts.push(parse_body_node(item)?);
            } else {
                break;
            }
        }
        if !parts.is_empty() {
            return Some(BodyNode::Multipart { parts });
        }
    }

    let media_type = items.first()?.as_str()?.to_ascii_uppercase();
    let subtype = items.get(1)?.as_str()?.to_ascii_uppercase();
    let params = items.get(2).map(imap_param_map).unwrap_or_default();
    let encoding = items
        .get(5)
        .and_then(ImapVal::as_str)
        .unwrap_or("7BIT")
        .to_ascii_uppercase();
    let size_bytes = items.get(6).and_then(ImapVal::as_usize).unwrap_or(0);
    let is_text = media_type == "TEXT";
    let ext_base = if media_type == "MESSAGE" && subtype == "RFC822" {
        9
    } else if is_text {
        8
    } else {
        7
    };
    let (disp_attach, disp_name) = parse_disposition(items.get(ext_base + 1));
    let filename = disp_name.or_else(|| param_lookup(&params, "NAME").map(ToString::to_string));
    let attachment = disp_attach || !is_text;
    Some(BodyNode::Leaf(BodyLeaf {
        media_type,
        subtype,
        charset: param_lookup(&params, "CHARSET").map(ToString::to_string),
        encoding,
        size_bytes,
        filename,
        attachment,
    }))
}

fn collect_body_leaves(node: &BodyNode, prefix: &str, out: &mut Vec<(String, BodyLeaf)>) {
    match node {
        BodyNode::Leaf(leaf) => {
            let part = if prefix.is_empty() {
                "1".to_string()
            } else {
                prefix.to_string()
            };
            out.push((part, leaf.clone()));
        }
        BodyNode::Multipart { parts } => {
            for (idx, child) in parts.iter().enumerate() {
                let part = if prefix.is_empty() {
                    (idx + 1).to_string()
                } else {
                    format!("{prefix}.{}", idx + 1)
                };
                collect_body_leaves(child, &part, out);
            }
        }
    }
}

fn extract_bodystructure(meta: &str) -> Option<BodyNode> {
    let upper = meta.to_ascii_uppercase();
    let idx = upper.find("BODYSTRUCTURE ")?;
    let start = meta[idx + 14..].find('(')? + idx + 14;
    parse_body_node(&parse_imap_list_at(meta, start)?)
}

fn sanitize_mime_token(value: &str, fallback: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        value.to_string()
    } else {
        fallback.to_string()
    }
}

fn decode_text_part(leaf: &BodyLeaf, raw: &[u8]) -> Option<String> {
    let media = sanitize_mime_token(&leaf.media_type, "TEXT");
    let subtype = sanitize_mime_token(&leaf.subtype, "PLAIN");
    let encoding = sanitize_mime_token(&leaf.encoding, "7BIT");
    let charset = sanitize_mime_token(leaf.charset.as_deref().unwrap_or("UTF-8"), "UTF-8");
    let mut synthetic = format!(
        "Content-Type: {media}/{subtype}; charset=\"{charset}\"\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n"
    )
    .into_bytes();
    synthetic.extend_from_slice(raw);
    let parsed = MessageParser::default().parse(&synthetic)?;
    if leaf.subtype.eq_ignore_ascii_case("HTML") {
        parsed
            .body_html(0)
            .map(|html| html.into_owned())
            .or_else(|| parsed.body_text(0).map(|text| text.into_owned()))
    } else {
        parsed
            .body_text(0)
            .map(|text| text.into_owned())
            .or_else(|| parsed.body_html(0).map(|html| html.into_owned()))
    }
}

fn attachment_from_leaf(leaf: &BodyLeaf) -> AttachmentMeta {
    AttachmentMeta {
        filename: leaf
            .filename
            .clone()
            .unwrap_or_else(|| "unnamed-attachment".to_string()),
        mime_type: format!(
            "{}/{}",
            leaf.media_type.to_ascii_lowercase(),
            leaf.subtype.to_ascii_lowercase()
        ),
        size_bytes: leaf.size_bytes,
    }
}

fn is_body_text_leaf(leaf: &BodyLeaf) -> bool {
    !leaf.attachment
        && leaf.media_type == "TEXT"
        && (leaf.subtype == "PLAIN" || leaf.subtype == "HTML")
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
        let quoted = Self::encode_mailbox_arg(mailbox)?;
        let resp = self.command(&format!(r#"LIST "" {quoted}"#)).await?;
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
        let cmd = format!(
            "UID FETCH {uid_set} (UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
        );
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
        let cmd = format!(
            "UID FETCH {uid} (UID FLAGS INTERNALDATE RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER])"
        );
        let resp = self.command(&cmd).await?;
        let Some(item) = resp.untagged.iter().find(|item| {
            item.lines
                .join(" ")
                .to_ascii_uppercase()
                .contains(" FETCH ")
        }) else {
            return Err(McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{mailbox}'"
            )));
        };
        let meta = item.lines.join(" ");
        if parse_fetch_uid(&meta) != Some(uid) {
            return Err(McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{mailbox}'"
            )));
        }
        let structure = extract_bodystructure(&meta).ok_or_else(|| {
            upstream_err("IMAP FETCH did not return a usable BODYSTRUCTURE".to_string())
        })?;
        let mut leaves = Vec::new();
        collect_body_leaves(&structure, "", &mut leaves);

        let text_part = leaves
            .iter()
            .find(|(_, leaf)| is_body_text_leaf(leaf) && leaf.subtype == "PLAIN")
            .or_else(|| {
                leaves
                    .iter()
                    .find(|(_, leaf)| is_body_text_leaf(leaf) && leaf.subtype == "HTML")
            })
            .map(|(part, leaf)| (part.clone(), leaf.clone()));

        let mut text_bytes = Vec::new();
        if let Some((part, _)) = &text_part {
            let part_cmd = format!("UID FETCH {uid} (BODY.PEEK[{part}])");
            let part_resp = self.command(&part_cmd).await?;
            if let Some(part_item) = part_resp
                .untagged
                .iter()
                .find(|part_item| parse_fetch_uid(&part_item.lines.join(" ")) == Some(uid))
            {
                if let Some(bytes) = part_item.literals.first() {
                    text_bytes = bytes.clone();
                }
            }
        }

        parse_fetch_full(
            mailbox,
            uid,
            uid_validity,
            item,
            FetchedText {
                leaves: &leaves,
                text_leaf: text_part.as_ref().map(|(_, leaf)| leaf),
                text_bytes: &text_bytes,
                max_body_bytes,
            },
        )
        .ok_or_else(|| {
            McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{mailbox}'"
            ))
        })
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

    /// Moves one message with the same check afterwards as the batch move.
    pub async fn move_message(
        &mut self,
        source_mailbox: &str,
        uid: u32,
        uid_validity: u32,
        destination_mailbox: &str,
    ) -> Result<MoveResult, McpError> {
        let result = self
            .move_messages(source_mailbox, &[uid], uid_validity, destination_mailbox)
            .await?;
        Ok(MoveResult {
            source_mailbox: result.source_mailbox,
            destination_mailbox: result.destination_mailbox,
            uid,
            uid_validity,
            moved: result.moved,
            error: result.error,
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
        self.command(&format!("UID MOVE {uid_set} {dest_quoted}"))
            .await?;
        let after = self.command(&format!("UID FETCH {uid_set} (UID)")).await?;
        Ok(fetched_uids(&after, chunk))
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

    let wire_name = if after_delim.starts_with('{') && !item.literals.is_empty() {
        String::from_utf8_lossy(&item.literals[0]).to_string()
    } else if after_delim.starts_with('"') {
        unescape_imap_quoted(after_delim)?
    } else {
        after_delim.trim().to_string()
    };

    if wire_name.is_empty() {
        return None;
    }
    let name = decode_imap_utf7(&wire_name).ok()?;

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

fn header_bytes_for_parse(raw: &[u8]) -> Vec<u8> {
    let mut headers = raw.to_vec();
    if !headers.windows(4).any(|w| w == b"\r\n\r\n") {
        if !headers.ends_with(b"\r\n") {
            headers.extend_from_slice(b"\r\n");
        }
        headers.extend_from_slice(b"\r\n");
    }
    headers
}

struct FetchedText<'a> {
    leaves: &'a [(String, BodyLeaf)],
    text_leaf: Option<&'a BodyLeaf>,
    text_bytes: &'a [u8],
    max_body_bytes: usize,
}

fn parse_fetch_full(
    mailbox: &str,
    requested_uid: u32,
    uid_validity: u32,
    item: &UntaggedItem,
    fetched: FetchedText<'_>,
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

    let raw_headers = header_bytes_for_parse(item.literals.first()?);
    let parsed = MessageParser::default().parse(&raw_headers)?;

    let (raw_body, body_source) = match fetched.text_leaf {
        Some(leaf) if leaf.subtype == "PLAIN" => (
            decode_text_part(leaf, fetched.text_bytes).unwrap_or_default(),
            "text/plain".to_string(),
        ),
        Some(leaf) if leaf.subtype == "HTML" => {
            let html = decode_text_part(leaf, fetched.text_bytes).unwrap_or_default();
            (strip_html_to_text(&html), "text/html_stripped".to_string())
        }
        _ => (String::new(), "empty".to_string()),
    };
    let (body_text, body_truncated) = truncate_utf8(&raw_body, fetched.max_body_bytes);

    let in_reply_to = match parsed.in_reply_to() {
        HeaderValue::Text(s) => Some(s.to_string()),
        HeaderValue::TextList(list) => list.first().map(ToString::to_string),
        _ => None,
    };

    let attachments = fetched
        .leaves
        .iter()
        .filter(|(_, leaf)| leaf.attachment || !is_body_text_leaf(leaf))
        .map(|(_, leaf)| attachment_from_leaf(leaf))
        .collect();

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

    #[test]
    fn bodystructure_selects_text_parts_and_skips_attachments() {
        let mixed = r#"BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 46 1)("APPLICATION" "PDF" ("NAME" "invoice.pdf") NIL NIL "BASE64" 12 NIL ("ATTACHMENT" ("FILENAME" "invoice.pdf"))) "MIXED")"#;
        let node = extract_bodystructure(mixed).expect("mixed structure");
        let mut leaves = Vec::new();
        collect_body_leaves(&node, "", &mut leaves);
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[0].0, "1");
        assert!(is_body_text_leaf(&leaves[0].1));
        assert_eq!(leaves[1].0, "2");
        assert!(leaves[1].1.attachment);
        assert_eq!(leaves[1].1.filename.as_deref(), Some("invoice.pdf"));

        let html = r#"BODYSTRUCTURE ("TEXT" "HTML" ("CHARSET" "utf-8") NIL NIL "7BIT" 102 4)"#;
        let node = extract_bodystructure(html).expect("html structure");
        let mut leaves = Vec::new();
        collect_body_leaves(&node, "", &mut leaves);
        assert_eq!(leaves[0].0, "1");
        assert_eq!(leaves[0].1.subtype, "HTML");
        assert!(is_body_text_leaf(&leaves[0].1));
    }
}
