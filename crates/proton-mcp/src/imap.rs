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
/// ENVELOPE names every receiver of a mail on one line, 128 KiB are about 2,000 with their names.
const MAX_ENVELOPE_LINE_BYTES: usize = 128 * 1024;
/// More people are not shown in one field of a mail. A list has up to 50 mails, and in memory a
/// short address takes ten times as much as on the line.
const MAX_PEOPLE: usize = 3_000;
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
    /// The header is longer than this server reads. Receivers or more are missing here.
    pub headers_truncated: bool,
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
    #[serde(flatten)]
    pub summary: MessageSummary,
    pub cc: Vec<String>,
    pub reply_to: Vec<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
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

/// Refuses a line that is too long, but cuts an ENVELOPE: its sender decides how long it gets, and
/// one mail may not hide all others. The backslash at the end says that it was cut. No whole line
/// ends with one, and a line that does cannot announce a literal.
fn keep_to_limit(line: &mut Vec<u8>) -> Result<(), McpError> {
    let words: Vec<&[u8]> = line.splitn(7, |byte| *byte == b' ').collect();
    let (limit, may_be_cut) = match words.as_slice() {
        [b"*", b"SEARCH", ..] => (MAX_SEARCH_LINE_BYTES, false),
        [_, _, b"FETCH", _, _, b"BODYSTRUCTURE", ..] => (MAX_STRUCTURE_LINE_BYTES, false),
        [_, _, b"FETCH", ..] => (MAX_ENVELOPE_LINE_BYTES, true),
        _ => (MAX_LINE_BYTES, false),
    };
    if line.len() > limit {
        if !may_be_cut {
            return Err(upstream_err(
                "IMAP response line exceeded maximum allowed size".to_string(),
            ));
        }
        line.truncate(limit);
        line.push(b'\\');
    }
    Ok(())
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
            let end = available.iter().position(|&b| b == b'\n');
            let used = end.map_or(available.len(), |at| at + 1);
            buf.extend_from_slice(&available[..used]);
            reader.consume(used);
            keep_to_limit(&mut buf)?;
            if end.is_some() {
                break;
            }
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
    fetch_answers(resp)
        .filter_map(|(_, answer)| {
            let date = param(&answer, "INTERNALDATE");
            let uid = uid_in(&answer)?;
            (!date.is_empty()).then(|| (internal_date_seconds(date), uid))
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
/// this is a loop with a limit and not a recursion. If the line was cut, all lists end there,
/// without the value that is not complete.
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
        } else if input.is_empty() || input.starts_with(')') {
            let done = open.pop()?;
            if open.is_empty() {
                return Some(done);
            }
            input = input.get(1..).unwrap_or_default();
            ImapVal::List(done)
        } else {
            let read = if input.starts_with('"') {
                unescape_imap_quoted(input)
            } else {
                input.find([' ', '(', ')']).map(|end| {
                    let (word, rest) = input.split_at(end);
                    (if word == "NIL" { "" } else { word }.to_string(), rest)
                })
            };
            let Some((text, rest)) = read else {
                input = "";
                continue;
            };
            input = rest;
            ImapVal::Text(text)
        };
        open.last_mut()?.push(value);
    }
}

/// The place of the value of `key` in a list of names and values, or the end of the list.
fn place_of(list: &[ImapVal], key: &str) -> usize {
    let mut names = (0..list.len()).step_by(2);
    let found = names.find(|at| text_at(list, *at) == key);
    found.map_or(list.len(), |at| at + 1)
}

/// The value of `key` in a list of names and values.
fn param<'a>(list: &'a [ImapVal], key: &str) -> &'a str {
    text_at(list, place_of(list, key))
}

/// The FETCH answers as names and values in turn. What a sender wrote is always a value there and
/// never taken for a name. A literal stands there as `{n}`.
fn fetch_answers(resp: &CommandResponse) -> impl Iterator<Item = (&UntaggedItem, Vec<ImapVal>)> {
    resp.untagged.iter().filter_map(|item| {
        let line = item.lines.join(" ");
        let list = line.split_once(" FETCH ")?.1;
        Some((item, parse_imap_list(list)?))
    })
}

fn uid_in(answer: &[ImapVal]) -> Option<u32> {
    param(answer, "UID").parse().ok()
}

fn flags_in(answer: &[ImapVal]) -> Vec<String> {
    let flags = list_at(answer, place_of(answer, "FLAGS"));
    let names = (0..flags.len()).map(|at| text_at(flags, at));
    names.map(ToString::to_string).collect()
}

/// The answer about this mail that has `name`. A server may add lines about other messages at any
/// time, they do not count.
fn answer_for<'a>(
    resp: &'a CommandResponse,
    uid: u32,
    name: &str,
) -> Option<(&'a UntaggedItem, Vec<ImapVal>)> {
    fetch_answers(resp)
        .find(|(_, answer)| uid_in(answer) == Some(uid) && place_of(answer, name) < answer.len())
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
            filename: match decode_words(name) {
                name if name.is_empty() => "unnamed-attachment".to_string(),
                name => name,
            },
            mime_type,
            size_bytes,
        },
    });
}

/// Bridge passes on encoded words as they are, in a subject, in the name of a file, and in the
/// name of a person if it stands in quotes.
fn decode_words(text: &str) -> String {
    if !text.contains("=?") {
        return text.to_string();
    }
    // A line end in the text would end the header.
    let header = format!("Subject: {}\r\n\r\n", text.replace(['\r', '\n'], " "));
    let parsed = MessageParser::default().parse(&header);
    let decoded = parsed.as_ref().and_then(|mail| mail.subject());
    decoded.unwrap_or_default().to_string()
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
        // Bridge reads `Inbox` in the name of a LIST as `INBOX`, also below another folder, so it
        // does not find `Folders/Inbox` by its name. The full list has every folder.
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
        let resp = self
            .command(&format!("UID FETCH {uid_set} {SUMMARY}"))
            .await?;
        // In the order of `uids`, without lines about other messages.
        let mut summaries = Vec::new();
        for (item, answer) in fetch_answers(&resp) {
            if let Some(s) = parse_fetch_summary(mailbox, uid_validity, item, &answer) {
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
        // The same question as in a list, so every tool shows the same.
        let resp = self.command(&format!("UID FETCH {uid} {SUMMARY}")).await?;
        let mail = answer_for(&resp, uid, "ENVELOPE").and_then(|(item, answer)| {
            let summary = parse_fetch_summary(mailbox, uid_validity, item, &answer)?;
            let envelope = list_at(&answer, place_of(&answer, "ENVELOPE"));
            Some(FullMessage {
                summary,
                cc: addresses(envelope, 6),
                reply_to: addresses(envelope, 4),
                message_id: first_id(text_at(envelope, 9)),
                in_reply_to: first_id(text_at(envelope, 8)),
                body_text: String::new(),
                body_source: "empty".to_string(),
                body_truncated: false,
                attachments: Vec::new(),
            })
        });
        let mut mail = mail.ok_or_else(|| {
            McpError::Validation(format!(
                "Message UID {uid} not found in mailbox '{mailbox}'"
            ))
        })?;

        let cmd = format!("UID FETCH {uid} (UID BODYSTRUCTURE)");
        let resp = self.command(&cmd).await?;
        let (_, structure) = answer_for(&resp, uid, "BODYSTRUCTURE").ok_or_else(|| {
            upstream_err("The structure of this mail is too deep or cannot be read".to_string())
        })?;
        let structure = list_at(&structure, place_of(&structure, "BODYSTRUCTURE"));
        let mut leaves = Vec::new();
        collect_body_leaves(structure, "", false, &mut leaves);

        // Bridge puts the text of the mail first. A text behind it is a file or a footer.
        let shown = leaves.iter().position(|leaf| leaf.readable);
        if let Some(leaf) = shown.map(|at| &leaves[at]) {
            let cmd = format!(
                "UID FETCH {uid} (UID BODY.PEEK[{}]<0.{MAX_TEXT_PART_BYTES}>)",
                leaf.number
            );
            let resp = self.command(&cmd).await?;
            let answer = answer_for(&resp, uid, &format!("BODY[{}]<0>", leaf.number));
            let raw = answer
                .and_then(|(item, _)| item.literals.first())
                .ok_or_else(|| upstream_err("IMAP FETCH did not return the text".to_string()))?;
            let mut text = decode_text_part(leaf, raw);
            mail.body_source = leaf.file.mime_type.clone();
            if mail.body_source == "text/html" {
                text = strip_html_to_text(&text);
                mail.body_source.push_str("_stripped");
            }
            (mail.body_text, mail.body_truncated) = truncate_utf8(&text, max_body_bytes);
            mail.body_truncated |= raw.len() >= MAX_TEXT_PART_BYTES;
        }
        for (at, leaf) in leaves.into_iter().enumerate() {
            if Some(at) != shown && !(leaf.readable && leaf.alternative) {
                mail.attachments.push(leaf.file);
            }
        }
        Ok(mail)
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
        let (_, answer) = answer_for(&resp, uid, "FLAGS")
            .ok_or_else(|| no_answer(format!("no flags were reported for message UID {uid}")))?;
        Ok(flags_in(&answer))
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
        if fetched_uids(&exists, &[uid]).is_empty() {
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

/// Reads the quoted string at the start of `raw`. Returns it and what follows. Bridge writes it
/// as Go does: a tab is `\t`, a no-break space `\u00a0` and a byte that is no letter `\xfc`.
fn unescape_imap_quoted(raw: &str) -> Option<(String, &str)> {
    let mut rest = raw.strip_prefix('"')?;
    let mut out = Vec::new();
    loop {
        let (text, end) = rest.split_at(rest.find(['"', '\\'])?);
        out.extend_from_slice(text.as_bytes());
        if let Some(rest) = end.strip_prefix('"') {
            return Some((String::from_utf8_lossy(&out).into_owned(), rest));
        }
        let kind = end[1..].chars().next()?;
        rest = &end[1 + kind.len_utf8()..];
        let digits = match kind {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => 0,
        };
        let code = match digits {
            // `\a`, `\b`, `\t`, `\n`, `\v`, `\f` and `\r` are the codes 7 to 13.
            0 => "abtnvfr".find(kind).map_or(kind as u32, |at| at as u32 + 7),
            _ => u32::from_str_radix(rest.get(..digits)?, 16).ok()?,
        };
        rest = &rest[digits..];
        if kind == 'x' {
            out.push(code as u8);
        } else {
            out.extend(char::from_u32(code)?.to_string().bytes());
        }
    }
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
    let mut uids: Vec<u32> = fetch_answers(resp)
        .filter_map(|(_, answer)| uid_in(&answer))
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

/// The people in one field of an ENVELOPE, each written as `(name NIL mailbox host)`.
fn addresses(envelope: &[ImapVal], field: usize) -> Vec<String> {
    let mut out = Vec::new();
    for person in list_at(envelope, field).iter().take(MAX_PEOPLE) {
        // The last one has fewer values if the line was cut in it.
        let ImapVal::List(person) = person else {
            continue;
        };
        if person.len() < 4 {
            continue;
        }
        let address = match (text_at(person, 2), text_at(person, 3)) {
            // Bridge leaves out an address that it cannot split at one `@`. A name alone could
            // look like one.
            ("", "") => "address not readable".to_string(),
            (mailbox, host) => format!("{mailbox}@{host}"),
        };
        out.push(match decode_words(text_at(person, 0)).trim() {
            "" => address,
            name => format!("{name} <{address}>"),
        });
    }
    out
}

/// The date as RFC 3339. It stays as Bridge has it if that is not certain: the mail parser takes
/// EST and every other name of a time zone for UTC.
fn mail_date(raw: &str) -> Option<String> {
    // The last word, without a remark in brackets.
    let zone = raw.split('(').next()?.trim_end().rsplit(' ').next()?;
    let utc = ["+0000", "-0000", "GMT", "UT", "UTC"].contains(&zone);
    let date = mail_parser::DateTime::parse_rfc822(raw)
        .filter(|date| date.is_valid() && (utc || date.tz_hour > 0 || date.tz_minute > 0));
    let text = date.map_or(raw.to_string(), |date| date.to_rfc3339());
    (!text.is_empty()).then_some(text)
}

/// The first id in the line, in brackets as `proton_create_draft` takes it.
fn first_id(raw: &str) -> Option<String> {
    let id = raw.split('>').next()?.rsplit('<').next()?.trim();
    (!id.is_empty()).then(|| format!("<{id}>"))
}

/// Every tool asks this about a mail, and `parse_fetch_summary` reads the answer for all of them.
const SUMMARY: &str = "(UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)";

fn parse_fetch_summary(
    mailbox: &str,
    uid_validity: u32,
    item: &UntaggedItem,
    answer: &[ImapVal],
) -> Option<MessageSummary> {
    let envelope = match answer.get(place_of(answer, "ENVELOPE")) {
        Some(ImapVal::List(envelope)) => envelope,
        _ => return None,
    };
    let from = addresses(envelope, 2);
    let subject = match decode_words(text_at(envelope, 1)) {
        // If Bridge cannot read a line of the header, it says NIL for everything.
        text if text.is_empty() && from.is_empty() => "(header not readable)".to_string(),
        text if text.is_empty() => "(no subject)".to_string(),
        text => text,
    };
    let cut = item.lines[0].ends_with('\\');
    let too_many = |at| list_at(envelope, at).len() > MAX_PEOPLE;
    let flags = flags_in(answer);
    let internal_date = param(answer, "INTERNALDATE");

    Some(MessageSummary {
        uid: uid_in(answer)?,
        uid_validity,
        mailbox: mailbox.to_string(),
        subject,
        from,
        to: addresses(envelope, 5),
        headers_truncated: cut || (0..envelope.len()).any(too_many),
        date: mail_date(text_at(envelope, 0)),
        internal_date: (!internal_date.is_empty()).then(|| internal_date.to_string()),
        size_bytes: param(answer, "RFC822.SIZE").parse().ok(),
        seen: has_flag(&flags, "\\Seen"),
        flagged: has_flag(&flags, "\\Flagged"),
        flags,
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
    fn a_line_that_is_too_long_is_refused_and_an_envelope_is_cut() {
        for (start, limit) in [
            ("* SEARCH 1", MAX_SEARCH_LINE_BYTES),
            ("* 1 FETCH (UID 1 BODYSTRUCTURE (", MAX_STRUCTURE_LINE_BYTES),
            ("* OK ", MAX_LINE_BYTES),
        ] {
            let mut line = start.as_bytes().to_vec();
            line.resize(limit, b' ');
            assert!(keep_to_limit(&mut line).is_ok(), "{start}");
            line.push(b' ');
            assert!(keep_to_limit(&mut line).is_err(), "{start}");
        }

        // Wherever the cut falls, nobody is shown with half an address.
        let person = r#"("A very long name to fill the line {5}" NIL "user" "example.com")"#;
        for shift in 0..person.len() {
            let (subject, to) = ("s".repeat(shift), person.repeat(5_000));
            let line =
                format!(r#"* 1 FETCH (UID 1 ENVELOPE (NIL "{subject}" NIL NIL NIL ({to})))"#);
            let mut line = line.into_bytes();
            keep_to_limit(&mut line).unwrap();
            let line = String::from_utf8(line).unwrap();
            assert!(parse_trailing_literal_len(&line).is_none(), "{shift}");
            let resp = CommandResponse {
                untagged: vec![UntaggedItem {
                    lines: vec![line],
                    literals: Vec::new(),
                }],
                status_line: String::new(),
            };
            let (item, answer) = answer_for(&resp, 1, "ENVELOPE").unwrap();
            let mail = parse_fetch_summary("INBOX", 1, item, &answer).unwrap();
            assert!(mail.headers_truncated && mail.to.len() > 1_000, "{shift}");
            let whole = |to: &String| to.ends_with("line {5} <user@example.com>");
            assert!(mail.to.iter().all(whole), "{shift}");
        }
    }

    #[test]
    fn a_value_is_never_taken_for_a_name() {
        // Recorded from the IMAP server of Bridge for `application/pdf; name=x.pdf; a=name`.
        let params = parse_imap_list(r#"("a" "name" "name" "x.pdf")"#).unwrap();
        assert!(param(&params, "name") == "x.pdf");
    }

    #[test]
    fn encoded_words_are_decoded_wherever_they_stand() {
        for (text, want) in [
            (
                "=?utf-8?q?M=C3=BCller?= =?iso-8859-9?q?=FE?= x",
                "Müllerş x",
            ),
            (
                "two\r\nSubject: lines =?utf-8?b?w7w=?=",
                "two  Subject: lines ü",
            ),
            ("no such word \r\n ", "no such word \r\n "),
        ] {
            assert!(decode_words(text) == want, "{text}");
        }
    }

    #[test]
    fn a_date_that_is_not_certain_stays_as_bridge_has_it() {
        for (raw, want) in [
            ("22 Dec 2026 10:00:00 +0530", "2026-12-22T10:00:00+05:30"),
            ("22 Dec 2026 10:00:00 -0000 (x)", "2026-12-22T10:00:00Z"),
            ("22 Dec 2026 10:00:00 UT", "2026-12-22T10:00:00Z"),
            (
                "22 Dec 2026 05:00:00 EST (GMT-5)",
                "22 Dec 2026 05:00:00 EST (GMT-5)",
            ),
            ("22 Dec 2026 10:00:00", "22 Dec 2026 10:00:00"),
            ("45 Dec 2026 10:00:00 GMT", "45 Dec 2026 10:00:00 GMT"),
        ] {
            assert!(mail_date(raw).as_deref() == Some(want), "{raw}");
        }
        assert!(mail_date("").is_none());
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
