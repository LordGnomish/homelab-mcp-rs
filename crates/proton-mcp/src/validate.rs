use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use mail_parser::decoders::charsets::single_byte::decoder_cp1252;
use mcp_core::error::McpError;
use regex::{Captures, Regex};

/// Room for three levels of folders with 100 letters each.
pub const MAX_MAILBOX_LEN: usize = 1_000;
pub const MAX_SEARCH_TERM_LEN: usize = 200;
pub const MAX_SUBJECT_LEN: usize = 998;
pub const MAX_DRAFT_BODY_BYTES: usize = 512 * 1024;
pub const MAX_RECIPIENTS: usize = 50;
pub const MAX_LIST_LIMIT: usize = 50;
pub const DEFAULT_LIST_LIMIT: usize = 20;
pub const MAX_LIST_OFFSET: usize = 1_000_000;
pub const MAX_MOVE_UIDS: usize = 500;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

fn re_email() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
            .expect("valid email regex")
    })
}

fn re_message_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,128}@[A-Za-z0-9.-]{1,128}>$")
            .expect("valid message-id regex")
    })
}

/// Validate an IMAP mailbox name. The name is used as a quoted argument, so `*` and `%` are
/// letters of the name, not wildcards. Spaces at either end stay, because Bridge can list them.
/// Letters outside ASCII and tabs go out in the encoding of IMAP.
pub fn validate_mailbox(name: &str) -> Result<String, McpError> {
    if name.is_empty() || name.chars().count() > MAX_MAILBOX_LEN {
        return Err(McpError::Validation(format!(
            "mailbox must be 1..={MAX_MAILBOX_LEN} characters"
        )));
    }
    if name.contains(['\r', '\n', '\0']) {
        return Err(McpError::Validation(
            "mailbox must not contain CR, LF or NUL".to_string(),
        ));
    }
    Ok(name.to_string())
}

/// Validate an IMAP UID (RFC 3501 nz-number: 1..=u32::MAX).
pub fn validate_uid(uid: i64) -> Result<u32, McpError> {
    if uid < 1 || uid > u32::MAX as i64 {
        return Err(McpError::Validation(format!(
            "uid must be between 1 and {}",
            u32::MAX
        )));
    }
    Ok(uid as u32)
}

/// The UIDVALIDITY that came with a listed message, 1..=u32::MAX.
pub fn validate_uid_validity(value: i64) -> Result<u32, McpError> {
    validate_uid(value).map_err(|_| {
        McpError::Validation(format!("uid_validity must be between 1 and {}", u32::MAX))
    })
}

/// Validate bounded pagination limit (1..=max).
pub fn validate_limit(limit: Option<i64>, default: usize, max: usize) -> Result<usize, McpError> {
    match limit {
        None => Ok(default),
        Some(n) if n >= 1 && (n as usize) <= max => Ok(n as usize),
        Some(_) => Err(McpError::Validation(format!(
            "limit must be between 1 and {max}"
        ))),
    }
}

/// Validate bounded pagination offset (0..=MAX_LIST_OFFSET).
pub fn validate_offset(offset: Option<i64>) -> Result<usize, McpError> {
    match offset {
        None => Ok(0),
        Some(n) if n >= 0 && (n as usize) <= MAX_LIST_OFFSET => Ok(n as usize),
        Some(_) => Err(McpError::Validation(format!(
            "offset must be between 0 and {MAX_LIST_OFFSET}"
        ))),
    }
}

/// Validate a batch of IMAP UIDs: non-empty, at most `MAX_MOVE_UIDS`, each a
/// valid nz-number. Duplicates are removed while preserving first-seen order.
pub fn validate_uid_batch(uids: &[i64]) -> Result<Vec<u32>, McpError> {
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
    let mut out = Vec::with_capacity(uids.len());
    for uid in uids {
        let valid = validate_uid(*uid)?;
        if !out.contains(&valid) {
            out.push(valid);
        }
    }
    Ok(out)
}

/// Validate and sanitize an IMAP search term (zero IMAP command injection).
/// Rejects CR, LF, NUL, and all control characters.
pub fn validate_search_term(field: &str, value: &str) -> Result<String, McpError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(McpError::Validation(format!(
            "'{field}' must not contain CR, LF, NUL, or control characters"
        )));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SEARCH_TERM_LEN {
        return Err(McpError::Validation(format!(
            "'{field}' must be 1..={MAX_SEARCH_TERM_LEN} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(McpError::Validation(format!(
            "'{field}' must not contain CR, LF, NUL, or control characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Format an ASCII string as a safe IMAP quoted string (`"..."`), escaping `\` and `"`.
/// Returns an error if the value contains non-ASCII or control characters.
pub fn format_imap_quoted(value: &str) -> Result<String, McpError> {
    if value.chars().any(|c| !c.is_ascii() || c.is_control()) {
        return Err(McpError::Validation(
            "IMAP quoted string must contain only printable ASCII characters".to_string(),
        ));
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

/// Validate an ISO date (`YYYY-MM-DD`) and convert it to RFC 3501 IMAP date format (`DD-Mon-YYYY`).
pub fn validate_iso_date_to_imap(field: &str, value: &str) -> Result<String, McpError> {
    let trimmed = value.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err(McpError::Validation(format!(
            "'{field}' must be in YYYY-MM-DD format"
        )));
    }
    let year: u32 = parts[0]
        .parse()
        .map_err(|_| McpError::Validation(format!("'{field}' has invalid year")))?;
    let month: u32 = parts[1]
        .parse()
        .map_err(|_| McpError::Validation(format!("'{field}' has invalid month")))?;
    let day: u32 = parts[2]
        .parse()
        .map_err(|_| McpError::Validation(format!("'{field}' has invalid day")))?;

    if !(1970..=2100).contains(&year) || !(1..=12).contains(&month) {
        return Err(McpError::Validation(format!(
            "'{field}' must be a valid calendar date (1970..=2100)"
        )));
    }
    let is_leap =
        (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0) || year.rem_euclid(400) == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if day < 1 || day > max_day {
        return Err(McpError::Validation(format!(
            "'{field}' day {day} is out of range for {year:04}-{month:02}"
        )));
    }
    Ok(format!(
        "{day:02}-{}-{year:04}",
        MONTHS[(month - 1) as usize]
    ))
}

/// Validate a single RFC 5322 email address (strictly rejecting CR/LF/control/header syntax).
/// Each value is exactly one address: no lists, display names, or angle brackets.
pub fn validate_email_address(field: &str, raw: &str) -> Result<String, McpError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(McpError::Validation(format!(
            "'{field}' must be exactly one email address"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 {
        return Err(McpError::Validation(format!(
            "'{field}' must be a valid email address (1..=254 chars)"
        )));
    }
    // Bridge drops the whole line of receivers if a piece between two dots is empty. A piece
    // that starts with `=` can be an encoded word, which Bridge reads as another address.
    let local = trimmed.split('@').next().unwrap_or_default();
    let readable = |piece: &str| !piece.is_empty() && !piece.starts_with('=');
    if !re_email().is_match(trimmed) || !local.split('.').all(readable) {
        return Err(McpError::Validation(format!(
            "'{field}' must be exactly one email address, not '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a list of email addresses. Each entry is exactly one address.
pub fn validate_email_list(
    field: &str,
    addrs: &[String],
    required: bool,
) -> Result<Vec<String>, McpError> {
    if required && addrs.is_empty() {
        return Err(McpError::Validation(format!(
            "'{field}' must contain at least one recipient email address"
        )));
    }
    if addrs.len() > MAX_RECIPIENTS {
        return Err(McpError::Validation(format!(
            "'{field}' cannot exceed {MAX_RECIPIENTS} recipients"
        )));
    }
    let mut out = Vec::with_capacity(addrs.len());
    for addr in addrs {
        out.push(validate_email_address(field, addr)?);
    }
    Ok(out)
}

/// Validate a single-line RFC 5322 header value (rejects CR, LF, NUL, control characters).
pub fn validate_header_value(field: &str, value: &str, max_len: usize) -> Result<String, McpError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(McpError::Validation(format!(
            "'{field}' must not contain CR, LF, NUL, or control characters"
        )));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(McpError::Validation(format!(
            "'{field}' must be 1..={max_len} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(McpError::Validation(format!(
            "'{field}' must not contain CR, LF, NUL, or control characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate an optional RFC 5322 Message-ID (`<local@domain>`).
pub fn validate_message_id(field: &str, value: &str) -> Result<String, McpError> {
    let trimmed = value.trim();
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || !re_message_id().is_match(trimmed)
    {
        return Err(McpError::Validation(format!(
            "'{field}' must be a valid RFC 5322 Message-ID like <id@domain>"
        )));
    }
    Ok(trimmed.to_string())
}

/// Encode a validated subject line using RFC 2047 UTF-8 Base64 if it contains non-ASCII characters.
fn encode_rfc2047_if_needed(value: &str) -> String {
    if value.is_ascii() {
        value.to_string()
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
        format!("=?UTF-8?B?{encoded}?=")
    }
}

/// Format current UTC time as an RFC 2822 / RFC 5322 Date header value.
pub fn utc_now_rfc2822() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let dow = WEEKDAYS[days.rem_euclid(7) as usize];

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

    let mon = MONTHS[(month - 1) as usize];
    format!("{dow}, {day:02} {mon} {year:04} {hour:02}:{minute:02}:{second:02} +0000")
}

/// Build a strictly validated RFC 5322 draft email ready for IMAP `APPEND`.
/// Rejects header injection (CR/LF/NUL/control chars) in all header fields.
pub fn build_rfc5322_draft(
    from: &str,
    to: &[String],
    cc: &[String],
    subject: &str,
    body: &str,
    in_reply_to: Option<&str>,
) -> Result<Vec<u8>, McpError> {
    let valid_from = validate_email_address("from", from)?;
    let valid_to = validate_email_list("to", to, true)?;
    let valid_cc = validate_email_list("cc", cc, false)?;
    let valid_subject = validate_header_value("subject", subject, MAX_SUBJECT_LEN)?;
    let valid_in_reply_to = match in_reply_to {
        Some(v) if !v.trim().is_empty() => Some(validate_message_id("in_reply_to", v)?),
        _ => None,
    };

    if body.len() > MAX_DRAFT_BODY_BYTES {
        return Err(McpError::Validation(format!(
            "body cannot exceed {MAX_DRAFT_BODY_BYTES} bytes"
        )));
    }
    if body.contains('\0') {
        return Err(McpError::Validation(
            "body must not contain NUL bytes".to_string(),
        ));
    }

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let msg_id = format!(
        "<draft-{now_nanos:x}.{}@proton-mcp.local>",
        std::process::id()
    );

    let mut headers = Vec::with_capacity(10);
    headers.push(format!("From: {valid_from}"));
    headers.push(format!("To: {}", valid_to.join(", ")));
    if !valid_cc.is_empty() {
        headers.push(format!("Cc: {}", valid_cc.join(", ")));
    }
    headers.push(format!(
        "Subject: {}",
        encode_rfc2047_if_needed(&valid_subject)
    ));
    headers.push(format!("Date: {}", utc_now_rfc2822()));
    headers.push(format!("Message-ID: {msg_id}"));
    if let Some(reply_id) = valid_in_reply_to {
        headers.push(format!("In-Reply-To: {reply_id}"));
        headers.push(format!("References: {reply_id}"));
    }
    headers.push("MIME-Version: 1.0".to_string());
    headers.push(r#"Content-Type: text/plain; charset="utf-8""#.to_string());
    headers.push("Content-Transfer-Encoding: base64".to_string());

    // Defense-in-depth: guarantee no individual header line contains CR or LF.
    for line in &headers {
        if line.contains('\r') || line.contains('\n') {
            return Err(McpError::Validation(
                "Header injection detected in draft headers".to_string(),
            ));
        }
    }

    // Normalize body line endings to CRLF and base64-encode wrapped at 76 columns.
    let normalized_body = body
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    let b64 = base64::engine::general_purpose::STANDARD.encode(normalized_body.as_bytes());
    let mut wrapped_body = String::with_capacity(b64.len() + (b64.len() / 76) * 2 + 2);
    for chunk in b64.as_bytes().chunks(76) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            wrapped_body.push_str(s);
            wrapped_body.push_str("\r\n");
        }
    }

    let mut raw = headers.join("\r\n");
    raw.push_str("\r\n\r\n");
    raw.push_str(&wrapped_body);
    Ok(raw.into_bytes())
}

pub const MAX_ATTACHMENT_BYTES: usize = 128 * 1024;
pub const MAX_ATTACHMENTS: usize = 5;

/// One receiver of a mail that waits for the owner.
#[derive(Debug, Clone)]
pub struct NamedAddress {
    pub name: String,
    pub address: String,
}

/// Read a list of receivers. Each entry is an address, or `{name, address}`.
pub fn validate_named_list(
    field: &str,
    args: &serde_json::Value,
    required: bool,
) -> Result<Vec<NamedAddress>, McpError> {
    let Some(value) = args.get(field) else {
        if required {
            return Err(McpError::Validation(format!(
                "'{field}' must contain at least one recipient"
            )));
        }
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(McpError::Validation(format!("'{field}' must be a list")));
    };
    if required && items.is_empty() {
        return Err(McpError::Validation(format!(
            "'{field}' must contain at least one recipient"
        )));
    }
    if items.len() > MAX_RECIPIENTS {
        return Err(McpError::Validation(format!(
            "'{field}' cannot exceed {MAX_RECIPIENTS} recipients"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(validate_named_one(field, item)?);
    }
    Ok(out)
}

fn validate_named_one(field: &str, item: &serde_json::Value) -> Result<NamedAddress, McpError> {
    if let Some(address) = item.as_str() {
        return Ok(NamedAddress {
            name: String::new(),
            address: validate_email_address(field, address)?,
        });
    }
    let Some(obj) = item.as_object() else {
        return Err(McpError::Validation(format!(
            "'{field}' entries must be an address or a name and an address"
        )));
    };
    if obj.keys().any(|k| k != "name" && k != "address") {
        return Err(McpError::Validation(format!(
            "'{field}' entries take only name and address"
        )));
    }
    let address = obj
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Validation(format!("'{field}' needs an address")))?;
    let name = match obj.get("name") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => {
            if s.chars().any(|c| c.is_control()) {
                return Err(McpError::Validation(format!(
                    "'{field}' name must not contain control characters"
                )));
            }
            s.trim().to_string()
        }
        Some(_) => {
            return Err(McpError::Validation(format!(
                "'{field}' name must be a string"
            )))
        }
    };
    Ok(NamedAddress {
        name,
        address: validate_email_address(field, address)?,
    })
}

fn format_mailbox(person: &NamedAddress) -> String {
    if person.name.is_empty() {
        person.address.clone()
    } else {
        format!(
            "{} <{}>",
            encode_rfc2047_if_needed(&person.name.replace(['\r', '\n'], "")),
            person.address
        )
    }
}

/// RFC 5322 bytes of a mail that is stored until the owner says yes.
pub fn build_rfc5322_mail(
    from: &NamedAddress,
    to: &[NamedAddress],
    cc: &[NamedAddress],
    bcc: &[NamedAddress],
    subject: &str,
    body: &str,
    attachments: &[(String, Vec<u8>)],
) -> Result<Vec<u8>, McpError> {
    if to.is_empty() {
        return Err(McpError::Validation(
            "'to' must contain at least one recipient".to_string(),
        ));
    }
    let valid_subject = validate_header_value("subject", subject, MAX_SUBJECT_LEN)?;
    if body.len() > MAX_DRAFT_BODY_BYTES {
        return Err(McpError::Validation(format!(
            "body cannot exceed {MAX_DRAFT_BODY_BYTES} bytes"
        )));
    }
    if body.contains('\0') {
        return Err(McpError::Validation(
            "body must not contain NUL bytes".to_string(),
        ));
    }
    if attachments.len() > MAX_ATTACHMENTS {
        return Err(McpError::Validation(format!(
            "at most {MAX_ATTACHMENTS} attachments"
        )));
    }
    let total: usize = attachments.iter().map(|(_, b)| b.len()).sum();
    if total > MAX_ATTACHMENT_BYTES {
        return Err(McpError::Validation(format!(
            "attachments cannot exceed {MAX_ATTACHMENT_BYTES} bytes"
        )));
    }

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let msg_id = format!(
        "<send-{now_nanos:x}.{}@proton-mcp.local>",
        std::process::id()
    );
    let boundary = format!("mcp{now_nanos:x}");

    let mut headers = Vec::new();
    headers.push(format!("From: {}", format_mailbox(from)));
    headers.push(format!(
        "To: {}",
        to.iter().map(format_mailbox).collect::<Vec<_>>().join(", ")
    ));
    if !cc.is_empty() {
        headers.push(format!(
            "Cc: {}",
            cc.iter().map(format_mailbox).collect::<Vec<_>>().join(", ")
        ));
    }
    if !bcc.is_empty() {
        headers.push(format!(
            "Bcc: {}",
            bcc.iter()
                .map(format_mailbox)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    headers.push(format!(
        "Subject: {}",
        encode_rfc2047_if_needed(&valid_subject)
    ));
    headers.push(format!("Date: {}", utc_now_rfc2822()));
    headers.push(format!("Message-ID: {msg_id}"));
    headers.push("MIME-Version: 1.0".to_string());

    let normalized_body = body
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    let body_b64 = wrap_b64(normalized_body.as_bytes());

    let mut raw = String::new();
    if attachments.is_empty() {
        headers.push(r#"Content-Type: text/plain; charset="utf-8""#.to_string());
        headers.push("Content-Transfer-Encoding: base64".to_string());
        raw.push_str(&headers.join("\r\n"));
        raw.push_str("\r\n\r\n");
        raw.push_str(&body_b64);
    } else {
        headers.push(format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\""
        ));
        raw.push_str(&headers.join("\r\n"));
        raw.push_str("\r\n\r\n");
        raw.push_str(&format!("--{boundary}\r\n"));
        raw.push_str("Content-Type: text/plain; charset=\"utf-8\"\r\n");
        raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        raw.push_str(&body_b64);
        for (filename, bytes) in attachments {
            let safe = filename.replace(['\r', '\n', '"'], "");
            raw.push_str(&format!("--{boundary}\r\n"));
            raw.push_str("Content-Type: application/octet-stream\r\n");
            raw.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{safe}\"\r\n"
            ));
            raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            raw.push_str(&wrap_b64(bytes));
        }
        raw.push_str(&format!("--{boundary}--\r\n"));
    }
    Ok(raw.into_bytes())
}

fn wrap_b64(bytes: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut wrapped = String::with_capacity(b64.len() + (b64.len() / 76) * 2 + 2);
    for chunk in b64.as_bytes().chunks(76) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            wrapped.push_str(s);
            wrapped.push_str("\r\n");
        }
    }
    wrapped
}

/// Strip HTML markup into readable plain text as a fallback when a message has no text/plain part.
pub fn strip_html_to_text(html: &str) -> String {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_STYLE: OnceLock<Regex> = OnceLock::new();
    static RE_BLOCK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG: OnceLock<Regex> = OnceLock::new();
    static RE_LETTER: OnceLock<Regex> = OnceLock::new();
    static RE_MULTI_NL: OnceLock<Regex> = OnceLock::new();

    let re_script = RE_SCRIPT
        .get_or_init(|| Regex::new(r"(?is)<script[^>]*>.*?</script>").expect("valid regex"));
    let re_style =
        RE_STYLE.get_or_init(|| Regex::new(r"(?is)<style[^>]*>.*?</style>").expect("valid regex"));
    let re_block = RE_BLOCK.get_or_init(|| {
        Regex::new(r"(?i)</?(?:p|div|br|li|t[dhr]|h[1-6]|blockquote)\b[^>]*>").expect("valid regex")
    });
    let re_tag = RE_TAG.get_or_init(|| Regex::new(r"(?s)<[^>]+>").expect("valid regex"));
    let re_letter =
        RE_LETTER.get_or_init(|| Regex::new("&(#?[0-9A-Za-z]+);").expect("valid regex"));
    let re_multi_nl = RE_MULTI_NL.get_or_init(|| Regex::new(r"\n{3,}").expect("valid regex"));

    let s = re_script.replace_all(html, "");
    let s = re_style.replace_all(&s, "");
    let s = re_block.replace_all(&s, "\n");
    let s = re_tag.replace_all(&s, "");
    // Once and last, so `&amp;lt;b&amp;gt;` stays the text `&lt;b&gt;`.
    let decoded = re_letter.replace_all(&s, |found: &Captures| {
        html_letter(&found[1]).unwrap_or_else(|| found[0].to_string())
    });
    let cleaned = decoded
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n");
    re_multi_nl.replace_all(cleaned.trim(), "\n\n").into_owned()
}

/// The names that HTML has for the letters of Europe and for the signs around them, in the order of
/// Unicode, each group with the code of its first one. `-` stands for a letter without a name.
const HTML_NAMES: [(u32, &str); 24] = [
    (0x20, "nbsp"),
    (0x22, "quot"),
    (0x26, "amp apos"),
    (0x3c, "lt"),
    (0x3e, "gt"),
    (
        0xa1,
        "iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn
        sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave
        Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc
        Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml
        Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc
        euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash
        ugrave uacute ucirc uuml yacute thorn yuml",
    ),
    (
        0x100,
        "Amacr amacr Abreve abreve Aogon aogon Cacute cacute Ccirc ccirc Cdot cdot Ccaron ccaron
        Dcaron dcaron Dstrok dstrok Emacr emacr - - Edot edot Eogon eogon Ecaron ecaron Gcirc gcirc
        Gbreve gbreve Gdot gdot Gcedil - Hcirc hcirc Hstrok hstrok Itilde itilde Imacr imacr - -
        Iogon iogon Idot inodot IJlig ijlig Jcirc jcirc Kcedil kcedil kgreen Lacute lacute Lcedil
        lcedil Lcaron lcaron Lmidot lmidot Lstrok lstrok Nacute nacute Ncedil ncedil Ncaron ncaron
        napos ENG eng Omacr omacr - - Odblac odblac OElig oelig Racute racute Rcedil rcedil Rcaron
        rcaron Sacute sacute Scirc scirc Scedil scedil Scaron scaron Tcedil tcedil Tcaron tcaron
        Tstrok tstrok Utilde utilde Umacr umacr Ubreve ubreve Uring uring Udblac udblac Uogon uogon
        Wcirc wcirc Ycirc ycirc Yuml Zacute zacute Zdot zdot Zcaron zcaron",
    ),
    (0x131, "imath"),
    (
        0x391,
        "Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho -
        Sigma Tau Upsilon Phi Chi Psi Omega",
    ),
    (
        0x3b1,
        "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho
        sigmaf sigma tau upsilon phi chi psi omega",
    ),
    (0x2002, "ensp emsp"),
    (0x2009, "thinsp"),
    (0x200c, "zwnj zwj lrm rlm"),
    (0x2013, "ndash mdash"),
    (
        0x2018,
        "lsquo rsquo sbquo - ldquo rdquo bdquo - dagger Dagger bull",
    ),
    (0x2026, "hellip"),
    (0x2030, "permil"),
    (0x2032, "prime Prime"),
    (0x2039, "lsaquo rsaquo"),
    (0x2044, "frasl"),
    (0x20ac, "euro"),
    (0x2122, "trade"),
    (0x2190, "larr uarr rarr darr harr"),
    (0x2212, "minus"),
];

/// The letter behind `&uuml;`, `&#252;` or `&#xfc;`. `name` comes without the `&` and the `;`.
fn html_letter(name: &str) -> Option<String> {
    static CODES: OnceLock<HashMap<&str, u32>> = OnceLock::new();
    let codes = CODES.get_or_init(|| {
        let groups = HTML_NAMES.iter();
        let codes = groups.flat_map(|(first, names)| names.split_whitespace().zip(*first..));
        codes.collect()
    });
    let code = match name.strip_prefix('#') {
        None => *codes.get(name)?,
        Some(number) => match number.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok()?,
            None => number.parse().ok()?,
        },
    };
    match u8::try_from(code) {
        // Browsers read these as windows-1252, where 128 is the euro sign.
        Ok(byte) => Some(decoder_cp1252(&[byte])),
        Err(_) => char::from_u32(code).map(String::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_list_entries_must_be_exactly_one_address() {
        assert_eq!(
            validate_email_address("to", "alice@example.com").unwrap(),
            "alice@example.com"
        );
        assert_eq!(
            validate_email_list(
                "to",
                &[
                    "alice@example.com".to_string(),
                    "bounce=bob.o'smith+tag@mail.example.com".to_string()
                ],
                true
            )
            .unwrap(),
            vec![
                "alice@example.com".to_string(),
                "bounce=bob.o'smith+tag@mail.example.com".to_string()
            ]
        );

        for bad in [
            "alice@example.com,bob@example.com",
            "alice@example.com;bob@example.com",
            "alice@example.com, bob@example.com",
            "Alice <alice@example.com>",
            "<alice@example.com>",
            "alice@example.com\r\nBcc: other@example.com",
            "alice@example.com\nCc: other@example.com",
            "alice@example.com\tbob@example.com",
            "alice@@example.com",
            "not-an-email",
            "alice..smith@example.com",
            ".alice@example.com",
            "alice.@example.com",
            "=?UTF-8?Q?alice?=@example.com",
            "alice.=?UTF-8?Q?smith?=@example.com",
        ] {
            assert!(
                validate_email_address("to", bad).is_err(),
                "must reject {bad:?}"
            );
            let (good, bad_list) = (["alice@example.com".to_string()], [bad.to_string()]);
            for (field, from, to, cc) in [
                ("from", bad, &good, &good),
                ("to", good[0].as_str(), &bad_list, &good),
                ("cc", good[0].as_str(), &good, &bad_list),
            ] {
                let draft = build_rfc5322_draft(from, to, cc, "x", "y", None);
                assert!(draft.is_err(), "{field} must reject {bad:?}");
            }
        }
    }

    #[test]
    fn letters_with_a_name_or_a_number_are_decoded_once() {
        for (html, want) in [
            (
                "M&uuml;&scedil;teri I&scedil;&inodot;k &Idot;",
                "Müşteri Işık İ",
            ),
            (
                "&lstrok;&oacute;d&zacute; &Ccaron;esk&yacute; gy&odblac;r",
                "łódź Český győr",
            ),
            (
                "&iexcl;&yuml; &Amacr;&zcaron; &Alpha;&Omega; &alpha;&omega;",
                "¡ÿ Āž ΑΩ αω",
            ),
            (
                "&bdquo;12&nbsp;&euro;&ldquo; &ndash; it&rsquo;s &lt;b&gt;",
                "„12 €“ – it’s <b>",
            ),
            ("&bull; &harr; &quot;&apos;&hellip;", "• ↔ \"'…"),
            ("&#252; &#xFC; &#X20ac; &#128; it&#146;s", "ü ü € € it’s"),
        ] {
            assert!(strip_html_to_text(html) == want, "{html}");
        }
        // Once: a text about HTML stays right. Without a semicolon it can be a part of a link.
        assert!(strip_html_to_text("&amp;uuml; &amp;#252;") == "&uuml; &#252;");
        for same in ["?a=1&copy=2&lt=3&uuml", "&code; &#; &#xD800; AT&T; R&D"] {
            assert!(strip_html_to_text(same) == same, "{same}");
        }
    }
}
