use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use mcp_core::error::McpError;
use regex::Regex;

pub const MAX_MAILBOX_LEN: usize = 256;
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
pub fn validate_mailbox(name: &str) -> Result<String, McpError> {
    if name.is_empty() || name.chars().count() > MAX_MAILBOX_LEN {
        return Err(McpError::Validation(format!(
            "mailbox must be 1..={MAX_MAILBOX_LEN} characters"
        )));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(McpError::Validation(
            "mailbox must not contain control characters".to_string(),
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

/// Strip HTML markup into readable plain text as a fallback when a message has no text/plain part.
pub fn strip_html_to_text(html: &str) -> String {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_STYLE: OnceLock<Regex> = OnceLock::new();
    static RE_BLOCK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG: OnceLock<Regex> = OnceLock::new();
    static RE_MULTI_NL: OnceLock<Regex> = OnceLock::new();

    let re_script = RE_SCRIPT
        .get_or_init(|| Regex::new(r"(?is)<script[^>]*>.*?</script>").expect("valid regex"));
    let re_style =
        RE_STYLE.get_or_init(|| Regex::new(r"(?is)<style[^>]*>.*?</style>").expect("valid regex"));
    let re_block = RE_BLOCK.get_or_init(|| {
        Regex::new(r"(?i)</?(?:p|div|br|li|t[dhr]|h[1-6]|blockquote)\b[^>]*>").expect("valid regex")
    });
    let re_tag = RE_TAG.get_or_init(|| Regex::new(r"(?s)<[^>]+>").expect("valid regex"));
    let re_multi_nl = RE_MULTI_NL.get_or_init(|| Regex::new(r"\n{3,}").expect("valid regex"));

    let s = re_script.replace_all(html, "");
    let s = re_style.replace_all(&s, "");
    let s = re_block.replace_all(&s, "\n");
    let s = re_tag.replace_all(&s, "");
    let decoded = decode_html_entities(&s);
    let cleaned = decoded
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n");
    re_multi_nl.replace_all(cleaned.trim(), "\n\n").into_owned()
}

/// Letters written as HTML entities, named or numeric. `&amp;uuml;` stays `&uuml;`.
pub fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some((decoded, used)) = parse_html_entity(rest) {
            out.push_str(&decoded);
            rest = &rest[used..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

fn parse_html_entity(input: &str) -> Option<(String, usize)> {
    let body = input.strip_prefix('&')?;
    if let Some(num) = body.strip_prefix('#') {
        let (digits, radix, skip) = if let Some(hex) = num.strip_prefix(['x', 'X']) {
            (hex, 16, 3)
        } else {
            (num, 10, 2)
        };
        let len = digits.chars().take_while(|c| c.is_digit(radix)).count();
        if len == 0 {
            return None;
        }
        let value = u32::from_str_radix(&digits[..len], radix).ok()?;
        let ch = char::from_u32(value).filter(|c| *c != '\0')?;
        let mut used = skip + len;
        if digits[len..].starts_with(';') {
            used += 1;
        }
        let decoded = if ch == '\u{00a0}' {
            " ".to_string()
        } else {
            ch.to_string()
        };
        return Some((decoded, used));
    }
    let len = body
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    if len == 0 {
        return None;
    }
    let name = &body[..len];
    let with_semi = body[len..].starts_with(';');
    let decoded = named_html_entity(name)?;
    let used = 1 + len + usize::from(with_semi);
    Some((decoded.to_string(), used))
}

fn named_html_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "nbsp" => " ",
        "iexcl" => "¡",
        "cent" => "¢",
        "pound" => "£",
        "curren" => "¤",
        "yen" => "¥",
        "brvbar" => "¦",
        "sect" => "§",
        "uml" => "¨",
        "copy" => "©",
        "ordf" => "ª",
        "laquo" => "«",
        "not" => "¬",
        "shy" => "\u{00ad}",
        "reg" => "®",
        "macr" => "¯",
        "deg" => "°",
        "plusmn" => "±",
        "sup2" => "²",
        "sup3" => "³",
        "acute" => "´",
        "micro" => "µ",
        "para" => "¶",
        "middot" => "·",
        "cedil" => "¸",
        "sup1" => "¹",
        "ordm" => "º",
        "raquo" => "»",
        "frac14" => "¼",
        "frac12" => "½",
        "frac34" => "¾",
        "iquest" => "¿",
        "Agrave" => "À",
        "Aacute" => "Á",
        "Acirc" => "Â",
        "Atilde" => "Ã",
        "Auml" => "Ä",
        "Aring" => "Å",
        "AElig" => "Æ",
        "Ccedil" => "Ç",
        "Egrave" => "È",
        "Eacute" => "É",
        "Ecirc" => "Ê",
        "Euml" => "Ë",
        "Igrave" => "Ì",
        "Iacute" => "Í",
        "Icirc" => "Î",
        "Iuml" => "Ï",
        "ETH" => "Ð",
        "Ntilde" => "Ñ",
        "Ograve" => "Ò",
        "Oacute" => "Ó",
        "Ocirc" => "Ô",
        "Otilde" => "Õ",
        "Ouml" => "Ö",
        "times" => "×",
        "Oslash" => "Ø",
        "Ugrave" => "Ù",
        "Uacute" => "Ú",
        "Ucirc" => "Û",
        "Uuml" => "Ü",
        "Yacute" => "Ý",
        "THORN" => "Þ",
        "szlig" => "ß",
        "agrave" => "à",
        "aacute" => "á",
        "acirc" => "â",
        "atilde" => "ã",
        "auml" => "ä",
        "aring" => "å",
        "aelig" => "æ",
        "ccedil" => "ç",
        "egrave" => "è",
        "eacute" => "é",
        "ecirc" => "ê",
        "euml" => "ë",
        "igrave" => "ì",
        "iacute" => "í",
        "icirc" => "î",
        "iuml" => "ï",
        "eth" => "ð",
        "ntilde" => "ñ",
        "ograve" => "ò",
        "oacute" => "ó",
        "ocirc" => "ô",
        "otilde" => "õ",
        "ouml" => "ö",
        "divide" => "÷",
        "oslash" => "ø",
        "ugrave" => "ù",
        "uacute" => "ú",
        "ucirc" => "û",
        "uuml" => "ü",
        "yacute" => "ý",
        "thorn" => "þ",
        "yuml" => "ÿ",
        "quot" => "\"",
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "apos" => "'",
        "OElig" => "Œ",
        "oelig" => "œ",
        "Scaron" => "Š",
        "scaron" => "š",
        "Yuml" => "Ÿ",
        "circ" => "ˆ",
        "tilde" => "˜",
        "ensp" => " ",
        "emsp" => " ",
        "thinsp" => " ",
        "zwnj" => "",
        "zwj" => "",
        "lrm" => "",
        "rlm" => "",
        "ndash" => "–",
        "mdash" => "—",
        "lsquo" => "‘",
        "rsquo" => "’",
        "sbquo" => "‚",
        "ldquo" => "“",
        "rdquo" => "”",
        "bdquo" => "„",
        "dagger" => "†",
        "Dagger" => "‡",
        "bull" => "•",
        "hellip" => "…",
        "permil" => "‰",
        "prime" => "′",
        "Prime" => "″",
        "lsaquo" => "‹",
        "rsaquo" => "›",
        "oline" => "‾",
        "frasl" => "⁄",
        "euro" => "€",
        "trade" => "™",
        "minus" => "−",
        _ => return None,
    })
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
    fn mailbox_names_keep_wildcards_and_spaces_at_the_end() {
        assert_eq!(validate_mailbox("INBOX*").unwrap(), "INBOX*");
        assert_eq!(validate_mailbox("100%").unwrap(), "100%");
        assert_eq!(validate_mailbox("Notes ").unwrap(), "Notes ");
        assert_eq!(validate_mailbox(" Notes").unwrap(), " Notes");
        assert!(validate_mailbox("").is_err());
        assert!(validate_mailbox("INBOX\r\nEXPUNGE").is_err());
    }

    #[test]
    fn html_entities_become_the_letters_they_name() {
        assert_eq!(decode_html_entities("Gr&uuml;&szlig;e"), "Grüße");
        assert_eq!(decode_html_entities("12&euro;"), "12€");
        assert_eq!(decode_html_entities("A &amp; B"), "A & B");
        assert_eq!(decode_html_entities("&amp;uuml;"), "&uuml;");
        assert_eq!(decode_html_entities("&#252; &#x20AC;"), "ü €");
        assert_eq!(decode_html_entities("&#39;"), "'");
        assert_eq!(
            strip_html_to_text("<p>Gr&uuml;&szlig;e, 12&euro;</p>"),
            "Grüße, 12€"
        );
    }
}
