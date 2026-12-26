use std::net::Ipv4Addr;
use std::sync::OnceLock;

use regex::Regex;

use crate::error::McpError;

fn re_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.:-]{1,128}$").expect("valid regex"))
}

fn re_node() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$").expect("valid regex"))
}

fn re_storage() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$").expect("valid regex"))
}

fn re_zfs_pool() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$").expect("valid regex"))
}

fn re_disk_path() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^/dev/(sd[a-z]{1,2}|nvme[0-9]+n[0-9]+|vd[a-z]{1,2}|hd[a-z]|xvd[a-z]{1,2})$")
            .expect("valid regex")
    })
}

fn re_snapname() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,39}$").expect("valid regex"))
}

fn re_upid() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^UPID:[A-Za-z0-9_.:@!-]{10,200}$").expect("valid regex"))
}

fn re_mac() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$").expect("valid regex"))
}

pub fn validate_no_control_chars(
    value: &str,
    field: &str,
    max_len: usize,
) -> Result<String, McpError> {
    let trimmed = value.trim();
    if trimmed.len() > max_len {
        return Err(McpError::Validation(format!(
            "{field} exceeds maximum length of {max_len}"
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(McpError::Validation(format!(
            "{field} contains forbidden control characters"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_id(value: &str, field: &str) -> Result<String, McpError> {
    let trimmed = value.trim();
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(McpError::Validation(format!(
            "{field} contains forbidden path traversal characters"
        )));
    }
    if !re_id().is_match(trimmed) {
        return Err(McpError::Validation(format!(
            "Invalid {field}: must match [A-Za-z0-9_.:-]{{1,128}}"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_node_name(node: &str) -> Result<String, McpError> {
    let trimmed = node.trim();
    if !re_node().is_match(trimmed) {
        return Err(McpError::Validation(
            "Invalid node name: must be 1..63 alphanumeric/hyphen chars starting with alphanumeric"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_vmid(vmid: i64) -> Result<u32, McpError> {
    if !(100..=999_999_999).contains(&vmid) {
        return Err(McpError::Validation(
            "Invalid vmid: must be an integer between 100 and 999999999".to_string(),
        ));
    }
    Ok(vmid as u32)
}

pub fn validate_storage_name(storage: &str) -> Result<String, McpError> {
    let trimmed = storage.trim();
    if !re_storage().is_match(trimmed) {
        return Err(McpError::Validation("Invalid storage name".to_string()));
    }
    Ok(trimmed.to_string())
}

pub fn validate_zfs_pool(pool: &str) -> Result<String, McpError> {
    let trimmed = pool.trim();
    if !re_zfs_pool().is_match(trimmed) {
        return Err(McpError::Validation("Invalid ZFS pool name".to_string()));
    }
    Ok(trimmed.to_string())
}

pub fn validate_disk_path(disk: &str) -> Result<String, McpError> {
    let trimmed = disk.trim();
    if !re_disk_path().is_match(trimmed) {
        return Err(McpError::Validation(
            "Invalid disk path: expected /dev/sdX, /dev/nvmeXnY, /dev/vdX, /dev/hdX, or /dev/xvdX"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_snapname(snapname: &str) -> Result<String, McpError> {
    let trimmed = snapname.trim();
    if !re_snapname().is_match(trimmed) {
        return Err(McpError::Validation(
            "Invalid snapname: must start with a letter and be 1..40 [A-Za-z0-9_-] chars"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_upid(upid: &str) -> Result<String, McpError> {
    let trimmed = upid.trim();
    if !re_upid().is_match(trimmed) {
        return Err(McpError::Validation(
            "Invalid Proxmox UPID format".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_ipv4_or_cidr(value: &str, field: &str) -> Result<String, McpError> {
    let trimmed = value.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_part.parse().map_err(|_| {
            McpError::Validation(format!("Invalid IPv4 CIDR in {field}: {trimmed}"))
        })?;
        let prefix: u8 = prefix_part.parse().map_err(|_| {
            McpError::Validation(format!("Invalid CIDR prefix in {field}: {trimmed}"))
        })?;
        if prefix > 32 {
            return Err(McpError::Validation(format!(
                "CIDR prefix out of range (0..=32) in {field}"
            )));
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: Ipv4Addr = trimmed
            .parse()
            .map_err(|_| McpError::Validation(format!("Invalid IPv4 address in {field}")))?;
        Ok(ip.to_string())
    }
}

pub fn validate_ipv4(value: &str, field: &str) -> Result<String, McpError> {
    let trimmed = value.trim();
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| McpError::Validation(format!("Invalid IPv4 address in {field}")))?;
    Ok(ip.to_string())
}

pub fn validate_mac(mac: &str) -> Result<String, McpError> {
    let trimmed = mac.trim();
    if !re_mac().is_match(trimmed) {
        return Err(McpError::Validation(
            "Invalid MAC address: expected XX:XX:XX:XX:XX:XX".to_string(),
        ));
    }
    Ok(trimmed.replace('-', ":").to_ascii_lowercase())
}

pub fn validate_port_spec(spec: &str) -> Result<String, McpError> {
    let trimmed = spec.trim();
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        let start: u16 = start_s
            .parse()
            .map_err(|_| McpError::Validation("Invalid port range start".to_string()))?;
        let end: u16 = end_s
            .parse()
            .map_err(|_| McpError::Validation("Invalid port range end".to_string()))?;
        if start == 0 || end == 0 || start > end {
            return Err(McpError::Validation(
                "Port range must be 1..=65535 with start <= end".to_string(),
            ));
        }
        Ok(format!("{start}-{end}"))
    } else {
        let port: u16 = trimmed
            .parse()
            .map_err(|_| McpError::Validation("Invalid port number".to_string()))?;
        if port == 0 {
            return Err(McpError::Validation("Port must be 1..=65535".to_string()));
        }
        Ok(port.to_string())
    }
}

pub fn validate_positive_i64(value: i64, field: &str) -> Result<i64, McpError> {
    if value <= 0 {
        return Err(McpError::Validation(format!(
            "{field} must be a positive integer"
        )));
    }
    Ok(value)
}

pub fn clamp_pagination(
    page: i64,
    per_page: i64,
    max_per_page: i64,
) -> Result<(u32, u32), McpError> {
    if !(1..=10_000).contains(&page) {
        return Err(McpError::Validation(
            "page must be between 1 and 10000".to_string(),
        ));
    }
    if per_page < 1 {
        return Err(McpError::Validation(
            "per_page must be at least 1".to_string(),
        ));
    }
    let clamped = per_page.min(max_per_page) as u32;
    Ok((page as u32, clamped))
}

/// Strict RFC 3339 timestamp parser (zero dependencies). Returns the instant
/// normalised to UTC as YYYY-MM-DDTHH:MM:SSZ (fractional seconds truncated).
pub fn rfc3339_to_utc(input: &str) -> Option<String> {
    normalize_rfc3339(input).map(|(_, utc)| utc)
}

pub fn rfc3339_to_unix_milliseconds(input: &str) -> Option<i64> {
    let (seconds, _) = normalize_rfc3339(input)?;
    let bytes = input.as_bytes();
    let fraction_ms = if bytes.get(19) == Some(&b'.') {
        let start = 20;
        let mut end = start;
        while bytes.get(end).is_some_and(|byte| byte.is_ascii_digit()) {
            end += 1;
        }
        let digits = &bytes[start..end];
        if digits.iter().skip(3).any(|digit| *digit != b'0') {
            return None;
        }
        digits
            .iter()
            .take(3)
            .zip([100, 10, 1])
            .map(|(digit, weight)| i64::from(digit - b'0') * weight)
            .sum()
    } else {
        0
    };
    seconds.checked_mul(1000)?.checked_add(fraction_ms)
}

fn normalize_rfc3339(input: &str) -> Option<(i64, String)> {
    let b = input.as_bytes();
    if b.len() < 20 || !b.is_ascii() {
        return None;
    }
    let num = |s: &[u8]| -> Option<i64> {
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse().ok()
    };
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (y, mo, d) = (num(&b[0..4])?, num(&b[5..7])?, num(&b[8..10])?);
    let (h, mi, s) = (num(&b[11..13])?, num(&b[14..16])?, num(&b[17..19])?);
    let mut i = 19;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let rest = &b[i..];
    let offset_min: i64 = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let oh = num(&[*h1, *h2])?;
            let om = num(&[*m1, *m2])?;
            if oh > 23 || om > 59 {
                return None;
            }
            let v = oh * 60 + om;
            if *sign == b'-' {
                -v
            } else {
                v
            }
        }
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo) || d < 1 || d > dim[(mo - 1) as usize] || h > 23 || mi > 59 || s > 60
    {
        return None;
    }
    let s = s.min(59);
    // days_from_civil (Howard Hinnant)
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + s - offset_min * 60;
    // civil_from_days
    let z = secs.div_euclid(86_400) + 719_468;
    let tod = secs.rem_euclid(86_400);
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mm = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = yoe + era * 400 + if mm <= 2 { 1 } else { 0 };
    if !(0..=9999).contains(&yr) {
        return None;
    }
    Some((
        secs,
        format!(
            "{yr:04}-{mm:02}-{dd:02}T{:02}:{:02}:{:02}Z",
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        ),
    ))
}

#[cfg(test)]
mod rfc3339_tests {
    use super::{rfc3339_to_unix_milliseconds, rfc3339_to_utc};

    #[test]
    fn parses_and_normalises() {
        assert_eq!(
            rfc3339_to_utc("2026-12-22T08:00:00Z").as_deref(),
            Some("2026-12-22T08:00:00Z")
        );
        assert_eq!(
            rfc3339_to_utc("2026-12-22T08:00:00+01:00").as_deref(),
            Some("2026-12-22T07:00:00Z")
        );
        assert_eq!(
            rfc3339_to_utc("2026-12-31T23:30:00.123-01:00").as_deref(),
            Some("2027-01-01T00:30:00Z")
        );
        assert_eq!(
            rfc3339_to_utc("2024-02-29T00:00:00Z").as_deref(),
            Some("2024-02-29T00:00:00Z")
        );
        assert_eq!(
            rfc3339_to_unix_milliseconds("2023-11-14T22:13:20Z"),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            rfc3339_to_unix_milliseconds("2023-11-14T23:13:20+01:00"),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            rfc3339_to_unix_milliseconds("2023-11-14T22:13:20.25Z"),
            Some(1_700_000_000_250)
        );
        assert_eq!(
            rfc3339_to_unix_milliseconds("2023-11-14T22:13:20.0010Z"),
            Some(1_700_000_000_001)
        );
        assert_eq!(
            rfc3339_to_unix_milliseconds("2023-11-14T22:13:20.0001Z"),
            None
        );
    }

    #[test]
    fn rejects_invalid() {
        for bad in [
            "",
            "2026-12-22",
            "2026-12-22T08:00:00",
            "2026-13-01T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2026-12-22T25:00:00Z",
            "2026-12-22T08:00:00+0100",
            "not a date at all!!",
        ] {
            assert!(rfc3339_to_utc(bad).is_none(), "{bad}");
            assert!(rfc3339_to_unix_milliseconds(bad).is_none(), "{bad}");
        }
    }
}
