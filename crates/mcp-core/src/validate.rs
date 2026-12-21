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
