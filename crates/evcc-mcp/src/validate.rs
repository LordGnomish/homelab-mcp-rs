use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use mcp_core::error::McpError;
use regex::Regex;

pub const ALLOWED_MODES: &[&str] = &["off", "now", "minpv", "pv"];
pub const ALLOWED_PHASES: &[i64] = &[0, 1, 3];
pub const ALLOWED_TARIFF_TYPES: &[&str] = &["grid", "feedin", "solar", "co2"];

fn re_vehicle_name() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").expect("valid vehicle regex"))
}

pub fn validate_loadpoint_id(id: i64) -> Result<u32, McpError> {
    if !(1..=32).contains(&id) {
        return Err(McpError::Validation(
            "loadpoint_id must be an integer between 1 and 32".to_string(),
        ));
    }
    Ok(id as u32)
}

pub fn validate_soc(soc: i64, field: &str) -> Result<u32, McpError> {
    if !(0..=100).contains(&soc) {
        return Err(McpError::Validation(format!(
            "{field} must be an integer between 0 and 100"
        )));
    }
    Ok(soc as u32)
}

pub fn validate_current(current_a: f64, field: &str) -> Result<f64, McpError> {
    if !current_a.is_finite() || !(6.0..=32.0).contains(&current_a) {
        return Err(McpError::Validation(format!(
            "{field} must be a finite number between 6 and 32 A"
        )));
    }
    Ok((current_a * 100.0).round() / 100.0)
}

pub fn validate_energy_kwh(energy_kwh: f64) -> Result<f64, McpError> {
    if !energy_kwh.is_finite() || !(0.0..=500.0).contains(&energy_kwh) {
        return Err(McpError::Validation(
            "energy_kwh must be a finite number between 0 and 500 kWh".to_string(),
        ));
    }
    Ok((energy_kwh * 1000.0).round() / 1000.0)
}

pub fn validate_mode(mode: &str) -> Result<&'static str, McpError> {
    ALLOWED_MODES
        .iter()
        .copied()
        .find(|&m| m == mode)
        .ok_or_else(|| McpError::Validation("mode must be one of: off, now, minpv, pv".to_string()))
}

pub fn validate_phases(phases: i64) -> Result<u8, McpError> {
    if !ALLOWED_PHASES.contains(&phases) {
        return Err(McpError::Validation(
            "phases must be one of: 0 (auto), 1, or 3".to_string(),
        ));
    }
    Ok(phases as u8)
}

pub fn validate_vehicle_name(name: &str) -> Result<String, McpError> {
    if !re_vehicle_name().is_match(name) {
        return Err(McpError::Validation(
            "vehicle_name must match ^[A-Za-z0-9._-]{1,64}$".to_string(),
        ));
    }
    Ok(name.to_string())
}

pub fn validate_iso_timestamp(ts: &str) -> Result<String, McpError> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return Err(McpError::Validation(
            "target_time must be a non-empty ISO-8601 timestamp with timezone".to_string(),
        ));
    }
    let parsed = DateTime::parse_from_rfc3339(trimmed).map_err(|_| {
        McpError::Validation(
            "target_time must be a valid RFC 3339 / ISO-8601 timestamp with timezone (e.g. 2026-12-22T08:00:00Z)"
                .to_string(),
        )
    })?;
    Ok(parsed
        .with_timezone(&Utc)
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string())
}

pub fn validate_cost(cost: f64) -> Result<f64, McpError> {
    if !cost.is_finite() || !(-10.0..=10.0).contains(&cost) {
        return Err(McpError::Validation(
            "cost must be a finite number between -10.0 and 10.0".to_string(),
        ));
    }
    Ok((cost * 10_000.0).round() / 10_000.0)
}

pub fn validate_year(year: i64) -> Result<u32, McpError> {
    if !(2000..=2100).contains(&year) {
        return Err(McpError::Validation(
            "year must be an integer between 2000 and 2100".to_string(),
        ));
    }
    Ok(year as u32)
}

pub fn validate_month(month: i64) -> Result<u32, McpError> {
    if !(1..=12).contains(&month) {
        return Err(McpError::Validation(
            "month must be an integer between 1 and 12".to_string(),
        ));
    }
    Ok(month as u32)
}

pub fn validate_session_limit(limit: i64) -> Result<usize, McpError> {
    if !(1..=200).contains(&limit) {
        return Err(McpError::Validation(
            "limit must be an integer between 1 and 200".to_string(),
        ));
    }
    Ok(limit as usize)
}

pub fn validate_tariff_type(tariff_type: &str) -> Result<Vec<&'static str>, McpError> {
    if tariff_type == "all" {
        return Ok(ALLOWED_TARIFF_TYPES.to_vec());
    }
    ALLOWED_TARIFF_TYPES
        .iter()
        .copied()
        .find(|&t| t == tariff_type)
        .map(|t| vec![t])
        .ok_or_else(|| {
            McpError::Validation(
                "tariff_type must be 'all' or one of: grid, feedin, solar, co2".to_string(),
            )
        })
}

pub fn format_num(val: f64) -> String {
    if (val - val.trunc()).abs() < f64::EPSILON {
        format!("{}", val as i64)
    } else {
        let s = format!("{val:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}
