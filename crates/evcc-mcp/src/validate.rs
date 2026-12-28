use std::collections::BTreeSet;
use std::sync::OnceLock;

use mcp_core::error::McpError;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

pub const ALLOWED_MODES: &[&str] = &["off", "now", "minpv", "pv", "smart"];
pub const ALLOWED_PHASES: &[i64] = &[0, 1, 3];
pub const ALLOWED_TARIFF_TYPES: &[&str] = &["grid", "feedin", "solar", "co2"];
pub const DEFAULT_TIMEZONE: &str = "Europe/Berlin";
pub const MAX_REPEATING_PLANS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepeatingPlan {
    pub weekdays: Vec<u8>,
    pub time: String,
    pub tz: String,
    pub soc: u32,
    pub active: bool,
}

fn re_vehicle_name() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._:-]{1,64}$").expect("valid vehicle regex"))
}

fn re_time_hhmm() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$").expect("valid time regex"))
}

fn re_iana_tz() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:UTC|GMT|Etc/(?:UTC|GMT(?:[+-][0-9]{1,2})?)|[A-Za-z][A-Za-z0-9_+-]{0,20}(?:/[A-Za-z0-9_+-]{1,32}){1,2})$",
        )
        .expect("valid IANA timezone regex")
    })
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
        .ok_or_else(|| {
            McpError::Validation(format!("mode must be one of: {}", ALLOWED_MODES.join(", ")))
        })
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
    if name == "." || name == ".." || name.contains("..") || !re_vehicle_name().is_match(name) {
        return Err(McpError::Validation(
            "vehicle_name must match ^[A-Za-z0-9._:-]{1,64}$ and cannot contain '..'".to_string(),
        ));
    }
    Ok(name.to_string())
}

pub fn validate_time_hhmm(time: &str) -> Result<String, McpError> {
    if !re_time_hhmm().is_match(time) {
        return Err(McpError::Validation(
            "time must be in 24-hour HH:MM format (00:00 to 23:59)".to_string(),
        ));
    }
    Ok(time.to_string())
}

pub fn validate_timezone(tz: &str) -> Result<String, McpError> {
    if tz.len() > 64 || tz.contains("..") || !re_iana_tz().is_match(tz) {
        return Err(McpError::Validation(
            "tz must be a valid IANA timezone string (e.g. Europe/Berlin, UTC)".to_string(),
        ));
    }
    Ok(tz.to_string())
}

pub fn validate_weekdays(raw: &[Value], plan_idx: usize) -> Result<Vec<u8>, McpError> {
    if raw.is_empty() || raw.len() > 7 {
        return Err(McpError::Validation(format!(
            "plans[{plan_idx}].weekdays must be a non-empty array of 1 to 7 unique integers (0=Sun..6=Sat)"
        )));
    }
    let mut seen = BTreeSet::new();
    for item in raw {
        let day = item.as_i64().ok_or_else(|| {
            McpError::Validation(format!(
                "plans[{plan_idx}].weekdays must contain only integers between 0 and 6"
            ))
        })?;
        if !(0..=6).contains(&day) {
            return Err(McpError::Validation(format!(
                "plans[{plan_idx}].weekdays values must be between 0 (Sun) and 6 (Sat)"
            )));
        }
        let d = day as u8;
        if !seen.insert(d) {
            return Err(McpError::Validation(format!(
                "plans[{plan_idx}].weekdays must not contain duplicate day {d}"
            )));
        }
    }
    Ok(seen.into_iter().collect())
}

pub fn validate_repeating_plans(raw_plans: &[Value]) -> Result<Vec<RepeatingPlan>, McpError> {
    if raw_plans.len() > MAX_REPEATING_PLANS {
        return Err(McpError::Validation(format!(
            "plans may contain at most {MAX_REPEATING_PLANS} entries"
        )));
    }

    let mut validated = Vec::with_capacity(raw_plans.len());
    for (idx, item) in raw_plans.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| McpError::Validation(format!("plans[{idx}] must be an object")))?;

        for key in obj.keys() {
            if !matches!(key.as_str(), "weekdays" | "time" | "tz" | "soc" | "active") {
                return Err(McpError::Validation(format!(
                    "plans[{idx}] contains unsupported field '{key}'"
                )));
            }
        }

        let weekdays_val = obj
            .get("weekdays")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                McpError::Validation(format!("plans[{idx}].weekdays must be an array"))
            })?;
        let weekdays = validate_weekdays(weekdays_val, idx)?;

        let time_str = obj.get("time").and_then(|v| v.as_str()).ok_or_else(|| {
            McpError::Validation(format!(
                "plans[{idx}].time must be a string in HH:MM format"
            ))
        })?;
        let time = validate_time_hhmm(time_str).map_err(|_| {
            McpError::Validation(format!(
                "plans[{idx}].time must be in 24-hour HH:MM format (00:00 to 23:59)"
            ))
        })?;

        let tz = match obj.get("tz") {
            None | Some(Value::Null) => DEFAULT_TIMEZONE.to_string(),
            Some(v) => {
                let tz_str = v.as_str().ok_or_else(|| {
                    McpError::Validation(format!("plans[{idx}].tz must be a string"))
                })?;
                validate_timezone(tz_str).map_err(|_| {
                    McpError::Validation(format!(
                        "plans[{idx}].tz must be a valid IANA timezone string (e.g. Europe/Berlin, UTC)"
                    ))
                })?
            }
        };

        let soc_i64 = obj.get("soc").and_then(|v| v.as_i64()).ok_or_else(|| {
            McpError::Validation(format!(
                "plans[{idx}].soc must be an integer between 0 and 100"
            ))
        })?;
        let soc = validate_soc(soc_i64, &format!("plans[{idx}].soc"))?;

        let active = match obj.get("active") {
            None | Some(Value::Null) => true,
            Some(v) => v.as_bool().ok_or_else(|| {
                McpError::Validation(format!("plans[{idx}].active must be a boolean"))
            })?,
        };

        validated.push(RepeatingPlan {
            weekdays,
            time,
            tz,
            soc,
            active,
        });
    }

    Ok(validated)
}

pub fn validate_iso_timestamp(ts: &str) -> Result<String, McpError> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return Err(McpError::Validation(
            "target_time must be a non-empty ISO-8601 timestamp with timezone".to_string(),
        ));
    }
    mcp_core::validate::rfc3339_to_utc(trimmed).ok_or_else(|| {
        McpError::Validation(
            "target_time must be a valid RFC 3339 / ISO-8601 timestamp with timezone (e.g. 2026-12-22T08:00:00Z)"
                .to_string(),
        )
    })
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
