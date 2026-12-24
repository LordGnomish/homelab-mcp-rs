use mcp_core::error::McpError;

use crate::validate::{parse_allowed_actions, parse_allowed_entities, parse_owner_devices};

pub const SERVICE_NAME: &str = "home-assistant-mcp";
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 8774;
pub const DEFAULT_HA_URL: &str = "http://127.0.0.1:8123";
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
/// Owner switch for `render_template`. Off unless it is a clear yes.
pub const TEMPLATES_ENV: &str = "HOME_ASSISTANT_TEMPLATES";

#[derive(Debug, Clone)]
pub struct HomeAssistantConfig {
    pub base_url: String,
    pub token: String,
    pub tls_fingerprint: Option<String>,
    pub timeout_secs: u64,
    /// Notify entity IDs that belong to the owner. Empty by default.
    pub owner_devices: Vec<String>,
    /// Script and automation entity IDs the owner allows. Empty by default.
    pub allowed_actions: Vec<String>,
    /// Entity IDs that writes may change. Empty means no extra restriction.
    pub allowed_entities: Vec<String>,
    /// Whether `render_template` is listed and callable. Off by default.
    pub templates: bool,
}

impl HomeAssistantConfig {
    /// Load Home Assistant upstream configuration from environment variables.
    pub fn from_env() -> Result<Self, McpError> {
        let raw_url =
            std::env::var("HOME_ASSISTANT_URL").unwrap_or_else(|_| DEFAULT_HA_URL.to_string());
        let base_url = validate_base_url(&raw_url)?;

        let token = std::env::var("HOME_ASSISTANT_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        if token.is_empty() {
            return Err(McpError::Config(
                "HOME_ASSISTANT_TOKEN environment variable must be set and non-empty".to_string(),
            ));
        }

        let tls_fingerprint = std::env::var("HOME_ASSISTANT_TLS_FINGERPRINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let timeout_secs = std::env::var("HOME_ASSISTANT_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| (1..=120).contains(&v))
            .unwrap_or(DEFAULT_TIMEOUT_SECS);

        let owner_devices = parse_owner_devices(
            &std::env::var("HOME_ASSISTANT_OWNER_DEVICES").unwrap_or_default(),
        )?;
        let allowed_actions = parse_allowed_actions(
            &std::env::var("HOME_ASSISTANT_ALLOWED_ACTIONS").unwrap_or_default(),
        )?;
        // `var_os`, because `var` reports a value that is not valid text like one that is not set.
        let allowed_entities = std::env::var_os("HOME_ASSISTANT_ALLOWED_ENTITIES");
        let allowed_entities =
            parse_allowed_entities(&allowed_entities.unwrap_or_default().to_string_lossy())?;
        let templates = parse_templates()?;

        Ok(Self {
            base_url,
            token,
            tls_fingerprint,
            timeout_secs,
            owner_devices,
            allowed_actions,
            allowed_entities,
            templates,
        })
    }
}

/// `render_template` is off unless `HOME_ASSISTANT_TEMPLATES` is a clear yes.
/// A value that is not a clear yes or no stops the start, as in R3.
pub fn parse_templates() -> Result<bool, McpError> {
    // `var_os`, because `var` reports a value that is not valid text like one that is not set.
    match std::env::var_os(TEMPLATES_ENV) {
        None => Ok(false),
        Some(raw) => mcp_core::read_only::parse_clear_bool(TEMPLATES_ENV, &raw.to_string_lossy()),
    }
}

pub fn validate_base_url(raw: &str) -> Result<String, McpError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(McpError::Config(
            "HOME_ASSISTANT_URL must start with http:// or https://".to_string(),
        ));
    }
    if trimmed.len() <= 8 {
        return Err(McpError::Config(
            "HOME_ASSISTANT_URL must include a host".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard;

    impl EnvGuard {
        fn clear() -> Self {
            std::env::remove_var(TEMPLATES_ENV);
            std::env::set_var("HOME_ASSISTANT_TOKEN", "example-token");
            Self
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            std::env::remove_var(TEMPLATES_ENV);
            std::env::remove_var("HOME_ASSISTANT_TOKEN");
        }
    }

    #[test]
    fn templates_are_off_unless_the_setting_is_a_clear_yes() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::clear();

        assert!(!parse_templates().unwrap());
        assert!(!HomeAssistantConfig::from_env().unwrap().templates);

        for yes in ["yes", "YES", " true ", "1"] {
            std::env::set_var(TEMPLATES_ENV, yes);
            assert!(parse_templates().unwrap(), "{yes}");
            assert!(HomeAssistantConfig::from_env().unwrap().templates, "{yes}");
        }
        for no in ["no", "No", "false", "0"] {
            std::env::set_var(TEMPLATES_ENV, no);
            assert!(!parse_templates().unwrap(), "{no}");
            assert!(!HomeAssistantConfig::from_env().unwrap().templates, "{no}");
        }
        for bad in ["", "maybe", "on", "2"] {
            std::env::set_var(TEMPLATES_ENV, bad);
            assert!(parse_templates().is_err(), "{bad}");
            assert!(HomeAssistantConfig::from_env().is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_templates_value_that_is_not_valid_text_stops_the_start() {
        use std::os::unix::ffi::OsStrExt;
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::clear();
        std::env::set_var(TEMPLATES_ENV, std::ffi::OsStr::from_bytes(b"yes\xff"));
        assert!(parse_templates().is_err());
        assert!(HomeAssistantConfig::from_env().is_err());
    }
}
