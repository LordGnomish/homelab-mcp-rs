use mcp_core::error::McpError;

use crate::validate::{parse_allowed_actions, parse_allowed_entities, parse_owner_devices};

pub const SERVICE_NAME: &str = "home-assistant-mcp";
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 8774;
pub const DEFAULT_HA_URL: &str = "http://127.0.0.1:8123";
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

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

        Ok(Self {
            base_url,
            token,
            tls_fingerprint,
            timeout_secs,
            owner_devices,
            allowed_actions,
            allowed_entities,
        })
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
