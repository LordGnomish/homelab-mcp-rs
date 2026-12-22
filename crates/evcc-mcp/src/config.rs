use mcp_core::error::McpError;

pub const SERVICE_NAME: &str = "evcc-mcp";
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 8767;
pub const DEFAULT_EVCC_BASE_URL: &str = "http://127.0.0.1:7070";
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone)]
pub struct EvccConfig {
    pub base_url: String,
    pub api_token: Option<String>,
    pub password: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub timeout_secs: u64,
    pub read_only: bool,
}

impl EvccConfig {
    /// Load evcc upstream configuration from environment variables.
    pub fn from_env() -> Result<Self, McpError> {
        let raw_url =
            std::env::var("EVCC_BASE_URL").unwrap_or_else(|_| DEFAULT_EVCC_BASE_URL.to_string());
        let base_url = validate_base_url(&raw_url)?;

        let api_token = std::env::var("EVCC_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let password = std::env::var("EVCC_PASSWORD")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let tls_fingerprint = std::env::var("EVCC_TLS_FINGERPRINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let timeout_secs = std::env::var("EVCC_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| (1..=120).contains(&v))
            .unwrap_or(DEFAULT_TIMEOUT_SECS);

        let read_only = std::env::var("EVCC_READ_ONLY")
            .ok()
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        Ok(Self {
            base_url,
            api_token,
            password,
            tls_fingerprint,
            timeout_secs,
            read_only,
        })
    }
}

pub fn validate_base_url(raw: &str) -> Result<String, McpError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(McpError::Config(
            "EVCC_BASE_URL must start with http:// or https://".to_string(),
        ));
    }
    if trimmed.len() <= 8 {
        return Err(McpError::Config(
            "EVCC_BASE_URL must include a host".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}
