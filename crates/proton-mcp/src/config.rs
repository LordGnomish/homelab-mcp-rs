use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mcp_core::error::McpError;
use mcp_core::tls::{normalize_sha256_fingerprint, PinnedCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};

pub const DEFAULT_BRIDGE_HOST: &str = "127.0.0.1";
pub const DEFAULT_BRIDGE_IMAP_PORT: u16 = 1143;
pub const DEFAULT_BRIDGE_SMTP_PORT: u16 = 1025;
pub const DEFAULT_DRAFTS_MAILBOX: &str = "Drafts";
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;
pub const MIN_MAX_BODY_BYTES: usize = 1_024;
pub const MAX_MAX_BODY_BYTES: usize = 524_288;

/// TLS connection mode for Proton Mail Bridge IMAP.
/// Plaintext (unencrypted) mode is intentionally unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// Standard IMAP STARTTLS on port 1143 (Proton Mail Bridge default).
    StartTls,
    /// Implicit TLS / IMAPS (when Bridge is configured for SSL mode).
    ImplicitTls,
}

impl TlsMode {
    pub fn parse(raw: &str) -> Result<Self, McpError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "starttls" => Ok(Self::StartTls),
            "tls" | "ssl" | "imaps" => Ok(Self::ImplicitTls),
            other => Err(McpError::Config(format!(
                "PROTON_BRIDGE_TLS_MODE must be 'starttls' or 'tls' (plaintext is forbidden), got '{other}'"
            ))),
        }
    }
}

#[derive(Clone)]
pub struct ProtonConfig {
    pub bridge_host: String,
    pub bridge_imap_port: u16,
    pub bridge_smtp_port: u16,
    pub allow_non_loopback: bool,
    pub tls_mode: TlsMode,
    pub tls_server_name: String,
    pub cert_path: Option<PathBuf>,
    pub cert_sha256: Option<[u8; 32]>,
    pub username: String,
    pub password: String,
    pub default_from: Option<String>,
    pub drafts_mailbox: String,
    pub read_only: bool,
    pub timeout: Duration,
    pub max_body_bytes: usize,
}

impl fmt::Debug for ProtonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtonConfig")
            .field("bridge_host", &self.bridge_host)
            .field("bridge_imap_port", &self.bridge_imap_port)
            .field("bridge_smtp_port", &self.bridge_smtp_port)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("tls_mode", &self.tls_mode)
            .field("tls_server_name", &self.tls_server_name)
            .field("cert_path", &self.cert_path)
            .field("cert_sha256_configured", &self.cert_sha256.is_some())
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("default_from", &self.default_from)
            .field("drafts_mailbox", &self.drafts_mailbox)
            .field("read_only", &self.read_only)
            .field("timeout", &self.timeout)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

pub fn parse_bool_env(var_name: &str, default: bool) -> Result<bool, McpError> {
    match std::env::var(var_name) {
        Err(_) => Ok(default),
        Ok(raw) => {
            let v = raw.trim().to_ascii_lowercase();
            match v.as_str() {
                "" => Ok(default),
                "1" | "true" | "yes" => Ok(true),
                "0" | "false" | "no" => Ok(false),
                _ => Err(McpError::Config(format!(
                    "{var_name} must be a boolean (true/false/1/0), got '{raw}'"
                ))),
            }
        }
    }
}

/// Validate that a host is strictly loopback unless `allow_non_loopback` is explicitly enabled.
pub fn validate_bridge_host(host: &str, allow_non_loopback: bool) -> Result<String, McpError> {
    if host.chars().any(|c| c.is_control()) {
        return Err(McpError::Config(
            "PROTON_BRIDGE_HOST must not contain control characters".to_string(),
        ));
    }
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(McpError::Config(
            "PROTON_BRIDGE_HOST must be a non-empty hostname or IP address".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(McpError::Config(
            "PROTON_BRIDGE_HOST must not contain whitespace or control characters".to_string(),
        ));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    let is_loopback = if unbracketed.eq_ignore_ascii_case("localhost") {
        true
    } else if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        ip.is_loopback()
    } else {
        false
    };

    if !is_loopback && !allow_non_loopback {
        return Err(McpError::Config(format!(
            "PROTON_BRIDGE_HOST '{trimmed}' is not loopback (127.0.0.1, ::1, localhost);              set PROTON_BRIDGE_ALLOW_NON_LOOPBACK=true only for an isolated container bridge network"
        )));
    }

    Ok(unbracketed.to_string())
}

fn parse_port_env(var_name: &str, default: u16) -> Result<u16, McpError> {
    match std::env::var(var_name) {
        Err(_) => Ok(default),
        Ok(raw) if raw.trim().is_empty() => Ok(default),
        Ok(raw) => {
            let port: u16 = raw.trim().parse().map_err(|_| {
                McpError::Config(format!("{var_name} must be a valid TCP port (1..=65535)"))
            })?;
            if port == 0 {
                return Err(McpError::Config(format!("{var_name} must be >= 1")));
            }
            Ok(port)
        }
    }
}

fn read_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, McpError> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|e| {
        McpError::Config(format!(
            "Failed to open PROTON_BRIDGE_CERT_PATH '{}': {e}",
            path.display()
        ))
    })?;
    let certs: Vec<CertificateDer<'static>> = iter.collect::<Result<Vec<_>, _>>().map_err(|e| {
        McpError::Config(format!(
            "Failed to parse PEM certificates from '{}': {e}",
            path.display()
        ))
    })?;
    if certs.is_empty() {
        return Err(McpError::Config(format!(
            "PROTON_BRIDGE_CERT_PATH '{}' contains no valid PEM certificates",
            path.display()
        )));
    }
    Ok(certs)
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a hardened `rustls::ClientConfig` that enforces either explicit SHA-256 leaf pinning
/// or a pinned PEM CA/certificate file. Insecure TLS bypass is strictly refused.
pub fn build_tls_client_config(
    cert_path: Option<&Path>,
    cert_sha256: Option<[u8; 32]>,
) -> Result<Arc<ClientConfig>, McpError> {
    if cert_path.is_none() && cert_sha256.is_none() {
        return Err(McpError::Config(
            "TLS verification requires PROTON_BRIDGE_CERT_PATH (PEM file) or              PROTON_BRIDGE_CERT_SHA256 (64-hex leaf digest); insecure TLS bypass is forbidden"
                .to_string(),
        ));
    }

    if let (Some(path), Some(expected)) = (cert_path, cert_sha256) {
        let certs = read_pem_certs(path)?;
        let matches = certs
            .iter()
            .any(|c| Sha256::digest(c.as_ref()).as_slice() == expected.as_slice());
        if !matches {
            return Err(McpError::Config(
                "PROTON_BRIDGE_CERT_SHA256 does not match any certificate in PROTON_BRIDGE_CERT_PATH"
                    .to_string(),
            ));
        }
    }

    if let Some(digest) = cert_sha256 {
        let cfg = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| McpError::Config(format!("Failed to configure TLS versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(digest)))
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }

    let path = cert_path.expect("checked non-none above");
    let certs = read_pem_certs(path)?;
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(McpError::Config(format!(
            "No usable X.509 certificates could be added from '{}'",
            path.display()
        )));
    }

    let cfg = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| McpError::Config(format!("Failed to configure TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

impl ProtonConfig {
    pub fn from_env() -> Result<Self, McpError> {
        let allow_non_loopback = parse_bool_env("PROTON_BRIDGE_ALLOW_NON_LOOPBACK", false)?;
        let raw_host =
            std::env::var("PROTON_BRIDGE_HOST").unwrap_or_else(|_| DEFAULT_BRIDGE_HOST.to_string());
        let bridge_host = validate_bridge_host(&raw_host, allow_non_loopback)?;

        let bridge_imap_port = parse_port_env("PROTON_BRIDGE_IMAP_PORT", DEFAULT_BRIDGE_IMAP_PORT)?;
        let bridge_smtp_port = parse_port_env("PROTON_BRIDGE_SMTP_PORT", DEFAULT_BRIDGE_SMTP_PORT)?;

        let tls_mode = TlsMode::parse(
            &std::env::var("PROTON_BRIDGE_TLS_MODE").unwrap_or_else(|_| "starttls".to_string()),
        )?;

        let tls_server_name = std::env::var("PROTON_BRIDGE_TLS_SERVER_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| bridge_host.clone());
        // Validate ServerName syntax at startup.
        ServerName::try_from(tls_server_name.clone()).map_err(|_| {
            McpError::Config(format!(
                "Invalid PROTON_BRIDGE_TLS_SERVER_NAME '{tls_server_name}'"
            ))
        })?;

        let cert_path = std::env::var("PROTON_BRIDGE_CERT_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let cert_sha256 = match std::env::var("PROTON_BRIDGE_CERT_SHA256") {
            Ok(raw) if !raw.trim().is_empty() => Some(normalize_sha256_fingerprint(&raw)?),
            _ => None,
        };

        let username = std::env::var("PROTON_BRIDGE_USERNAME")
            .unwrap_or_default()
            .trim()
            .to_string();
        if username.is_empty() || username.chars().any(|c| c.is_control()) {
            return Err(McpError::Config(
                "PROTON_BRIDGE_USERNAME is required and must not contain control characters"
                    .to_string(),
            ));
        }

        let password = std::env::var("PROTON_BRIDGE_PASSWORD").unwrap_or_default();
        if password.is_empty()
            || password
                .chars()
                .any(|c| c == '\r' || c == '\n' || c == '\0')
        {
            return Err(McpError::Config(
                "PROTON_BRIDGE_PASSWORD is required and must not contain CR/LF/NUL".to_string(),
            ));
        }

        let default_from = match std::env::var("PROTON_BRIDGE_FROM_ADDRESS") {
            Ok(raw) if !raw.trim().is_empty() => Some(crate::validate::validate_email_address(
                "PROTON_BRIDGE_FROM_ADDRESS",
                &raw,
            )?),
            _ => crate::validate::validate_email_address("PROTON_BRIDGE_USERNAME", &username).ok(),
        };

        let drafts_mailbox_raw = std::env::var("PROTON_DRAFTS_MAILBOX")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_DRAFTS_MAILBOX.to_string());
        let drafts_mailbox = crate::validate::validate_mailbox(&drafts_mailbox_raw)?;

        let read_only = mcp_core::read_only::enabled_for_service("proton-mcp")?;

        let timeout_secs: u64 = match std::env::var("PROTON_BRIDGE_TIMEOUT_SECS") {
            Err(_) => DEFAULT_TIMEOUT_SECS,
            Ok(raw) if raw.trim().is_empty() => DEFAULT_TIMEOUT_SECS,
            Ok(raw) => raw.trim().parse().map_err(|_| {
                McpError::Config(
                    "PROTON_BRIDGE_TIMEOUT_SECS must be an integer (1..=120)".to_string(),
                )
            })?,
        };
        if !(1..=120).contains(&timeout_secs) {
            return Err(McpError::Config(
                "PROTON_BRIDGE_TIMEOUT_SECS must be between 1 and 120".to_string(),
            ));
        }

        let max_body_bytes: usize = match std::env::var("PROTON_MAX_BODY_BYTES") {
            Err(_) => DEFAULT_MAX_BODY_BYTES,
            Ok(raw) if raw.trim().is_empty() => DEFAULT_MAX_BODY_BYTES,
            Ok(raw) => raw.trim().parse().map_err(|_| {
                McpError::Config(format!(
                    "PROTON_MAX_BODY_BYTES must be an integer ({MIN_MAX_BODY_BYTES}..={MAX_MAX_BODY_BYTES})"
                ))
            })?,
        };
        if !(MIN_MAX_BODY_BYTES..=MAX_MAX_BODY_BYTES).contains(&max_body_bytes) {
            return Err(McpError::Config(format!(
                "PROTON_MAX_BODY_BYTES must be between {MIN_MAX_BODY_BYTES} and {MAX_MAX_BODY_BYTES}"
            )));
        }

        Ok(Self {
            bridge_host,
            bridge_imap_port,
            bridge_smtp_port,
            allow_non_loopback,
            tls_mode,
            tls_server_name,
            cert_path,
            cert_sha256,
            username,
            password,
            default_from,
            drafts_mailbox,
            read_only,
            timeout: Duration::from_secs(timeout_secs),
            max_body_bytes,
        })
    }

    pub fn imap_addr(&self) -> String {
        self.addr(self.bridge_imap_port)
    }

    pub fn smtp_addr(&self) -> String {
        self.addr(self.bridge_smtp_port)
    }

    fn addr(&self, port: u16) -> String {
        if self.bridge_host.contains(':') {
            format!("[{}]:{}", self.bridge_host, port)
        } else {
            format!("{}:{}", self.bridge_host, port)
        }
    }

    pub fn tls_server_name(&self) -> Result<ServerName<'static>, McpError> {
        ServerName::try_from(self.tls_server_name.clone()).map_err(|_| {
            McpError::Config(format!(
                "Invalid TLS server name '{}'",
                self.tls_server_name
            ))
        })
    }
}
