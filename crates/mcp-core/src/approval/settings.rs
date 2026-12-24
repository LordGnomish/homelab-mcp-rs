//! Settings of the approval page. Incomplete settings mean that nothing can be approved.
//! Settings that cannot work stop the start.

use std::path::{Path, PathBuf};

use crate::error::McpError;
use crate::security::host_allowed;

/// Loaded approval settings. All fields are set together, or none of them is.
#[derive(Debug, Clone)]
pub struct ApprovalSettings {
    pub base_url: String,
    pub host: String,
    pub team_domain: String,
    pub audience: String,
    pub owner_email: String,
    pub store_dir: PathBuf,
    /// Where the signing keys are loaded. Tests point this at a local fake.
    pub certs_url: String,
}

impl ApprovalSettings {
    /// Read the four Access settings, the page address and the store directory.
    ///
    /// `mcp_hosts` is `MCP_ALLOWED_HOSTS`. The page host must not be on that list.
    pub fn from_env(prefix: &str, mcp_hosts: &[String]) -> Result<Option<Self>, McpError> {
        let base = env_trim(&format!("{prefix}_APPROVAL_BASE_URL"));
        let team = env_trim("CF_ACCESS_TEAM_DOMAIN").map(|s| s.to_ascii_lowercase());
        let audience = env_trim("CF_ACCESS_AUD");
        let email = env_trim(&format!("{prefix}_OWNER_EMAIL")).map(|s| s.to_ascii_lowercase());
        let store = env_trim(&format!("{prefix}_APPROVAL_DIR"));

        let set = [&base, &team, &audience, &email, &store]
            .iter()
            .filter(|v| v.is_some())
            .count();
        if set == 0 {
            return Ok(None);
        }
        if set != 5 {
            return Err(McpError::Config(format!(
                "{prefix}_APPROVAL_BASE_URL, CF_ACCESS_TEAM_DOMAIN, CF_ACCESS_AUD, {prefix}_OWNER_EMAIL and {prefix}_APPROVAL_DIR must be set together"
            )));
        }

        let base_url = base.expect("counted");
        let host = approval_host_of(&base_url)?;
        let team_domain = team.expect("counted");
        if !team_domain_ok(&team_domain) {
            return Err(McpError::Config(
                "CF_ACCESS_TEAM_DOMAIN must look like https://your-team.cloudflareaccess.com, with nothing behind the name"
                    .to_string(),
            ));
        }
        let audience = audience.expect("counted");
        if !audience
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            || audience.is_empty()
        {
            return Err(McpError::Config(
                "CF_ACCESS_AUD must be one Application Audience (AUD) Tag, without quotes"
                    .to_string(),
            ));
        }
        let owner_email = email.expect("counted");
        if !email_ok(&owner_email) {
            return Err(McpError::Config(format!(
                "{prefix}_OWNER_EMAIL must be one e-mail address"
            )));
        }
        let store_dir = PathBuf::from(store.expect("counted"));
        if store_dir.as_os_str().is_empty() {
            return Err(McpError::Config(format!(
                "{prefix}_APPROVAL_DIR must be a directory the server can write"
            )));
        }
        for pattern in mcp_hosts {
            let name = pattern.split(':').next().unwrap_or(pattern);
            if name.trim_end_matches('.') == host {
                return Err(McpError::Config(format!(
                    "the approval page and MCP must not share the host name {host}"
                )));
            }
        }
        if host_allowed(&host, mcp_hosts) {
            return Err(McpError::Config(format!(
                "the approval page and MCP must not share the host name {host}"
            )));
        }

        let certs_url = format!("{}/cdn-cgi/access/certs", team_domain.trim_end_matches('/'));
        Ok(Some(Self {
            base_url: format!("https://{host}"),
            host,
            team_domain,
            audience,
            owner_email,
            store_dir,
            certs_url,
        }))
    }

    /// Build settings for tests. The certs URL may be a local fake.
    pub fn for_test(
        host: &str,
        team_domain: &str,
        audience: &str,
        owner_email: &str,
        store_dir: impl AsRef<Path>,
        certs_url: &str,
    ) -> Self {
        Self {
            base_url: format!("https://{host}"),
            host: host.to_string(),
            team_domain: team_domain.to_string(),
            audience: audience.to_string(),
            owner_email: owner_email.to_ascii_lowercase(),
            store_dir: store_dir.as_ref().to_path_buf(),
            certs_url: certs_url.to_string(),
        }
    }
}

fn env_trim(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
}

fn approval_host_of(raw: &str) -> Result<String, McpError> {
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(McpError::Config(
            "the approval address must look like https://approve.example.com, with nothing behind the name"
                .to_string(),
        ));
    };
    if rest.contains('/') || rest.contains(':') || rest.contains('?') || rest.contains('#') {
        return Err(McpError::Config(
            "the approval address must look like https://approve.example.com, with nothing behind the name"
                .to_string(),
        ));
    }
    let host = rest.trim_end_matches('.').to_ascii_lowercase();
    if !plain_host(&host) {
        return Err(McpError::Config(
            "the approval address must look like https://approve.example.com, with nothing behind the name"
                .to_string(),
        ));
    }
    Ok(host)
}

fn plain_host(host: &str) -> bool {
    let mut parts = host.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() {
        return false;
    }
    let mut n = 1;
    for part in std::iter::once(first).chain(parts) {
        n += 1;
        if part.is_empty()
            || !part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || part.starts_with('-')
            || part.ends_with('-')
        {
            return false;
        }
    }
    n >= 3 && host.len() <= 253
}

fn team_domain_ok(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(':').next().unwrap_or(rest);
    if rest.contains('/') {
        return false;
    }
    plain_host(&host.to_ascii_lowercase())
}

fn email_ok(raw: &str) -> bool {
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !raw.contains([' ', ',', ';', '<', '>', '"', '\''])
        && raw.matches('@').count() == 1
}
