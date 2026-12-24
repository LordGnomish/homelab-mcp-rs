//! Settings of the page. None of them: there is no page. Only a part of them, or a wrong value: no start.

use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;

use crate::error::McpError;
use crate::security::host_name;

#[derive(Debug, Clone)]
pub struct ApprovalSettings {
    /// The host name of the page.
    pub host: String,
    /// `https://your-team.cloudflareaccess.com`. It signs every login.
    pub team: String,
    pub audience: String,
    pub owner: String,
    pub dir: PathBuf,
}

impl ApprovalSettings {
    /// `mcp_hosts` is `MCP_ALLOWED_HOSTS`. The page needs a host name of its own.
    pub fn from_env(prefix: &str, mcp_hosts: &[String]) -> Result<Option<Self>, McpError> {
        let value = |name: &str| std::env::var(name).unwrap_or_default();
        Self::read(prefix, mcp_hosts, value).map_err(McpError::Config)
    }

    pub(super) fn read(
        prefix: &str,
        mcp_hosts: &[String],
        value: impl Fn(&str) -> String,
    ) -> Result<Option<Self>, String> {
        let names = [
            &format!("{prefix}_APPROVAL_BASE_URL"),
            "CF_ACCESS_TEAM_DOMAIN",
            "CF_ACCESS_AUD",
            &format!("{prefix}_OWNER_EMAIL"),
            &format!("{prefix}_APPROVAL_DIR"),
        ];
        let values = names.map(|name| value(name).trim().to_string());
        let empty = names.iter().zip(&values).filter(|(_, v)| v.is_empty());
        let empty: Vec<&str> = empty.map(|(name, _)| *name).collect();
        if empty.len() == names.len() {
            return Ok(None);
        }
        if !empty.is_empty() {
            return Err(format!("the approval page also needs {}", empty.join(", ")));
        }
        let [address, team, audience, owner, dir] = values;
        let looks = |name: &str, like: &str| format!("{name} must look like {like}");
        let host =
            https_host(&address).ok_or_else(|| looks(names[0], "https://approve.example.com"))?;
        if mcp_hosts
            .iter()
            .any(|h| host_name(h).as_ref() == Some(&host))
        {
            return Err(format!(
                "{host} is the approval page, so it must not be in MCP_ALLOWED_HOSTS"
            ));
        }
        let team = https_host(&team)
            .ok_or_else(|| looks(names[1], "https://your-team.cloudflareaccess.com"))?;
        if !AUDIENCE.is_match(&audience) {
            return Err(looks(names[2], "the Application Audience (AUD) Tag"));
        }
        let owner = owner.to_ascii_lowercase();
        if !ADDRESS.is_match(&owner) {
            return Err(looks(names[3], "you@example.com"));
        }
        let (team, dir) = (format!("https://{team}"), dir.into());
        Ok(Some(Self {
            host,
            team,
            audience,
            owner,
            dir,
        }))
    }
}

static HTTPS: LazyLock<Regex> = LazyLock::new(|| rule(r"^https://([a-z0-9-]+(\.[a-z0-9-]+)+)/?$"));
static AUDIENCE: LazyLock<Regex> = LazyLock::new(|| rule(r"^[A-Za-z0-9_-]+$"));
static ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| rule(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$"));

fn rule(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

/// Only `https://` and a host name. The page and the logins need nothing else.
fn https_host(address: &str) -> Option<String> {
    let address = address.to_ascii_lowercase();
    Some(HTTPS.captures(&address)?[1].to_string())
}
