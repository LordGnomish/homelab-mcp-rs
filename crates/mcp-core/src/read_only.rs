//! One write switch for every MCP server.
//!
//! `MCP_READ_ONLY` is on by default. Only a clear yes or no is accepted.
//! The older per-server names keep working for one release.

use crate::error::McpError;

/// Canonical environment variable for the write switch.
pub const ENV_NAME: &str = "MCP_READ_ONLY";

/// Read-only is the default when neither the canonical name nor a legacy name is set.
pub const DEFAULT_READ_ONLY: bool = true;

/// Older per-server names that remain valid for one release.
pub fn legacy_env_name(service_name: &str) -> Option<&'static str> {
    match service_name {
        "proxmox-mcp" => Some("PROXMOX_READ_ONLY"),
        "hetzner-mcp" => Some("HETZNER_READ_ONLY"),
        "evcc-mcp" => Some("EVCC_READ_ONLY"),
        "proton-mcp" => Some("PROTON_READ_ONLY"),
        _ => None,
    }
}

/// Parse a clear yes or no. Anything else is rejected.
pub fn parse_clear_bool(var_name: &str, raw: &str) -> Result<bool, McpError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(McpError::Config(format!(
            "{var_name} must be a clear yes or no (true/false/1/0/yes/no)"
        ))),
    }
}

fn read_optional_bool(var_name: &str) -> Result<Option<bool>, McpError> {
    // `var_os`, because `var` reports a value that is not valid text like one that is not set.
    match std::env::var_os(var_name) {
        None => Ok(None),
        Some(raw) => parse_clear_bool(var_name, &raw.to_string_lossy()).map(Some),
    }
}

/// Resolve the write switch for `service_name` from the environment.
///
/// Unset means read-only. A value that is not a clear yes or no is an error.
/// If both `MCP_READ_ONLY` and a legacy name are set, they must agree.
pub fn enabled_for_service(service_name: &str) -> Result<bool, McpError> {
    let canonical = read_optional_bool(ENV_NAME)?;
    let legacy = match legacy_env_name(service_name) {
        Some(name) => read_optional_bool(name)?,
        None => None,
    };

    match (canonical, legacy) {
        (Some(a), Some(b)) if a != b => Err(McpError::Config(format!(
            "{ENV_NAME} and {} disagree; set only one of them",
            legacy_env_name(service_name).unwrap_or("the legacy read-only name")
        ))),
        (Some(value), _) | (None, Some(value)) => Ok(value),
        (None, None) => Ok(DEFAULT_READ_ONLY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        keys: Vec<&'static str>,
    }

    impl EnvGuard {
        fn clear(keys: &[&'static str]) -> Self {
            for key in keys {
                std::env::remove_var(key);
            }
            Self {
                keys: keys.to_vec(),
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for key in &self.keys {
                std::env::remove_var(key);
            }
        }
    }

    #[test]
    fn parse_clear_bool_accepts_only_yes_or_no() {
        assert!(parse_clear_bool(ENV_NAME, "true").unwrap());
        assert!(parse_clear_bool(ENV_NAME, " YES ").unwrap());
        assert!(parse_clear_bool(ENV_NAME, "1").unwrap());
        assert!(!parse_clear_bool(ENV_NAME, "false").unwrap());
        assert!(!parse_clear_bool(ENV_NAME, "No").unwrap());
        assert!(!parse_clear_bool(ENV_NAME, "0").unwrap());
        assert!(parse_clear_bool(ENV_NAME, "").is_err());
        assert!(parse_clear_bool(ENV_NAME, "maybe").is_err());
        assert!(parse_clear_bool(ENV_NAME, "on").is_err());
        assert!(parse_clear_bool(ENV_NAME, "2").is_err());
    }

    #[test]
    fn every_old_name_works_and_must_agree_with_the_new_one() {
        let _lock = ENV_LOCK.lock().unwrap();
        for (service, old) in [
            ("proxmox-mcp", "PROXMOX_READ_ONLY"),
            ("hetzner-mcp", "HETZNER_READ_ONLY"),
            ("evcc-mcp", "EVCC_READ_ONLY"),
            ("proton-mcp", "PROTON_READ_ONLY"),
        ] {
            let _guard = EnvGuard::clear(&[ENV_NAME, old]);
            std::env::set_var(old, "false");
            assert!(!enabled_for_service(service).unwrap(), "{old}");
            std::env::set_var(ENV_NAME, "true");
            assert!(enabled_for_service(service).is_err(), "{old}");
            std::env::set_var(old, "true");
            std::env::set_var(ENV_NAME, "false");
            assert!(enabled_for_service(service).is_err(), "{old}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_valid_text_stops_the_start() {
        use std::os::unix::ffi::OsStrExt;
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::clear(&[ENV_NAME, "PROXMOX_READ_ONLY"]);

        std::env::set_var(ENV_NAME, std::ffi::OsStr::from_bytes(b"true\xff"));
        assert!(enabled_for_service("unifi-mcp").is_err());
        std::env::set_var("PROXMOX_READ_ONLY", "false");
        assert!(enabled_for_service("proxmox-mcp").is_err());
    }

    #[test]
    fn unset_defaults_to_read_only_and_legacy_names_still_work() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::clear(&[ENV_NAME, "PROXMOX_READ_ONLY"]);

        assert!(enabled_for_service("proxmox-mcp").unwrap());
        assert!(enabled_for_service("unifi-mcp").unwrap());

        std::env::set_var(ENV_NAME, "false");
        assert!(!enabled_for_service("unifi-mcp").unwrap());

        std::env::remove_var(ENV_NAME);
        std::env::set_var("PROXMOX_READ_ONLY", "false");
        assert!(!enabled_for_service("proxmox-mcp").unwrap());
        assert!(enabled_for_service("unifi-mcp").unwrap());

        std::env::set_var(ENV_NAME, "true");
        std::env::set_var("PROXMOX_READ_ONLY", "false");
        assert!(enabled_for_service("proxmox-mcp").is_err());

        std::env::set_var(ENV_NAME, "maybe");
        assert!(enabled_for_service("unifi-mcp").is_err());
    }
}
