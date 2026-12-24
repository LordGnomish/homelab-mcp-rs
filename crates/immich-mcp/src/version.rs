//! Immich versions that this server speaks, and the check at start.

use mcp_core::error::McpError;
use serde_json::Value;

/// Inclusive lower bound: Immich 3.0, where `isShared`, albums without `assets`,
/// and the current timeline parameters landed.
pub const MIN_MAJOR: u64 = 3;
/// Inclusive upper bound: Immich 4 still uses that album and timeline API.
pub const MAX_MAJOR: u64 = 4;

/// Human-readable range for the README, errors and logs.
pub const SUPPORTED: &str = "Immich 3.0 through 4.x";

/// True when `major` is a version this server is written for.
pub fn major_supported(major: u64) -> bool {
    (MIN_MAJOR..=MAX_MAJOR).contains(&major)
}

/// Reads `major.minor.patch` from `GET /api/server/version`.
pub fn parse_server_version(answer: &Value) -> Result<(u64, u64, u64), McpError> {
    let major = json_u64(answer.get("major"));
    let minor = json_u64(answer.get("minor")).unwrap_or(0);
    let patch = json_u64(answer.get("patch")).unwrap_or(0);
    match major {
        Some(major) => Ok((major, minor, patch)),
        None => Err(McpError::Config(
            "The Immich version could not be read".to_string(),
        )),
    }
}

/// Refuses a version outside [`SUPPORTED`].
pub fn require_supported(major: u64, minor: u64, patch: u64) -> Result<(), McpError> {
    if major_supported(major) {
        return Ok(());
    }
    Err(McpError::Config(format!(
        "Immich {major}.{minor}.{patch} is not supported; this server needs {SUPPORTED}"
    )))
}

fn json_u64(value: Option<&Value>) -> Option<u64> {
    let value = value?;
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|n| u64::try_from(n).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn version_three_and_four_are_supported() {
        assert!(!major_supported(2));
        assert!(major_supported(3));
        assert!(major_supported(4));
        assert!(!major_supported(5));
        assert!(require_supported(3, 0, 0).is_ok());
        assert!(require_supported(4, 0, 1).is_ok());
        let err = require_supported(2, 7, 5).unwrap_err().to_string();
        assert!(err.contains("2.7.5"), "{err}");
        assert!(err.contains(SUPPORTED), "{err}");
    }

    #[test]
    fn a_version_answer_needs_a_major_number() {
        // Form from Immich GET /server/version, published API, fetched 2026-12-24.
        let parsed = parse_server_version(&json!({
            "major": 3,
            "minor": 4,
            "patch": 0,
            "prerelease": null,
            "featureLevel": 1
        }))
        .unwrap();
        assert_eq!(parsed, (3, 4, 0));
        assert!(parse_server_version(&json!({ "minor": 4, "patch": 0 })).is_err());
        assert!(parse_server_version(&json!({ "version": "3.4.0" })).is_err());
    }
}
