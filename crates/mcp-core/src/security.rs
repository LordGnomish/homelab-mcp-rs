use subtle::ConstantTimeEq;

/// Default Host allowlist patterns for DNS rebinding protection.
pub const DEFAULT_ALLOWED_HOSTS: &[&str] = &["127.0.0.1:*", "localhost:*", "[::1]:*"];

/// Parse comma-separated MCP_ALLOWED_HOSTS environment variable.
pub fn parse_allowed_hosts(raw: Option<&str>) -> Vec<String> {
    let Some(val) = raw else {
        return DEFAULT_ALLOWED_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    };
    let parsed: Vec<String> = val
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if parsed.is_empty() {
        DEFAULT_ALLOWED_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        parsed
    }
}

/// Constant-time Bearer token comparison using `subtle::ConstantTimeEq`.
/// Returns false when expected_token is empty or header is malformed.
pub fn constant_time_bearer_check(auth_header: Option<&str>, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(header) = auth_header else {
        return false;
    };
    let mut parts = header.splitn(2, ' ');
    let scheme = parts.next().unwrap_or("");
    let provided = parts.next().unwrap_or("").trim();

    if !scheme.eq_ignore_ascii_case("bearer") || provided.is_empty() {
        return false;
    }

    let provided_bytes = provided.as_bytes();
    let expected_bytes = expected_token.as_bytes();

    if provided_bytes.len() != expected_bytes.len() {
        // Perform a dummy constant-time compare to avoid early-exit timing variance.
        let _ = expected_bytes.ct_eq(expected_bytes);
        return false;
    }

    bool::from(provided_bytes.ct_eq(expected_bytes))
}

/// Check whether an HTTP Host header matches the configured allowlist.
/// Supports exact host/host:port entries and wildcard port entries like `127.0.0.1:*`.
pub fn host_allowed(host: &str, allowed_patterns: &[String]) -> bool {
    let host_norm = host.trim().to_ascii_lowercase();
    if host_norm.is_empty() || host_norm.contains('/') || host_norm.contains('@') {
        return false;
    }

    // Extract host without port (handling IPv6 bracketed notation).
    let host_only = if let Some(rest) = host_norm.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, _)) => format!("[{addr}]"),
            None => return false,
        }
    } else if let Some((h, port)) = host_norm.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            h.to_string()
        } else {
            return false;
        }
    } else {
        host_norm.clone()
    };

    for pattern in allowed_patterns {
        let pat = pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == host_norm {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix(":*") {
            if host_only == prefix {
                return true;
            }
        }
    }

    false
}
