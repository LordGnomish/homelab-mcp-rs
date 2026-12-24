use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;

/// Default Host allowlist patterns for DNS rebinding protection.
pub const DEFAULT_ALLOWED_HOSTS: &[&str] = &["127.0.0.1:*", "localhost:*", "[::1]:*"];

/// Default Origin allowlist patterns for MCP Streamable HTTP CSRF/browser protection.
pub const DEFAULT_ALLOWED_ORIGINS: &[&str] =
    &["http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"];

/// Maximum number of distinct client buckets tracked in memory by the rate limiter.
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;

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

/// Parse comma-separated MCP_ALLOWED_ORIGINS environment variable.
pub fn parse_allowed_origins(raw: Option<&str>) -> Vec<String> {
    let Some(val) = raw else {
        return DEFAULT_ALLOWED_ORIGINS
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
        DEFAULT_ALLOWED_ORIGINS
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
    let host_only = match extract_host_only(&host_norm) {
        Some(h) => h,
        None => return false,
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

/// Check whether an HTTP Origin header matches the configured allowlist.
/// Supports exact origins (e.g. `https://portal.example.com`) and wildcard port entries
/// (e.g. `http://localhost:*`, which matches both `http://localhost` and `http://localhost:3000`).
pub fn origin_allowed(origin: &str, allowed_patterns: &[String]) -> bool {
    let origin_norm = origin.trim().to_ascii_lowercase();
    if origin_norm.is_empty() || origin_norm == "null" {
        return false;
    }

    let Some((scheme, authority)) = origin_norm.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.chars().any(|c| c.is_whitespace())
    {
        return false;
    }

    let Some(host_only) = extract_host_only(authority) else {
        return false;
    };
    let scheme_and_host = format!("{scheme}://{host_only}");

    for pattern in allowed_patterns {
        let pat = pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == origin_norm {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix(":*") {
            if scheme_and_host == prefix {
                return true;
            }
        }
    }

    false
}

/// The name in a `Host` header or in an entry of `MCP_ALLOWED_HOSTS`, without the port.
pub fn host_name(host: &str) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    let name = extract_host_only(host.strip_suffix(":*").unwrap_or(&host))?;
    Some(name.trim_end_matches('.').to_string())
}

fn extract_host_only(authority: &str) -> Option<String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, after_bracket) = rest.split_once(']')?;
        if addr.is_empty() {
            return None;
        }
        if !after_bracket.is_empty() {
            let port = after_bracket.strip_prefix(':')?;
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        Some(format!("[{addr}]"))
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if !h.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            Some(h.to_string())
        } else {
            None
        }
    } else if !authority.is_empty() {
        Some(authority.to_string())
    } else {
        None
    }
}

#[derive(Debug)]
struct WindowState {
    window_start: Instant,
    count: u32,
}

#[derive(Debug)]
struct RateLimitStore {
    global: WindowState,
    clients: HashMap<String, WindowState>,
}

/// Fixed-window per-client and global rate limiter with bounded memory.
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: u32,
    global_max_requests: u32,
    window: Duration,
    store: Mutex<RateLimitStore>,
}

impl RateLimiter {
    pub fn new(max_requests: u32, window: Duration) -> Self {
        let max_requests = max_requests.max(1);
        let window = if window.is_zero() {
            Duration::from_secs(1)
        } else {
            window
        };
        let now = Instant::now();
        Self {
            max_requests,
            global_max_requests: max_requests.saturating_mul(4),
            window,
            store: Mutex::new(RateLimitStore {
                global: WindowState {
                    window_start: now,
                    count: 0,
                },
                clients: HashMap::new(),
            }),
        }
    }

    /// Check and record a request for `client_key`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    pub fn check(&self, client_key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());

        // Refresh global window if expired.
        if now.duration_since(store.global.window_start) >= self.window {
            store.global.window_start = now;
            store.global.count = 0;
        }
        if store.global.count >= self.global_max_requests {
            let remaining = self
                .window
                .saturating_sub(now.duration_since(store.global.window_start));
            return Err(remaining.as_secs().max(1));
        }

        // Evict expired client buckets when approaching capacity.
        if store.clients.len() >= MAX_RATE_LIMIT_BUCKETS && !store.clients.contains_key(client_key)
        {
            store
                .clients
                .retain(|_, state| now.duration_since(state.window_start) < self.window);
            if store.clients.len() >= MAX_RATE_LIMIT_BUCKETS {
                let remaining = self
                    .window
                    .saturating_sub(now.duration_since(store.global.window_start));
                return Err(remaining.as_secs().max(1));
            }
        }

        let entry = store
            .clients
            .entry(client_key.to_string())
            .or_insert(WindowState {
                window_start: now,
                count: 0,
            });

        if now.duration_since(entry.window_start) >= self.window {
            entry.window_start = now;
            entry.count = 0;
        }

        if entry.count >= self.max_requests {
            let remaining = self
                .window
                .saturating_sub(now.duration_since(entry.window_start));
            return Err(remaining.as_secs().max(1));
        }

        entry.count += 1;
        store.global.count += 1;
        Ok(())
    }
}
