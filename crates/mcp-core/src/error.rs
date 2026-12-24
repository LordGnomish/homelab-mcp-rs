use thiserror::Error;

/// Sanitized error type for MCP tool execution and server operations.
/// Never embeds raw secrets or stack traces in user-facing messages.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("upstream HTTP {status}: {message}")]
    Upstream { status: u16, message: String },

    #[error("configuration error: {0}")]
    Config(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl McpError {
    /// What to say when no answer came. Only a connection that was never made is certain to have
    /// changed nothing. After anything else the status is 504, and the audit log says `unknown`.
    pub fn no_answer(upstream: &str, e: &reqwest::Error) -> Self {
        let (status, message) = if e.is_connect() {
            (502, "cannot be reached")
        } else if e.is_timeout() {
            (504, "did not answer in time")
        } else {
            (504, "ended the connection without an answer")
        };
        Self::Upstream {
            status,
            message: format!("{upstream} {message}"),
        }
    }

    /// Returns a JSON-RPC 2.0 error code appropriate for this error.
    pub fn rpc_code(&self) -> i32 {
        match self {
            McpError::Validation(_) => -32602,
            McpError::NotFound(_) => -32004,
            McpError::Forbidden(_) => -32003,
            McpError::Config(_) => -32002,
            McpError::Upstream { .. } => -32001,
            McpError::Internal(_) => -32603,
        }
    }
}
