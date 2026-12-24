use thiserror::Error;

/// Sanitized error type for MCP tool execution and server operations.
/// Never embeds raw secrets or stack traces in user-facing messages.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("upstream HTTP {status}: {message}")]
    Upstream { status: u16, message: String },

    /// The request never left, so nothing has changed.
    #[error("nothing was sent: {0}")]
    NotSent(String),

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
    /// What to say when no answer came. The rule lives in [`crate::upstream::no_answer`].
    pub fn no_answer(upstream: &str, e: &reqwest::Error) -> Self {
        crate::upstream::no_answer(upstream, e)
    }

    /// Whether the end of a write is certain. The rule lives in [`crate::upstream::is_final`].
    pub fn is_final(&self) -> bool {
        crate::upstream::is_final(self)
    }

    /// The error of a step before the write, such as a login. The write was not sent.
    pub fn before_write(self) -> Self {
        if crate::upstream::is_final(&self) {
            return self;
        }
        Self::NotSent(self.to_string())
    }

    /// Returns a JSON-RPC 2.0 error code appropriate for this error.
    pub fn rpc_code(&self) -> i32 {
        match self {
            McpError::Validation(_) => -32602,
            McpError::NotFound(_) => -32004,
            McpError::Forbidden(_) => -32003,
            McpError::Config(_) => -32002,
            McpError::Upstream { .. } | McpError::NotSent(_) => -32001,
            McpError::Internal(_) => -32603,
        }
    }
}
