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
    /// What to say when no answer came. Nothing was sent only if there was no connection.
    pub fn no_answer(upstream: &str, e: &reqwest::Error) -> Self {
        if e.is_connect() {
            return Self::NotSent(format!("{upstream} cannot be reached"));
        }
        let message = if e.is_timeout() {
            "did not answer in time"
        } else {
            "ended the connection without an answer"
        };
        Self::Upstream {
            status: 504,
            message: format!("{upstream} {message}"),
        }
    }

    /// Whether the end of a write is certain: nothing was sent, or the upstream said no. After a
    /// server error, a broken answer or none at all the change may have been made.
    pub fn is_final(&self) -> bool {
        match self {
            McpError::Upstream { status, .. } => {
                matches!(status, 200..=299 | 400..=407 | 409..=499)
            }
            McpError::Internal(_) => false,
            _ => true,
        }
    }

    /// The error of a step before the write, such as a login. The write was not sent.
    pub fn before_write(self) -> Self {
        if self.is_final() {
            return self;
        }
        Self::NotSent(self.to_string())
    }

    /// The error of a write. If its end is not certain, the caller has to look.
    pub fn after_write(self) -> Self {
        let is_final = self.is_final();
        match self {
            Self::Upstream { status, message } if !is_final => Self::Upstream {
                status,
                message: format!("{message}; the change may have been made"),
            },
            certain => certain,
        }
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
