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
