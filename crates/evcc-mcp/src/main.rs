use std::sync::Arc;

use evcc_mcp::client::{EvccClient, EvccHealthProbe};
use evcc_mcp::config::{EvccConfig, DEFAULT_PORT, SERVICE_NAME, SERVICE_VERSION};
use evcc_mcp::tools::register_tools;
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let server_config = match ServerConfig::from_env(SERVICE_NAME, SERVICE_VERSION, DEFAULT_PORT) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "failed to load server configuration");
            std::process::exit(1);
        }
    };

    let evcc_config = match EvccConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "failed to load evcc upstream configuration");
            std::process::exit(1);
        }
    };

    let client = match EvccClient::new(evcc_config) {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize evcc HTTP client");
            std::process::exit(1);
        }
    };

    let audit = AuditLogger::new(SERVICE_NAME);
    let mut registry = ToolRegistry::new();
    register_tools(&mut registry, client.clone(), audit);

    let health_probe = Arc::new(EvccHealthProbe::new(client));
    if let Err(err) = serve(server_config, registry, health_probe).await {
        tracing::error!(error = %err, "evcc-mcp server exited with error");
        std::process::exit(1);
    }
}
