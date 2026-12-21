use std::sync::Arc;

use home_assistant_mcp::client::{HomeAssistantClient, HomeAssistantHealthProbe};
use home_assistant_mcp::config::{
    HomeAssistantConfig, DEFAULT_PORT, SERVICE_NAME, SERVICE_VERSION,
};
use home_assistant_mcp::tools::register_tools;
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

    let ha_config = match HomeAssistantConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "failed to load Home Assistant upstream configuration");
            std::process::exit(1);
        }
    };

    let client = match HomeAssistantClient::new(ha_config) {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize Home Assistant HTTP client");
            std::process::exit(1);
        }
    };

    let audit = AuditLogger::new(SERVICE_NAME);
    let mut registry = ToolRegistry::new();
    register_tools(&mut registry, client.clone(), audit);

    let health_probe = Arc::new(HomeAssistantHealthProbe::new(client));
    if let Err(err) = serve(server_config, registry, health_probe).await {
        tracing::error!(error = %err, "home-assistant-mcp server exited with error");
        std::process::exit(1);
    }
}
