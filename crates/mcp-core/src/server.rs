use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::Request;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use crate::protocol::{JsonRpcRequest, JsonRpcResponse, ToolRegistry};
use crate::security::{constant_time_bearer_check, host_allowed, parse_allowed_hosts};

/// Max JSON-RPC request body size (256 KiB).
pub const MAX_BODY_BYTES: usize = 256 * 1024;

#[async_trait]
pub trait HealthProbe: Send + Sync {
    /// Returns `(upstream_configured, upstream_ok)`.
    async fn check(&self) -> (bool, bool);
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub service_name: String,
    pub version: String,
    pub bind_addr: SocketAddr,
    pub bearer_token: String,
    pub allowed_hosts: Vec<String>,
}

impl ServerConfig {
    /// Load standard MCP server config from environment variables.
    pub fn from_env(service_name: &str, version: &str, default_port: u16) -> Result<Self, String> {
        let host = std::env::var("MCP_BIND_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port: u16 = std::env::var("MCP_PORT")
            .ok()
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or(default_port);
        let bind_addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| format!("Invalid bind address {host}:{port}: {e}"))?;

        let bearer_token = std::env::var("MCP_BEARER_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        if bearer_token.is_empty() {
            return Err(
                "MCP_BEARER_TOKEN environment variable must be set and non-empty".to_string(),
            );
        }

        let allowed_hosts = parse_allowed_hosts(std::env::var("MCP_ALLOWED_HOSTS").ok().as_deref());

        Ok(Self {
            service_name: service_name.to_string(),
            version: version.to_string(),
            bind_addr,
            bearer_token,
            allowed_hosts,
        })
    }
}

struct AppState {
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
}

#[derive(Serialize)]
struct HealthzResponse {
    status: &'static str,
    service: String,
    version: String,
    tool_count: usize,
    upstream_configured: bool,
    upstream_ok: bool,
}

fn check_host_header(headers: &HeaderMap, allowed_hosts: &[String]) -> bool {
    match headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        Some(h) => host_allowed(h, allowed_hosts),
        None => false,
    }
}

async fn handle_healthz(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_header(&headers, &state.config.allowed_hosts) {
        return (StatusCode::FORBIDDEN, "Forbidden Host header").into_response();
    }

    let (upstream_configured, upstream_ok) = state.health_probe.check().await;
    let body = HealthzResponse {
        status: "ok",
        service: state.config.service_name.clone(),
        version: state.config.version.clone(),
        tool_count: state.registry.len(),
        upstream_configured,
        upstream_ok,
    };
    (StatusCode::OK, Json(body)).into_response()
}

async fn handle_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    if !check_host_header(&headers, &state.config.allowed_hosts) {
        return (StatusCode::FORBIDDEN, "Forbidden Host header").into_response();
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !constant_time_bearer_check(auth_header, &state.config.bearer_token) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(JsonRpcResponse::err(
                req.id,
                -32000,
                "Unauthorized: invalid or missing Bearer token",
            )),
        )
            .into_response();
    }

    match state
        .registry
        .dispatch(&state.config.service_name, &state.config.version, req)
        .await
    {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Build the hardened Axum router with `/mcp` and `/healthz`.
pub fn build_router(
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
) -> Router {
    let state = Arc::new(AppState {
        config,
        registry,
        health_probe,
    });

    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/mcp", post(handle_mcp))
        .layer(middleware::from_fn(security_headers))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// Start the MCP Streamable HTTP server.
pub async fn serve(
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
) -> Result<(), std::io::Error> {
    let addr = config.bind_addr;
    let service = config.service_name.clone();
    let tool_count = registry.len();
    let app = build_router(config, registry, health_probe);

    tracing::info!(
        service = %service,
        bind = %addr,
        tools = tool_count,
        "starting MCP Streamable HTTP server"
    );

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await
}

/// Initialize structured JSON tracing with `RUST_LOG` env filter (defaults to `info`).
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();
}

/// Standard MCP server entrypoint: initializes JSON tracing, loads `ServerConfig`,
/// constructs the tool registry and health probe via `build`, and starts the HTTP server.
pub async fn run_service<F, E>(service_name: &str, version: &str, default_port: u16, build: F)
where
    F: FnOnce() -> Result<(ToolRegistry, Arc<dyn HealthProbe>), E>,
    E: std::fmt::Display,
{
    init_tracing();

    let config = match ServerConfig::from_env(service_name, version, default_port) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(service = service_name, error = %err, "configuration error");
            eprintln!("Configuration error: {err}");
            std::process::exit(1);
        }
    };

    let (registry, health_probe) = match build() {
        Ok(parts) => parts,
        Err(err) => {
            tracing::error!(service = service_name, error = %err, "client initialization error");
            eprintln!("{service_name} client error: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = serve(config, registry, health_probe).await {
        tracing::error!(service = service_name, error = %err, "server exited with error");
        eprintln!("Server error: {err}");
        std::process::exit(1);
    }
}
