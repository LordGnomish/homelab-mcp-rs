use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::Request;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::approval::{has_audience, ApprovalHub};
use crate::audit::AuditLogger;
use crate::protocol::{JsonRpcRequest, JsonRpcResponse, ToolRegistry};
use crate::security::{
    constant_time_bearer_check, host_allowed, origin_allowed, parse_allowed_hosts,
    parse_allowed_origins, RateLimiter,
};

/// Max JSON-RPC request body size (256 KiB).
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Default server-level request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default maximum in-flight concurrent requests.
pub const DEFAULT_MAX_CONCURRENCY: usize = 64;

/// Default per-client rate limit (requests per window).
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 300;

/// Default rate-limit window duration in seconds.
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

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
    pub allowed_origins: Vec<String>,
    pub request_timeout: Duration,
    pub max_concurrency: usize,
    pub rate_limit_max_requests: u32,
    pub rate_limit_window: Duration,
}

impl ServerConfig {
    /// Construct a `ServerConfig` with hardened production defaults.
    pub fn with_defaults(
        service_name: impl Into<String>,
        version: impl Into<String>,
        bind_addr: SocketAddr,
        bearer_token: impl Into<String>,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            version: version.into(),
            bind_addr,
            bearer_token: bearer_token.into(),
            allowed_hosts: parse_allowed_hosts(None),
            allowed_origins: parse_allowed_origins(None),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            rate_limit_max_requests: DEFAULT_RATE_LIMIT_MAX_REQUESTS,
            rate_limit_window: Duration::from_secs(DEFAULT_RATE_LIMIT_WINDOW_SECS),
        }
    }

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
        let allowed_origins =
            parse_allowed_origins(std::env::var("MCP_ALLOWED_ORIGINS").ok().as_deref());

        let timeout_secs: u64 = std::env::var("MCP_REQUEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS)
            .clamp(1, 300);

        let max_concurrency: usize = std::env::var("MCP_MAX_CONCURRENCY")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_MAX_CONCURRENCY)
            .clamp(1, 1024);

        let rate_limit_max_requests: u32 = std::env::var("MCP_RATE_LIMIT_MAX_REQUESTS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_MAX_REQUESTS)
            .clamp(1, 100_000);

        let rate_limit_window_secs: u64 = std::env::var("MCP_RATE_LIMIT_WINDOW_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_WINDOW_SECS)
            .clamp(1, 3600);

        Ok(Self {
            service_name: service_name.to_string(),
            version: version.to_string(),
            bind_addr,
            bearer_token,
            allowed_hosts,
            allowed_origins,
            request_timeout: Duration::from_secs(timeout_secs),
            max_concurrency,
            rate_limit_max_requests,
            rate_limit_window: Duration::from_secs(rate_limit_window_secs),
        })
    }
}

struct AppState {
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
    rate_limiter: RateLimiter,
    approval: Option<Arc<ApprovalHub>>,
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

fn check_origin_header(headers: &HeaderMap, allowed_origins: &[String]) -> bool {
    match headers.get(header::ORIGIN) {
        None => true,
        Some(val) => match val.to_str() {
            Ok(origin) => origin_allowed(origin, allowed_origins),
            Err(_) => false,
        },
    }
}

fn extract_client_key(headers: &HeaderMap) -> String {
    for name in ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] {
        if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let first = val.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.chars().take(64).collect();
            }
        }
    }
    "local".to_string()
}

async fn rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let client_key = extract_client_key(req.headers());
    if let Err(retry_after) = state.rate_limiter.check(&client_key) {
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests").into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }
    next.run(req).await
}

fn approval_host_name(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    h.split(':')
        .next()
        .unwrap_or(&h)
        .trim_end_matches('.')
        .to_string()
}

fn request_is_on_approval_host(headers: &HeaderMap, hub: &ApprovalHub) -> bool {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| approval_host_name(h) == hub.approval_host())
        .unwrap_or(false)
}

fn token_has_page_audience(headers: &HeaderMap, hub: &ApprovalHub) -> bool {
    let audience = hub.audience();
    for name in [header::AUTHORIZATION.as_str(), "cf-access-jwt-assertion"] {
        if let Some(raw) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let token = raw
                .strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
                .unwrap_or(raw)
                .trim();
            if has_audience(token, audience) {
                return true;
            }
        }
    }
    false
}

async fn handle_healthz(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(hub) = &state.approval {
        if request_is_on_approval_host(&headers, hub) {
            return (
                StatusCode::MISDIRECTED_REQUEST,
                "mcp answers only on its own host name",
            )
                .into_response();
        }
    }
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
    if let Some(hub) = &state.approval {
        if request_is_on_approval_host(&headers, hub) {
            return (
                StatusCode::MISDIRECTED_REQUEST,
                "mcp answers only on its own host name",
            )
                .into_response();
        }
        if token_has_page_audience(&headers, hub) {
            return (
                StatusCode::FORBIDDEN,
                "the approval page needs its own Access application",
            )
                .into_response();
        }
    }

    if !check_host_header(&headers, &state.config.allowed_hosts) {
        return (StatusCode::FORBIDDEN, "Forbidden Host header").into_response();
    }

    if !check_origin_header(&headers, &state.config.allowed_origins) {
        return (StatusCode::FORBIDDEN, "Forbidden Origin header").into_response();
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
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

/// Build the hardened Axum router with `/mcp` and `/healthz`.
pub fn build_router(
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
) -> Router {
    build_router_with_approval(config, registry, health_probe, None)
}

/// The same router, plus the approval page of this server when `approval` is set.
pub fn build_router_with_approval(
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
    approval: Option<Arc<ApprovalHub>>,
) -> Router {
    let request_timeout = config.request_timeout;
    let max_concurrency = config.max_concurrency.max(1);
    let rate_limiter = RateLimiter::new(config.rate_limit_max_requests, config.rate_limit_window);

    let state = Arc::new(AppState {
        config,
        registry,
        health_probe,
        rate_limiter,
        approval: approval.clone(),
    });

    let mcp = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/mcp", post(handle_mcp))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            rate_limit_middleware,
        ))
        .layer(ConcurrencyLimitLayer::new(max_concurrency))
        // A timeout (or a client that leaves) drops this future. A write tool has
        // stored its `intent` line by then, and its ticket adds `unknown` as the result.
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);
    match approval {
        Some(hub) => mcp.merge(
            crate::approval::approval_router(hub).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
        ),
        None => mcp,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("received SIGINT, starting graceful shutdown");
        }
        () = terminate => {
            tracing::info!("received SIGTERM, starting graceful shutdown");
        }
    }
}

/// Start the MCP Streamable HTTP server with graceful SIGTERM/SIGINT shutdown.
pub async fn serve(
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
) -> Result<(), std::io::Error> {
    serve_with_approval(config, registry, health_probe, None).await
}

/// Start the server, with the approval page when this server sends after the owner says yes.
pub async fn serve_with_approval(
    config: ServerConfig,
    registry: ToolRegistry,
    health_probe: Arc<dyn HealthProbe>,
    approval: Option<Arc<ApprovalHub>>,
) -> Result<(), std::io::Error> {
    let addr = config.bind_addr;
    let service = config.service_name.clone();
    let tool_count = registry.len();
    let read_only = registry.is_read_only();
    let app = build_router_with_approval(config, registry, health_probe, approval);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(
        service = %service,
        bind = %listener.local_addr()?,
        tools = tool_count,
        read_only,
        "starting MCP Streamable HTTP server"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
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

    let read_only = match crate::read_only::enabled_for_service(service_name) {
        Ok(read_only) => read_only,
        Err(err) => {
            tracing::error!(service = service_name, error = %err, "write switch error");
            eprintln!("{service_name}: {err}");
            std::process::exit(1);
        }
    };
    if let Some(old_name) = crate::read_only::legacy_env_name(service_name)
        .filter(|name| std::env::var_os(name).is_some())
    {
        tracing::warn!(
            service = service_name,
            "{old_name} is an old name and will be removed, use {} instead",
            crate::read_only::ENV_NAME
        );
    }

    let (mut registry, health_probe) = match build() {
        Ok(parts) => parts,
        Err(err) => {
            tracing::error!(service = service_name, error = %err, "client initialization error");
            eprintln!("{service_name} client error: {err}");
            std::process::exit(1);
        }
    };

    registry.set_read_only(read_only);

    AuditLogger::new(service_name).check_file();

    let bind = config.bind_addr;
    if let Err(err) = serve(config, registry, health_probe).await {
        tracing::error!(service = service_name, %bind, error = %err, "server exited with error");
        eprintln!("Server error: {err}");
        std::process::exit(1);
    }
}
