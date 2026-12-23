pub mod args;
pub mod audit;
pub mod error;
pub mod protocol;
pub mod read_only;
pub mod security;
pub mod server;
pub mod tls;
pub mod validate;

#[doc(hidden)]
pub mod test_support;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use crate::audit::{change_details, AuditLogger};
    use crate::error::McpError;
    use crate::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
    use crate::security::{
        constant_time_bearer_check, host_allowed, origin_allowed, parse_allowed_hosts,
        parse_allowed_origins,
    };
    use crate::server::{build_router, HealthProbe, ServerConfig};
    use crate::tls::normalize_sha256_fingerprint;
    use crate::validate::{
        clamp_pagination, validate_disk_path, validate_id, validate_ipv4_or_cidr, validate_mac,
        validate_node_name, validate_port_spec, validate_snapname, validate_upid, validate_vmid,
    };
    use std::time::Duration;

    struct StaticHealth(bool, bool);

    #[async_trait]
    impl HealthProbe for StaticHealth {
        async fn check(&self) -> (bool, bool) {
            (self.0, self.1)
        }
    }

    struct EchoTool;

    #[async_trait]
    impl ToolHandler for EchoTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "echo_test".to_string(),
                description: "Echo input message".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "msg": { "type": "string" } },
                    "required": ["msg"]
                }),
                annotations: ToolAnnotations::read_only(),
            }
        }

        async fn call(&self, args: Value) -> Result<Value, McpError> {
            let msg = args
                .get("msg")
                .and_then(|v| v.as_str())
                .ok_or_else(|| McpError::Validation("msg is required".to_string()))?;
            Ok(json!({ "echo": msg }))
        }
    }

    fn test_config() -> ServerConfig {
        ServerConfig::with_defaults(
            "test-mcp",
            "0.1.0",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765),
            "example-secret-token-value-123456",
        )
    }

    #[test]
    fn bearer_auth_checks() {
        let token = "example-bearer-token-98765";
        assert!(constant_time_bearer_check(
            Some("Bearer example-bearer-token-98765"),
            token
        ));
        assert!(constant_time_bearer_check(
            Some("bearer example-bearer-token-98765"),
            token
        ));
        assert!(!constant_time_bearer_check(Some("Bearer wrong"), token));
        assert!(!constant_time_bearer_check(Some("Basic abc"), token));
        assert!(!constant_time_bearer_check(None, token));
        assert!(!constant_time_bearer_check(Some("Bearer "), ""));
    }

    #[test]
    fn host_allowlist_checks() {
        let allowed = parse_allowed_hosts(Some("127.0.0.1:*,localhost:*,mcp.example.com"));
        assert!(host_allowed("127.0.0.1:8765", &allowed));
        assert!(host_allowed("localhost:8769", &allowed));
        assert!(host_allowed("localhost", &allowed));
        assert!(host_allowed("mcp.example.com", &allowed));
        assert!(!host_allowed("evil.example.net:8765", &allowed));
        assert!(!host_allowed("192.0.2.10:8765", &allowed));
        assert!(!host_allowed("", &allowed));
        assert!(!host_allowed("127.0.0.1:8765/path", &allowed));
    }

    #[test]
    fn audit_redaction_strips_secrets() {
        let logger = AuditLogger::new("test-mcp");
        let payload = json!({
            "node": "pve01",
            "api_token": "super-secret",
            "nested": { "password": "hidden", "safe": "visible" }
        });
        let redacted = AuditLogger::redact_value(&payload);
        assert_eq!(redacted["node"], "pve01");
        assert_eq!(redacted["api_token"], "[REDACTED]");
        assert_eq!(redacted["nested"]["password"], "[REDACTED]");
        assert_eq!(redacted["nested"]["safe"], "visible");

        let line = logger.format_event("demo", "pve01", "start", "ok", &payload);
        assert!(!line.contains("super-secret"));
        assert!(!line.contains("hidden"));
        assert!(line.contains("[REDACTED]"));
    }

    #[test]
    fn tls_fingerprint_normalization() {
        let hex64 = "aa".repeat(32);
        let digest = normalize_sha256_fingerprint(&hex64).expect("valid hex");
        assert_eq!(digest, [0xaa; 32]);

        let colon = vec!["AA"; 32].join(":");
        let digest2 = normalize_sha256_fingerprint(&format!("sha256:{colon}")).expect("valid");
        assert_eq!(digest2, [0xaa; 32]);

        assert!(normalize_sha256_fingerprint("deadbeef").is_err());
        assert!(normalize_sha256_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn validators_enforce_strict_rules() {
        assert_eq!(validate_id("abc-123_4", "id").unwrap(), "abc-123_4");
        assert!(validate_id("../etc/passwd", "id").is_err());
        assert_eq!(validate_node_name("pve-node1").unwrap(), "pve-node1");
        assert!(validate_node_name("-badnode").is_err());
        assert_eq!(validate_vmid(100).unwrap(), 100);
        assert!(validate_vmid(99).is_err());
        assert_eq!(
            validate_ipv4_or_cidr("192.0.2.10/24", "ip").unwrap(),
            "192.0.2.10/24"
        );
        assert!(validate_ipv4_or_cidr("192.0.2.10/33", "ip").is_err());
        assert_eq!(
            validate_mac("AA-BB-CC-DD-EE-FF").unwrap(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert!(validate_mac("not-a-mac").is_err());
        assert_eq!(validate_port_spec("80-443").unwrap(), "80-443");
        assert!(validate_port_spec("443-80").is_err());
        assert!(validate_disk_path("/dev/nvme0n1").is_ok());
        assert!(validate_disk_path("/etc/shadow").is_err());
        assert!(validate_snapname("pre_upgrade-1").is_ok());
        assert!(validate_snapname("1bad").is_err());
        assert!(
            validate_upid("UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:").is_ok()
        );
        assert!(validate_upid("not-a-upid").is_err());
        assert_eq!(clamp_pagination(1, 200, 50).unwrap(), (1, 50));
    }

    #[tokio::test]
    async fn healthz_and_mcp_jsonrpc_flow() {
        let mut reg = ToolRegistry::new();
        reg.register(EchoTool);
        let app = build_router(test_config(), reg, Arc::new(StaticHealth(true, true)));

        // /healthz works without Bearer token on allowed Host
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8765")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["tool_count"], 1);
        assert_eq!(body["upstream_ok"], true);

        // /healthz rejects disallowed Host
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "attacker.example.org")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // /mcp rejects missing Bearer token
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8765")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // /mcp initialize + tools/list + tools/call succeed with valid Bearer token
        let auth = "Bearer example-secret-token-value-123456";
        for (method, params) in [
            ("initialize", json!({})),
            ("tools/list", json!({})),
            (
                "tools/call",
                json!({"name": "echo_test", "arguments": {"msg": "hello"}}),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header(header::HOST, "127.0.0.1:8765")
                        .header(header::AUTHORIZATION, auth)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body: Value =
                serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert!(body.get("error").is_none(), "unexpected error: {body}");
            if method == "tools/call" {
                assert_eq!(body["result"]["isError"], false);
                assert!(body["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("hello"));
            }
        }
    }

    struct SlowHealth(Duration);

    #[async_trait]
    impl HealthProbe for SlowHealth {
        async fn check(&self) -> (bool, bool) {
            tokio::time::sleep(self.0).await;
            (true, true)
        }
    }

    #[test]
    fn origin_allowlist_checks() {
        let defaults = parse_allowed_origins(None);
        assert!(origin_allowed("http://localhost", &defaults));
        assert!(origin_allowed("http://localhost:3000", &defaults));
        assert!(origin_allowed("http://127.0.0.1", &defaults));
        assert!(origin_allowed("http://127.0.0.1:8765", &defaults));
        assert!(origin_allowed("http://[::1]", &defaults));
        assert!(origin_allowed("http://[::1]:8765", &defaults));

        assert!(!origin_allowed("https://evil.example.com", &defaults));
        assert!(!origin_allowed(
            "http://localhost.evil.example.com",
            &defaults
        ));
        assert!(!origin_allowed(
            "http://127.0.0.1.evil.example.com",
            &defaults
        ));
        assert!(!origin_allowed("null", &defaults));
        assert!(!origin_allowed("", &defaults));
        assert!(!origin_allowed("javascript:alert(1)", &defaults));
        assert!(!origin_allowed("http://localhost:8765/path", &defaults));

        let custom = parse_allowed_origins(Some("https://portal.example.com, http://127.0.0.1:*"));
        assert!(origin_allowed("https://portal.example.com", &custom));
        assert!(!origin_allowed("https://portal.example.com:8443", &custom));
        assert!(origin_allowed("http://127.0.0.1:9000", &custom));
        assert!(!origin_allowed("https://other.example.com", &custom));
    }

    #[tokio::test]
    async fn mcp_origin_header_validation_and_security_headers() {
        let mut reg = ToolRegistry::new();
        reg.register(EchoTool);
        let mut cfg = test_config();
        cfg.allowed_origins = parse_allowed_origins(Some(
            "http://localhost:*,http://127.0.0.1:*,https://portal.example.com",
        ));
        let app = build_router(cfg, reg, Arc::new(StaticHealth(true, true)));
        let auth = "Bearer example-secret-token-value-123456";
        let ping_body = json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string();

        // 1. Absent Origin (non-browser MCP client) succeeds and returns full security headers
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8765")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(ping_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; frame-ancestors 'none'")
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );

        // 2. Allowed loopback & configured Origins succeed
        for origin in [
            "http://localhost",
            "http://localhost:5173",
            "http://127.0.0.1:8765",
            "https://portal.example.com",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header(header::HOST, "127.0.0.1:8765")
                        .header(header::ORIGIN, origin)
                        .header(header::AUTHORIZATION, auth)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(ping_body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "expected allowed origin {origin} to succeed"
            );
        }

        // 3. Disallowed Origin is rejected with 403 Forbidden (still carrying security headers)
        for bad_origin in [
            "https://evil.example.net",
            "http://localhost.evil.example.net",
            "null",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header(header::HOST, "127.0.0.1:8765")
                        .header(header::ORIGIN, bad_origin)
                        .header(header::AUTHORIZATION, auth)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(ping_body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected disallowed origin {bad_origin} to be rejected with 403"
            );
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some("default-src 'none'; frame-ancestors 'none'")
            );
            assert_eq!(
                resp.headers()
                    .get(header::REFERRER_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some("no-referrer")
            );
        }
    }

    #[tokio::test]
    async fn rate_limiting_returns_429_with_retry_after() {
        let mut reg = ToolRegistry::new();
        reg.register(EchoTool);
        let mut cfg = test_config();
        cfg.rate_limit_max_requests = 2;
        cfg.rate_limit_window = Duration::from_secs(60);
        let app = build_router(cfg, reg, Arc::new(StaticHealth(true, true)));

        for i in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/healthz")
                        .header(header::HOST, "127.0.0.1:8765")
                        .header("x-forwarded-for", "198.51.100.10")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "request {i} should pass");
        }

        // 3rd request from same client is rate-limited with 429 + Retry-After
        let blocked = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8765")
                    .header("x-forwarded-for", "198.51.100.10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(blocked.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(
            blocked
                .headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );

        // Different client IP still gets its own quota
        let other_client = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8765")
                    .header("x-forwarded-for", "198.51.100.20")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_client.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn timeout_returns_408_and_concurrency_cap_bounds_inflight() {
        let mut reg = ToolRegistry::new();
        reg.register(EchoTool);
        let mut cfg = test_config();
        cfg.request_timeout = Duration::from_millis(80);
        cfg.max_concurrency = 1;
        let app = build_router(cfg, reg, Arc::new(SlowHealth(Duration::from_millis(180))));

        // Single request exceeding timeout returns 408 Request Timeout with security headers
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8765")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; frame-ancestors 'none'")
        );

        // With max_concurrency=1 and handler taking 55ms, two concurrent requests serialize
        // so the first completes within 90ms and the second waits and times out at 90ms.
        let mut reg2 = ToolRegistry::new();
        reg2.register(EchoTool);
        let mut cfg2 = test_config();
        cfg2.request_timeout = Duration::from_millis(90);
        cfg2.max_concurrency = 1;
        let app2 = build_router(cfg2, reg2, Arc::new(SlowHealth(Duration::from_millis(55))));

        let req1 = Request::builder()
            .uri("/healthz")
            .header(header::HOST, "127.0.0.1:8765")
            .body(Body::empty())
            .unwrap();
        let req2 = Request::builder()
            .uri("/healthz")
            .header(header::HOST, "127.0.0.1:8765")
            .body(Body::empty())
            .unwrap();

        let (r1, r2) = tokio::join!(app2.clone().oneshot(req1), app2.clone().oneshot(req2));
        let statuses = [r1.unwrap().status(), r2.unwrap().status()];
        assert!(
            statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::REQUEST_TIMEOUT),
            "expected one 200 and one 408 under max_concurrency=1, got {statuses:?}"
        );
    }

    struct SlowWriteTool {
        audit: AuditLogger,
        started: Arc<std::sync::atomic::AtomicBool>,
        finished: Arc<std::sync::atomic::AtomicBool>,
        delay: Duration,
    }

    #[async_trait]
    impl ToolHandler for SlowWriteTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "slow_write".to_string(),
                description: "Write that waits on a slow upstream".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                annotations: ToolAnnotations::control(),
            }
        }

        async fn call(&self, _args: Value) -> Result<Value, McpError> {
            let details = change_details(
                json!("lab"),
                json!({"enabled": false}),
                json!({"enabled": true}),
            );
            let ticket = self.audit.intent("slow_write", "lab", "set", &details)?;
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.audit.result(&ticket, "ok", &details);
            self.finished
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({ "ok": true }))
        }
    }

    fn test_audit_file(label: &str) -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("mcp-core-{label}-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn read_audit_events(path: &std::path::Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn timeout_during_slow_write_still_leaves_the_intent_line() {
        let path = test_audit_file("timeout-intent");
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut reg = ToolRegistry::new();
        reg.register(SlowWriteTool {
            audit: AuditLogger::with_file("test-mcp", path.clone()),
            started: Arc::clone(&started),
            finished: Arc::clone(&finished),
            delay: Duration::from_millis(250),
        });
        let mut cfg = test_config();
        cfg.request_timeout = Duration::from_millis(80);
        let app = build_router(cfg, reg, Arc::new(StaticHealth(true, true)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8765")
                    .header(header::AUTHORIZATION, "Bearer example-secret-token-value-123456")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow_write","arguments":{}}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
        let events = read_audit_events(&path);
        assert!(
            events
                .iter()
                .any(|e| e["phase"] == "intent" && e["tool"] == "slow_write"),
            "timeout must still leave the intent line, got {events:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn cutting_the_client_during_a_slow_write_still_finds_the_intent_line() {
        use tokio::io::AsyncWriteExt;

        let path = test_audit_file("disconnect-intent");
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut reg = ToolRegistry::new();
        reg.register(SlowWriteTool {
            audit: AuditLogger::with_file("test-mcp", path.clone()),
            started: Arc::clone(&started),
            finished: Arc::clone(&finished),
            delay: Duration::from_millis(800),
        });
        let mut cfg = test_config();
        cfg.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        cfg.request_timeout = Duration::from_secs(5);
        let app = build_router(cfg, reg, Arc::new(StaticHealth(true, true)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow_write","arguments":{}}})
            .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer example-secret-token-value-123456\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            if tokio::time::Instant::now() > deadline {
                panic!("slow write never started");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(stream);

        assert!(
            !finished.load(std::sync::atomic::Ordering::SeqCst),
            "the slow upstream must still be running when the client leaves"
        );
        let events = read_audit_events(&path);
        assert!(
            events
                .iter()
                .any(|e| e["phase"] == "intent" && e["tool"] == "slow_write"),
            "cut connection must still leave the intent line, got {events:?}"
        );
        let _ = std::fs::remove_file(&path);
    }
}
