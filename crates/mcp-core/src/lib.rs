pub mod args;
pub mod audit;
pub mod error;
pub mod protocol;
pub mod security;
pub mod server;
pub mod tls;
pub mod validate;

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

    use crate::audit::AuditLogger;
    use crate::error::McpError;
    use crate::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
    use crate::security::{constant_time_bearer_check, host_allowed, parse_allowed_hosts};
    use crate::server::{build_router, HealthProbe, ServerConfig};
    use crate::tls::normalize_sha256_fingerprint;
    use crate::validate::{
        clamp_pagination, validate_disk_path, validate_id, validate_ipv4_or_cidr, validate_mac,
        validate_node_name, validate_port_spec, validate_snapname, validate_upid, validate_vmid,
    };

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
        ServerConfig {
            service_name: "test-mcp".to_string(),
            version: "0.1.0".to_string(),
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765),
            bearer_token: "example-secret-token-value-123456".to_string(),
            allowed_hosts: parse_allowed_hosts(None),
        }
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
}
