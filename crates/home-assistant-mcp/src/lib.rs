pub mod client;
pub mod config;
pub mod tools;
pub mod validate;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::{Path, Query, State};
    use axum::http::{header, HeaderMap, Request, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use http_body_util::BodyExt;
    use mcp_core::audit::AuditLogger;
    use mcp_core::error::McpError;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::server::{build_router, ServerConfig};
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, BrokenUpstream, MarkedUpstream,
        R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use crate::client::{HomeAssistantClient, HomeAssistantHealthProbe};
    use crate::config::{HomeAssistantConfig, SERVICE_NAME, SERVICE_VERSION};
    use crate::tools::{register_tools, TOOL_COUNT};
    use crate::validate::{
        authorize_call_service, hide_logged_secrets, is_allowed_call_service_domain,
        parse_allowed_actions, parse_allowed_entities, parse_owner_devices, sanitize_log_line,
        validate_domain, validate_entity_id, validate_event_type, ALLOWED_CALL_SERVICE_DOMAINS,
    };

    const MOCK_HA_TOKEN: &str = "example-ha-long-lived-token-12345";

    #[derive(Default, Clone)]
    struct MockHaState {
        calls: Arc<Mutex<Vec<String>>>,
    }

    fn verify_bearer(headers: &HeaderMap) -> Result<(), StatusCode> {
        let got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got == format!("Bearer {MOCK_HA_TOKEN}") {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }

    async fn spawn_mock_ha() -> (String, MockHaState) {
        let state = MockHaState::default();

        let app = Router::new()
            .route(
                "/api/",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (StatusCode::OK, Json(json!({ "message": "API running." })))
                }),
            )
            .route(
                "/api/config",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "location_name": "Example Home",
                            "version": "2026.12.0",
                            "time_zone": "UTC"
                        })),
                    )
                }),
            )
            .route(
                "/api/states",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([
                            { "entity_id": "light.living_room", "state": "on" },
                            { "entity_id": "light.kitchen", "state": "off" },
                            { "entity_id": "sensor.outdoor_temperature", "state": "12.5" },
                            { "entity_id": "camera.door", "attributes": { "access_token": "example-camera-token" } },
                            { "entity_id": "input_text.wifi", "state": "example-wifi-text", "attributes": { "mode": "password" } },
                            { "entity_id": "text.guest_wifi_password", "state": "example-wifi-text-2", "attributes": { "mode": "text" } },
                            { "entity_id": "text.quoted", "state": "a\"b\\c", "attributes": { "mode": "password" } },
                            { "entity_id": "text.door", "state": "8152", "attributes": { "mode": "password" } },
                            { "entity_id": "text.empty", "state": "unknown", "attributes": { "mode": "password" } },
                            { "entity_id": "input_number.alarm_pin", "state": "4711.0", "attributes": {} },
                            { "entity_id": "sensor.cloud", "state": "ok", "attributes": { "token_type": "home", "status_code": "unknown", "api_key": "summer" } }
                        ])),
                    )
                }),
            )
            .route(
                "/api/states/{entity_id}",
                get(
                    |headers: HeaderMap, Path(entity_id): Path<String>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        if entity_id == "light.missing" {
                            return (StatusCode::NOT_FOUND, Json(json!({ "message": "Entity not found." })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "entity_id": entity_id, "state": "on" })),
                        )
                    },
                ),
            )
            .route(
                "/api/services",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([
                            { "domain": "light", "services": { "turn_on": {}, "turn_off": {} } },
                            { "domain": "lock", "services": { "lock": {}, "unlock": {} } }
                        ])),
                    )
                }),
            )
            .route(
                "/api/history/period",
                get(
                    |headers: HeaderMap, Query(params): Query<std::collections::HashMap<String, String>>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!([[{ "entity_id": params.get("filter_entity_id"), "state": "on" }]])),
                        )
                    },
                ),
            )
            .route(
                "/api/logbook",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([{ "entity_id": "light.living_room", "state": "on" }])),
                    )
                }),
            )
            .route(
                "/api/calendars",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([{ "entity_id": "calendar.family", "name": "Family" }])),
                    )
                }),
            )
            .route(
                "/api/calendars/{entity_id}",
                get(
                    |headers: HeaderMap, Path(entity_id): Path<String>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!([{ "summary": "Maintenance", "calendar": entity_id }])),
                        )
                    },
                ),
            )
            .route(
                "/api/template",
                post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
                    }
                    let tpl = body["template"].as_str().unwrap_or("");
                    if let Some(value) = tpl.strip_prefix("fails with ") {
                        let error = format!("ValueError: int got invalid input '{value}'");
                        return (StatusCode::BAD_REQUEST, json!({ "message": error }).to_string());
                    }
                    (StatusCode::OK, format!("rendered:{tpl}"))
                }),
            )
            .route(
                "/api/config/core/check_config",
                post(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (StatusCode::OK, Json(json!({ "result": "valid", "errors": null })))
                }),
            )
            .route(
                "/api/error_log",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
                    }
                    (
                        StatusCode::OK,
                        "2026-12-21 10:00:00 WARNING (MainThread) [test] slow sensor
                         2026-12-21 10:01:00 ERROR (MainThread) [test] failed with Bearer super-secret-xyz and api_key=abc123
                         2026-12-21 10:02:00 CRITICAL (MainThread) [test] critical issue
"
                            .to_string(),
                    )
                }),
            )
            .route(
                "/api/services/{domain}/{service}",
                post(
                    |State(st): State<MockHaState>,
                     headers: HeaderMap,
                     Path((domain, service)): Path<(String, String)>,
                     Json(body): Json<Value>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/services/{domain}/{service} {body}"));
                        (StatusCode::OK, Json(json!([{ "called": format!("{domain}.{service}") }])))
                    },
                ),
            )
            .route(
                "/api/events/{event_type}",
                post(
                    |State(st): State<MockHaState>,
                     headers: HeaderMap,
                     Path(event_type): Path<String>,
                     Json(body): Json<Value>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/events/{event_type} {body}"));
                        (StatusCode::OK, Json(json!({ "message": format!("Event {event_type} fired.") })))
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state)
    }

    fn build_test_registry(
        base_url: String,
        token: &str,
        audit: AuditLogger,
    ) -> (ToolRegistry, HomeAssistantClient) {
        build_test_registry_with_owner_devices(base_url, token, audit, Vec::new())
    }

    fn build_test_registry_with_owner_devices(
        base_url: String,
        token: &str,
        audit: AuditLogger,
        owner_devices: Vec<String>,
    ) -> (ToolRegistry, HomeAssistantClient) {
        build_test_registry_with_lists(base_url, token, audit, owner_devices, Vec::new())
    }

    fn build_test_registry_with_lists(
        base_url: String,
        token: &str,
        audit: AuditLogger,
        owner_devices: Vec<String>,
        allowed_actions: Vec<String>,
    ) -> (ToolRegistry, HomeAssistantClient) {
        build_test_registry_with_templates(
            base_url,
            token,
            audit,
            owner_devices,
            allowed_actions,
            false,
        )
    }

    fn build_test_registry_with_templates(
        base_url: String,
        token: &str,
        audit: AuditLogger,
        owner_devices: Vec<String>,
        allowed_actions: Vec<String>,
        templates: bool,
    ) -> (ToolRegistry, HomeAssistantClient) {
        let cfg = HomeAssistantConfig {
            base_url,
            token: token.to_string(),
            tls_fingerprint: None,
            timeout_secs: 5,
            owner_devices,
            allowed_actions,
            allowed_entities: Vec::new(),
            templates,
        };
        let client = HomeAssistantClient::new(cfg).unwrap();
        let mut reg = ToolRegistry::new();
        register_tools(&mut reg, client.clone(), audit);
        (reg, client)
    }

    fn build_test_registry_for_templates(
        base_url: String,
        token: &str,
        audit: AuditLogger,
    ) -> (ToolRegistry, HomeAssistantClient) {
        build_test_registry_with_templates(base_url, token, audit, Vec::new(), Vec::new(), true)
    }

    #[test]
    fn validators_and_sanitization_work() {
        assert_eq!(validate_domain("light").unwrap(), "light");
        assert!(validate_domain("Light").is_err());
        assert!(validate_domain("../etc").is_err());

        assert_eq!(
            validate_entity_id("light.living_room").unwrap(),
            "light.living_room"
        );
        assert!(validate_entity_id("no_dot").is_err());
        assert!(validate_entity_id("light.bad/path").is_err());

        assert_eq!(
            validate_event_type("custom.event_1").unwrap(),
            "custom.event_1"
        );
        assert!(validate_event_type("bad event").is_err());

        assert!(is_allowed_call_service_domain("lock"));
        assert!(is_allowed_call_service_domain("light"));
        assert!(!is_allowed_call_service_domain("notify"));
        assert!(!is_allowed_call_service_domain("script"));
        assert!(!ALLOWED_CALL_SERVICE_DOMAINS.contains(&"notify"));
        assert!(parse_owner_devices("").unwrap().is_empty());
        assert_eq!(
            parse_owner_devices("notify.owner_phone, notify.owner_tablet").unwrap(),
            vec![
                "notify.owner_phone".to_string(),
                "notify.owner_tablet".to_string()
            ]
        );
        assert!(parse_owner_devices("light.kitchen").is_err());
        assert!(parse_allowed_actions("").unwrap().is_empty());
        assert_eq!(
            parse_allowed_actions("script.movie_mode, automation.evening_lights").unwrap(),
            vec![
                "script.movie_mode".to_string(),
                "automation.evening_lights".to_string()
            ]
        );
        assert!(parse_allowed_actions("light.kitchen").is_err());
        assert!(parse_allowed_entities(" ").unwrap().is_empty());
        assert_eq!(
            parse_allowed_entities("light.hall, lock.door").unwrap(),
            ["light.hall", "lock.door"]
        );
        for typo in ["light.*", "all", "light.hall,", "light.hall;light.porch"] {
            assert!(parse_allowed_entities(typo).is_err(), "{typo}");
        }

        let empty_owner: Vec<String> = Vec::new();
        assert!(authorize_call_service(
            "light",
            "turn_on",
            Some("light.living_room"),
            &serde_json::Map::new(),
            &empty_owner,
            false,
        )
        .is_ok());
        assert!(authorize_call_service(
            "notify",
            "send_message",
            Some("notify.owner_phone"),
            &serde_json::Map::new(),
            &empty_owner,
            false,
        )
        .is_err());
        assert!(authorize_call_service(
            "script",
            "turn_on",
            Some("script.movie_mode"),
            &serde_json::Map::new(),
            &empty_owner,
            false,
        )
        .is_err());

        let sanitized = sanitize_log_line("failed Bearer tok12345 password=mysecret");
        assert!(!sanitized.contains("tok12345"));
        assert!(!sanitized.contains("mysecret"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn registry_has_default_tools_with_correct_annotations() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        assert_eq!(reg.len(), TOOL_COUNT);
        let defs = reg.list();
        let ro_count = defs
            .iter()
            .filter(|d| d.annotations.read_only_hint && !d.annotations.destructive_hint)
            .count();
        let write_count = defs
            .iter()
            .filter(|d| !d.annotations.read_only_hint && d.annotations.destructive_hint)
            .count();
        assert_eq!(ro_count, 10);
        assert_eq!(write_count, 2);
        assert!(reg.get("render_template").is_none());
        assert!(reg.get("fire_event").is_none());
        assert!(reg.get("run_script").is_none());
        assert!(reg.get("trigger_automation").is_none());
    }

    #[tokio::test]
    async fn render_template_is_listed_only_when_templates_are_on() {
        let (base_url, _) = spawn_mock_ha().await;
        let (off, _) = build_test_registry(
            base_url.clone(),
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );
        assert!(off.get("render_template").is_none());
        assert_eq!(off.len(), TOOL_COUNT);

        let (on, _) = build_test_registry_for_templates(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );
        assert!(on.get("render_template").is_some());
        assert_eq!(on.len(), TOOL_COUNT + 1);
        let rendered = on
            .get("render_template")
            .unwrap()
            .call(json!({ "template": "{{ 1 + 1 }}" }))
            .await
            .unwrap();
        assert_eq!(rendered["rendered"], "rendered:{{ 1 + 1 }}");
    }

    #[tokio::test]
    async fn read_only_tools_and_filters_work() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry_for_templates(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );

        let cfg = reg
            .get("get_config")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(cfg["location_name"], "Example Home");

        let lights = reg
            .get("list_states")
            .unwrap()
            .call(json!({ "domain": "light", "prefix": "light.living" }))
            .await
            .unwrap();
        assert_eq!(lights["total"], 1);
        assert_eq!(lights["states"][0]["entity_id"], "light.living_room");

        let st = reg
            .get("get_state")
            .unwrap()
            .call(json!({ "entity_id": "light.living_room" }))
            .await
            .unwrap();
        assert_eq!(st["state"], "on");

        let missing = reg
            .get("get_state")
            .unwrap()
            .call(json!({ "entity_id": "light.missing" }))
            .await;
        assert!(matches!(missing, Err(McpError::NotFound(_))));

        let svcs = reg
            .get("list_services")
            .unwrap()
            .call(json!({ "domain": "light" }))
            .await
            .unwrap();
        assert_eq!(svcs["count"], 1);

        let hist = reg
            .get("get_history")
            .unwrap()
            .call(json!({ "entity_id": "light.living_room" }))
            .await
            .unwrap();
        assert!(hist.is_array());

        let logbook = reg
            .get("get_logbook")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert!(logbook.is_array());

        let cals = reg
            .get("list_calendars")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(cals["count"], 1);

        let events = reg
            .get("get_calendar_events")
            .unwrap()
            .call(json!({
                "entity_id": "calendar.family",
                "start": "2026-12-21T00:00:00Z",
                "end": "2026-12-22T00:00:00Z"
            }))
            .await
            .unwrap();
        assert_eq!(events["count"], 1);

        let tpl = reg
            .get("render_template")
            .unwrap()
            .call(json!({ "template": "{{ 1 + 1 }}" }))
            .await
            .unwrap();
        assert_eq!(tpl["rendered"], "rendered:{{ 1 + 1 }}");
        let chk = reg
            .get("check_config")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(chk["result"], "valid");

        let err_log = reg
            .get("list_error_log_summary")
            .unwrap()
            .call(json!({ "max_lines": 10 }))
            .await
            .unwrap();
        assert_eq!(err_log["warning_count"], 1);
        assert_eq!(err_log["error_count"], 1);
        assert_eq!(err_log["critical_count"], 1);
        let tail_str = serde_json::to_string(&err_log["tail"]).unwrap();
        assert!(!tail_str.contains("super-secret-xyz"));
        assert!(!tail_str.contains("abc123"));
        assert!(tail_str.contains("[REDACTED]"));
    }

    /// The mock renders a template to its own text, so the template is what Home Assistant answers.
    #[tokio::test]
    async fn a_template_shows_no_current_secret() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry_for_templates(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );
        let render = reg.get("render_template").unwrap();
        for (template, shown) in [
            (
                "12.5 example-camera-token example-wifi-text example-wifi-text-2",
                "rendered:12.5 [REDACTED] [REDACTED] [REDACTED]",
            ),
            // Neither a longer number nor an everyday word is a secret.
            (
                "at home, 18152.7 kWh, 81520 h, midsummer, summers, unknown",
                "rendered:at home, 18152.7 kWh, 81520 h, midsummer, summers, unknown",
            ),
            (
                "PIN8152, 8152 h, a summer, 4711",
                "rendered:PIN[REDACTED], [REDACTED] h, a [REDACTED], [REDACTED]",
            ),
            // The signs of a secret as a list, `to_json`, `tojson`, `urlencode` and `escape` write them.
            (
                r#"a"b\c ['a"b\\c'] "a\"b\\c" "a\u0022b\u005cc" a%22b%5Cc a&#34;b\c"#,
                r#"rendered:[REDACTED] ['[REDACTED]'] "[REDACTED]" "[REDACTED]" [REDACTED] [REDACTED]"#,
            ),
        ] {
            let answer = render.call(json!({ "template": template })).await;
            assert_eq!(answer.unwrap()["rendered"], shown);
        }
        let template = json!({ "template": "fails with example-wifi-text" });
        let error = render.call(template).await.unwrap_err().to_string();
        assert!(error.contains("400") && error.contains("invalid input '[REDACTED]'"));
    }

    #[test]
    fn a_log_line_of_home_assistant_shows_no_secret() {
        let command = "[homeassistant.components.shell_command] Error running command: `curl";
        let sensor = "[homeassistant.components.command_line] Command failed (with return code 1):";
        let webhook = "[homeassistant.components.webhook]";
        let login = "me:abc";
        for (line, shown) in [
            (
                format!("{command} -u {login} http://192.0.2.9/`, return code: 7"),
                format!("{command} [REDACTED]`, return code: 7"),
            ),
            (
                format!("{command} -u {login} `cat a`, after: 60s"),
                format!("{command} [REDACTED]`, after: 60s"),
            ),
            (
                format!("{sensor} curl -u {login} http://192.0.2.9/"),
                format!("{sensor} curl [REDACTED]"),
            ),
            (format!("{sensor} reboot"), format!("{sensor} reboot")),
            (
                format!("{webhook} Webhook abc only supports POST methods"),
                format!("{webhook} Webhook [REDACTED] only supports POST methods"),
            ),
            (
                format!("{webhook} Received remote request for local webhook abc"),
                format!("{webhook} Received remote request for local webhook [REDACTED]"),
            ),
            (
                "Cannot reach http://192.0.2.9:8123/api/webhook/abc".to_string(),
                "Cannot reach http://192.0.2.9:8123/api/webhook/[REDACTED]".to_string(),
            ),
            (
                "SamsungTVWSBridge has provided a new token abc".to_string(),
                "SamsungTVWSBridge has provided a new token [REDACTED]".to_string(),
            ),
            (
                "Invalid value: abc de (length range 8 - 100)".to_string(),
                "Invalid value: [REDACTED] (length range 8 - 100)".to_string(),
            ),
            (
                "Value abc for text.door is too short (minimum length 8)".to_string(),
                "Value [REDACTED] for text.door is too short (minimum length 8)".to_string(),
            ),
        ] {
            assert_eq!(sanitize_log_line(&line), shown);
        }
        let next = "2026-12-21 10:00:01 ERROR next";
        assert_eq!(
            hide_logged_secrets(&format!("{sensor} curl -o a\n  -u me:abc\n{next}")),
            format!("{sensor} curl [REDACTED]\n{next}")
        );
    }

    #[tokio::test]
    async fn allow_list_and_write_tools_emit_audit_logs() {
        let (base_url, mock) = spawn_mock_ha().await;
        // Private, per-crate directory under the build tree (never the shared system temp dir).
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_path = audit_dir.join(format!("ha-mcp-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&audit_path);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, audit);

        let blocked_notify = reg
            .get("call_service")
            .unwrap()
            .call(json!({
                "domain": "notify",
                "service": "send_message",
                "entity_id": "notify.owner_phone",
                "service_data": { "message": "hello" }
            }))
            .await;
        assert!(matches!(blocked_notify, Err(McpError::Forbidden(_))));

        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "lock",
                "service": "lock",
                "entity_id": "lock.front_door",
                "confirm_sensitive": true
            }))
            .await
            .unwrap();

        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "light",
                "service": "turn_on",
                "entity_id": "light.living_room",
                "service_data": { "brightness_pct": 60 }
            }))
            .await
            .unwrap();

        assert!(reg.get("fire_event").is_none());
        assert!(reg.get("trigger_automation").is_none());
        assert!(reg.get("run_script").is_none());

        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_boolean.guest_mode", "value": true }))
            .await
            .unwrap();
        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_number.target_temp", "value": 21.5 }))
            .await
            .unwrap();
        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_select.house_mode", "value": "eco" }))
            .await
            .unwrap();
        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_text.status_note", "value": "ok" }))
            .await
            .unwrap();

        // Reject wrong domain for set_input_helper
        assert!(reg
            .get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "light.living_room", "value": true }))
            .await
            .is_err());

        let calls = mock.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 6);

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        let audit_lines: Vec<&str> = audit_contents.lines().collect();
        assert_eq!(audit_lines.len(), 13);
        let refused = audit_lines
            .iter()
            .filter(|line| serde_json::from_str::<Value>(line).unwrap()["outcome"] == "refused")
            .count();
        let ok = audit_lines
            .iter()
            .filter(|line| serde_json::from_str::<Value>(line).unwrap()["outcome"] == "ok")
            .count();
        assert_eq!(refused, 1);
        assert_eq!(ok, 6);
        for line in audit_lines {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["service"], SERVICE_NAME);
        }
        let _ = std::fs::remove_file(&audit_path);
    }

    /// Home Assistant answers 200 with an empty list if nothing had to change, if a device reports
    /// later, and also if it has left out what is not there, not available, or not allowed.
    #[tokio::test]
    async fn an_empty_answer_is_an_error_only_if_nothing_can_have_changed() {
        static SET_BY_ANOTHER_CALL: AtomicBool = AtomicBool::new(false);
        static STARTED: AtomicBool = AtomicBool::new(false);
        let states = get(|Path(entity_id): Path<String>| async move {
            let state = match entity_id.as_str() {
                "input_text.late" if !SET_BY_ANOTHER_CALL.swap(true, Ordering::Relaxed) => "",
                "input_text.late" | "input_text.note" => "Welcome",
                "input_number.target" => "21.5",
                "input_select.mode" => "home",
                "input_boolean.guests" | "light.hall" => "on",
                "automation.stopped" | "automation.started" => "on",
                "lock.cellar" => "unavailable",
                "light.slow" | "automation.unread" => return Err(StatusCode::BAD_GATEWAY),
                _ => return Err(StatusCode::NOT_FOUND),
            };
            let mut attributes = json!({ "mode": "text" });
            if entity_id.starts_with("automation.") {
                let again = entity_id.ends_with("started") && STARTED.swap(true, Ordering::Relaxed);
                attributes["last_triggered"] = json!(if again { "now" } else { "before" });
            }
            Ok(Json(json!({ "state": state, "attributes": attributes })))
        });
        let services = post(|| async { Json(json!([])) });
        let app = Router::new()
            .route("/api/states/{entity_id}", states)
            .route("/api/services/{domain}/{service}", services);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let audit = AuditLogger::new(SERVICE_NAME);
        let ids = "script.gone automation.stopped automation.started automation.unread";
        let actions = ids.split(' ').map(str::to_string).collect();
        let (reg, _) =
            build_test_registry_with_lists(base_url, MOCK_HA_TOKEN, audit, vec![], actions);
        let table = r#"[
            [true, "set_input_helper", {"entity_id": "input_text.note", "value": "Welcome"}],
            [true, "set_input_helper", {"entity_id": "input_text.late", "value": "Welcome"}],
            [false, "set_input_helper", {"entity_id": "input_text.note", "value": "too long"}],
            [false, "set_input_helper", {"entity_id": "input_text.gone", "value": ""}],
            [true, "set_input_helper", {"entity_id": "input_number.target", "value": 21.5}],
            [false, "set_input_helper", {"entity_id": "input_number.target", "value": 22}],
            [true, "set_input_helper", {"entity_id": "input_select.mode", "value": " home "}],
            [true, "set_input_helper", {"entity_id": "input_boolean.guests", "value": true}],
            [false, "set_input_helper", {"entity_id": "input_boolean.guests", "value": false}],
            [true, "call_service", {"domain": "light", "service": "toggle", "entity_id": "light.hall"}],
            [true, "call_service", {"domain": "light", "service": "toggle", "entity_id": "light.slow"}],
            [false, "call_service", {"domain": "light", "service": "toggle", "entity_id": "light.gone"}],
            [true, "call_service", {"domain": "light", "service": "toggle", "service_data": {"entity_id": ["light.gone", "light.hall"]}}],
            [true, "call_service", {"domain": "light", "service": "toggle", "entity_id": "light.gone", "service_data": {"area_id": "hall"}}],
            [true, "call_service", {"domain": "light", "service": "toggle", "service_data": {"area_id": "hall"}}],
            [false, "call_service", {"domain": "lock", "service": "lock", "entity_id": "lock.cellar", "confirm_sensitive": true}],
            [false, "run_script", {"entity_id": "script.gone", "confirm_sensitive": true}],
            [false, "trigger_automation", {"entity_id": "automation.stopped", "confirm_sensitive": true}],
            [true, "trigger_automation", {"entity_id": "automation.started", "confirm_sensitive": true}],
            [true, "trigger_automation", {"entity_id": "automation.unread", "confirm_sensitive": true}]
        ]"#;
        let table: Vec<(bool, String, Value)> = serde_json::from_str(table).unwrap();
        for (is_ok, tool, args) in table {
            let answer = reg.get(&tool).unwrap().call(args.clone()).await;
            assert_eq!(answer.is_ok(), is_ok, "{tool} {args}");
        }
    }

    #[tokio::test]
    async fn run_script_distinguishes_an_existing_run_from_a_new_start() {
        #[derive(Clone, Default)]
        struct MockScript {
            started: Arc<Mutex<Vec<String>>>,
            calls: Arc<Mutex<Vec<String>>>,
        }

        let mock = MockScript::default();
        let states = get(
            |State(mock): State<MockScript>, Path(entity_id): Path<String>| async move {
                let started = mock.started.lock().unwrap().contains(&entity_id);
                let (state, last_triggered) = match (entity_id.as_str(), started) {
                    ("script.already_running", _) => ("on", "before"),
                    ("script.started", false) => ("off", "before"),
                    ("script.started", true) => ("on", "now"),
                    ("script.restarted", false) => ("on", "before"),
                    ("script.restarted", true) => ("on", "now"),
                    _ => return Err(StatusCode::NOT_FOUND),
                };
                Ok(Json(json!({
                    "entity_id": entity_id,
                    "state": state,
                    "attributes": { "last_triggered": last_triggered }
                })))
            },
        );
        let services = post(
            |State(mock): State<MockScript>,
             Path((domain, service)): Path<(String, String)>,
             Json(body): Json<Value>| async move {
                assert_eq!((domain.as_str(), service.as_str()), ("script", "turn_on"));
                let entity_id = body["entity_id"].as_str().unwrap().to_string();
                mock.calls
                    .lock()
                    .unwrap()
                    .push(format!("POST {domain}/{service} {body}"));
                if entity_id != "script.already_running" {
                    mock.started.lock().unwrap().push(entity_id);
                }
                Json(json!([]))
            },
        );
        let app = Router::new()
            .route("/api/states/{entity_id}", states)
            .route("/api/services/{domain}/{service}", services)
            .with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let actions = [
            "script.already_running",
            "script.started",
            "script.restarted",
        ]
        .map(str::to_string)
        .to_vec();
        let (reg, _) = build_test_registry_with_lists(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            vec![],
            actions,
        );

        let mut answers = Vec::new();
        for entity_id in [
            "script.already_running",
            "script.started",
            "script.restarted",
        ] {
            answers.push(
                reg.get("run_script")
                    .unwrap()
                    .call(json!({ "entity_id": entity_id, "confirm_sensitive": true }))
                    .await,
            );
        }
        let calls = mock.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 3, "{calls:?}");
        let mut answers = answers.into_iter();
        let error = answers.next().unwrap().err().unwrap_or_else(|| {
            panic!("an existing run was acknowledged as a new start: {calls:?}")
        });
        assert!(error.to_string().contains("did not start again"), "{error}");
        assert!(
            error
                .to_string()
                .contains("still running from an earlier start"),
            "{error}"
        );
        for (entity_id, answer) in ["script.started", "script.restarted"]
            .into_iter()
            .zip(answers)
        {
            let error = answer.err();
            assert!(error.is_none(), "{entity_id}: {error:?}");
        }
    }

    #[tokio::test]
    async fn unauthorized_upstream_token_and_healthz_behave_correctly() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg_bad, client_bad) = build_test_registry(
            base_url.clone(),
            "wrong-token",
            AuditLogger::new(SERVICE_NAME),
        );
        let err = reg_bad
            .get("get_config")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, McpError::Upstream { status: 401, .. }));
        assert!(!client_bad.check_health().await);

        let (reg_ok, client_ok) =
            build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        let cfg = ServerConfig::with_defaults(
            SERVICE_NAME,
            SERVICE_VERSION,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8774),
            "example-mcp-token-123456",
        );
        let app = build_router(
            cfg,
            reg_ok,
            Arc::new(HomeAssistantHealthProbe::new(client_ok)),
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8774")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], SERVICE_NAME);
        assert_eq!(body["tool_count"], TOOL_COUNT);
        assert_eq!(body["upstream_ok"], true);
    }

    #[tokio::test]
    async fn domains_outside_the_allow_list_are_refused_without_upstream_calls() {
        let (base_url, mock) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));

        for domain in [
            "notify",
            "tts",
            "script",
            "scene",
            "automation",
            "group",
            "homeassistant",
            "conversation",
        ] {
            let res = reg
                .get("call_service")
                .unwrap()
                .call(json!({
                    "domain": domain,
                    "service": "toggle"
                }))
                .await;
            assert!(
                matches!(res, Err(McpError::Forbidden(_))),
                "expected domain {domain} to be refused by the allow-list"
            );
        }
        assert!(mock.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn owner_device_notify_is_allowed_only_when_configured() {
        let (base_url, mock) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry_with_owner_devices(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            vec!["notify.owner_phone".to_string()],
        );

        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "notify",
                "service": "send_message",
                "entity_id": "notify.owner_phone",
                "service_data": { "message": "hello" }
            }))
            .await
            .unwrap();

        let refused = reg
            .get("call_service")
            .unwrap()
            .call(json!({
                "domain": "notify",
                "service": "send_message",
                "entity_id": "notify.someone_else",
                "service_data": { "message": "hello" }
            }))
            .await;
        assert!(matches!(refused, Err(McpError::Forbidden(_))));
        assert_eq!(mock.calls.lock().unwrap().len(), 1);
    }

    /// Runs `call_service` with one owner device and tells whether the call reached
    /// Home Assistant.
    async fn call_service_passes(args: Value) -> bool {
        let (base_url, mock) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry_with_owner_devices(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            vec!["notify.owner_phone".to_string()],
        );
        let result = reg.get("call_service").unwrap().call(args).await;
        let reached = !mock.calls.lock().unwrap().is_empty();
        assert!(reached || matches!(result, Err(McpError::Forbidden(_))));
        reached
    }

    #[tokio::test]
    async fn notify_reaches_only_the_listed_device() {
        for args in [
            json!({ "service": "owner_phone", "service_data": { "message": "x" } }),
            json!({ "service": "send_message", "entity_id": "notify.owner_phone", "service_data": { "message": "x" } }),
        ] {
            let mut call = args.clone();
            call["domain"] = json!("notify");
            assert!(call_service_passes(call).await, "should pass: {args}");
        }
        for args in [
            json!({ "service": "someone_else", "service_data": { "message": "x" } }),
            json!({ "service": "someone_else", "service_data": { "message": "x", "target": "notify.owner_phone" } }),
            json!({ "service": "someone_else", "service_data": { "message": "x", "target": ["owner_phone"] } }),
            json!({ "service": "someone_else", "entity_id": "notify.owner_phone", "service_data": { "message": "x" } }),
            json!({ "service": "owner_phone", "service_data": { "message": "x", "target": "someone_else" } }),
            json!({ "service": "notify", "service_data": { "message": "x", "target": "notify.owner_phone" } }),
            json!({ "service": "send_message", "service_data": { "message": "x", "entity_id": ["notify.owner_phone", "notify.someone_else"] } }),
            json!({ "service": "send_message", "entity_id": "notify.owner_phone", "service_data": { "message": "x", "area_id": "kitchen" } }),
        ] {
            let mut call = args.clone();
            call["domain"] = json!("notify");
            assert!(
                !call_service_passes(call).await,
                "should be refused: {args}"
            );
        }
    }

    #[tokio::test]
    async fn locks_alarms_and_covers_need_the_confirm_and_the_exact_entity() {
        for (domain, service) in [
            ("lock", "unlock"),
            ("alarm_control_panel", "alarm_disarm"),
            ("cover", "open_cover"),
            ("valve", "open_valve"),
            ("siren", "turn_on"),
            ("water_heater", "turn_off"),
            ("scene", "turn_on"),
        ] {
            let entity = format!("{domain}.front");
            let call = json!({ "domain": domain, "service": service, "entity_id": entity });
            assert!(
                !call_service_passes(call.clone()).await,
                "{domain} without the confirm"
            );

            let mut confirmed = call.clone();
            confirmed["confirm_sensitive"] = json!(true);
            assert!(
                call_service_passes(confirmed.clone()).await,
                "{domain} with the confirm"
            );

            confirmed["service_data"] = json!({ "area_id": "hall" });
            assert!(
                !call_service_passes(confirmed).await,
                "{domain} for a whole area"
            );

            let nameless =
                json!({ "domain": domain, "service": service, "confirm_sensitive": true });
            assert!(
                !call_service_passes(nameless).await,
                "{domain} without an entity"
            );
        }
    }

    #[tokio::test]
    async fn everyday_calls_keep_working() {
        let area = json!({ "domain": "light", "service": "turn_off", "service_data": { "area_id": "kitchen" } });
        assert!(call_service_passes(area).await, "lights of one room");
        let scene = json!({ "domain": "scene", "service": "turn_on", "entity_id": "scene.dinner", "confirm_sensitive": true });
        assert!(call_service_passes(scene).await, "a scene");
        let apply = json!({ "domain": "scene", "service": "apply", "entity_id": "scene.dinner", "confirm_sensitive": true,
            "service_data": { "entities": { "lock.front": "unlocked" } } });
        assert!(
            !call_service_passes(apply).await,
            "a scene made up on the spot"
        );
    }

    #[tokio::test]
    async fn spoken_text_is_refused() {
        let id = "media-source://tts/tts.home?message=hello";
        for data in [
            json!({ "media_content_id": id, "media_content_type": "music" }),
            json!({ "media": { "media_content_id": id, "media_content_type": "music" } }),
        ] {
            let call = json!({ "domain": "media_player", "service": "play_media", "entity_id": "media_player.kitchen", "service_data": data });
            assert!(!call_service_passes(call).await);
        }
    }

    /// The states as Home Assistant sends them: a scene and a group name what is in them, a script
    /// and an automation do not. The requests come back as `GET light.hall` and `POST light/turn_on`.
    async fn spawn_house() -> (String, Arc<Mutex<Vec<String>>>) {
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let (reads, writes) = (Arc::clone(&requests), Arc::clone(&requests));
        let state = |Path(id): Path<String>| async move {
            reads.lock().unwrap().push(format!("GET {id}"));
            let inside = match id.as_str() {
                "scene.evening" => json!(["light.hall", "light.upstairs"]),
                "scene.leaving" => json!(["light.hall", "lock.front_door", "cover.gate"]),
                "scene.with_group" => json!(["light.hall", "group.doors"]),
                "scene.with_automation" => json!(["light.hall", "automation.night"]),
                "scene.empty" => json!([]),
                "scene.a_text" | "light.a_text" => json!("light.hall"),
                "scene.a_number" => json!(["light.hall", 1]),
                "group.doors" => json!(["lock.front_door"]),
                // Home Assistant keeps such a group in one domain, an extra integration may not.
                "switch.with_gate" => json!(["switch.fan", "cover.gate"]),
                "light.upstairs" => json!(["light.hall"]),
                "light.downstairs" => json!(["light.hall", "light.porch"]),
                "light.house" => json!(["light.upstairs", "light.downstairs"]),
                "light.circle" => json!(["light.other_circle"]),
                "light.other_circle" => json!(["light.circle"]),
                "light.slow_group" => json!(["light.slow"]),
                "scene.unread" | "light.unread" => return Err(StatusCode::BAD_GATEWAY),
                _ => Value::Null,
            };
            if id.starts_with("light.slow") {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            let mut attributes = json!({ "last_triggered": "2026-12-01T07:00:00+00:00" });
            if !inside.is_null() {
                attributes["entity_id"] = inside;
            }
            Ok(Json(json!({ "state": "on", "attributes": attributes })))
        };
        let service = |Path((domain, service)): Path<(String, String)>, body: String| async move {
            let request = format!("POST {domain}/{service} {body}");
            writes.lock().unwrap().push(request);
            Json(json!([{ "entity_id": "light.hall", "state": "on" }]))
        };
        let app = Router::new()
            .route("/api/states/{id}", get(state))
            .route("/api/services/{domain}/{service}", post(service));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, requests)
    }

    /// Makes one call with this list of allowed entities. Returns the error, the requests and the
    /// audit lines.
    async fn call_in_house(
        list: &[&str],
        tool: &str,
        args: &Value,
    ) -> (String, Vec<String>, Vec<Value>) {
        static FILES: AtomicUsize = AtomicUsize::new(0);
        let (base_url, requests) = spawn_house().await;
        let texts = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&dir).unwrap();
        let number = FILES.fetch_add(1, Ordering::Relaxed);
        let file = dir.join(format!("r6-{}-{number}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let client = HomeAssistantClient::new(HomeAssistantConfig {
            base_url,
            token: MOCK_HA_TOKEN.to_string(),
            tls_fingerprint: None,
            timeout_secs: 10,
            owner_devices: texts(&["notify.owner_phone"]),
            allowed_actions: texts(&["script.lamp", "script.other", "automation.lamp"]),
            allowed_entities: texts(list),
            templates: false,
        });
        let mut reg = ToolRegistry::new();
        let audit = AuditLogger::with_file(SERVICE_NAME, file.clone());
        register_tools(&mut reg, client.unwrap(), audit);
        let answer = reg.get(tool).unwrap().call(args.clone()).await;
        let lines = std::fs::read_to_string(&file).unwrap_or_default();
        let _ = std::fs::remove_file(&file);
        let lines = lines
            .lines()
            .map(|line| serde_json::from_str(line).unwrap());
        let requests = requests.lock().unwrap().clone();
        let error = answer.err().map(|error| error.to_string());
        (error.unwrap_or_default(), requests, lines.collect())
    }

    /// The call is refused for this reason, nothing is sent, and one line says what was asked.
    async fn assert_refused(list: &[&str], tool: &str, args: &Value, reason: &str) {
        let (error, requests, lines) = call_in_house(list, tool, args).await;
        assert!(error.contains(reason), "{tool} {args}: not for this reason");
        let sent = requests.iter().any(|request| request.starts_with("POST"));
        assert!(!sent, "{tool} {args}: it was sent");
        assert_eq!(lines.len(), 1, "{tool} {args}: audit lines");
        assert_eq!(lines[0]["outcome"], "refused", "{tool} {args}");
        let details = &lines[0]["details"];
        let same_error = details["error"] == error;
        assert!(same_error, "{tool} {args}: the reason in the line");
        let logged = &details.get("new").unwrap_or(details)["entity_id"];
        let asked = &args.get("service_data").unwrap_or(args)["entity_id"];
        assert_eq!(logged, asked, "{tool} {args}: the entities in the line");
    }

    /// The call goes out once, after this many states were read. Returns the request.
    async fn assert_sent(list: &[&str], tool: &str, args: &Value, read: usize) -> String {
        let (error, mut requests, lines) = call_in_house(list, tool, args).await;
        assert!(error.is_empty(), "{tool} {args}: refused");
        assert_eq!(lines.len(), 2, "{tool} {args}: audit lines");
        let sent = requests.pop().unwrap();
        assert!(sent.starts_with("POST"), "{tool} {args}: not sent");
        assert_eq!(requests.len(), read, "{tool} {args}: states read");
        sent
    }

    #[tokio::test]
    async fn what_can_change_a_sensitive_device_needs_the_confirm() {
        // What the call names, and what the refusal names.
        for (id, reason) in [
            (
                "scene.leaving",
                "lock.front_door, scene.leaving can change cover.gate",
            ),
            ("scene.with_group", "group.doors"),
            ("scene.with_automation", "automation.night"),
            ("scene.names_nothing", "any device"),
            ("scene.empty", "any device"),
            ("scene.a_text", "any device"),
            ("scene.a_number", "any device"),
            ("scene.unread", "any device"),
            ("switch.with_gate", "cover.gate"),
            ("script.lamp", "any device"),
            ("automation.lamp", "any device"),
        ] {
            let (tool, mut args, named) = match id.split_once('.').unwrap().0 {
                "script" => ("run_script", json!({ "entity_id": id }), 1),
                "automation" => ("trigger_automation", json!({ "entity_id": id }), 1),
                domain => {
                    let data = json!({ "entity_id": [format!("{domain}.evening"), id] });
                    let args =
                        json!({ "domain": domain, "service": "turn_on", "service_data": data });
                    ("call_service", args, 2)
                }
            };
            assert_refused(&[], tool, &args, &format!("{id} can change {reason}")).await;
            args["confirm_sensitive"] = json!(true);
            assert_sent(&[], tool, &args, named).await;
        }
        let gates = json!({ "domain": "cover", "service": "open_cover", "service_data": { "entity_id": ["cover.garage", "cover.gate"] } });
        assert_refused(&[], "call_service", &gates, "confirm_sensitive=true").await;
        for (domain, id) in [
            ("scene", "scene.evening"),
            ("light", "light.house"),
            ("light", "light.unread"),
        ] {
            let args = json!({ "domain": domain, "service": "turn_on", "entity_id": id });
            assert_sent(&[], "call_service", &args, 1).await;
        }
    }

    /// With a list, a call changes only what is on it. The confirm does not help.
    #[tokio::test]
    async fn a_call_changes_only_what_is_on_the_list() {
        let list = "light.hall light.upstairs light.downstairs light.house light.circle \
            light.other_circle light.unread light.a_text light.slow_group light.slow scene.evening \
            scene.leaving scene.names_nothing script.lamp automation.lamp input_boolean.guests \
            media_player.kitchen media_player.bath";
        let list: Vec<&str> = list.split_whitespace().collect();
        // Why the call is refused, or how many states are read before it goes out.
        let table = r#"[
            ["light", "turn_on", {}, "name its entities"],
            ["light", "turn_on", {"entity_id": []}, "name its entities"],
            ["light", "turn_on", {"area_id": "hall"}, "name its entities"],
            ["light", "turn_on", {"entity_id": "light.hall", "area_id": "hall"}, "name its entities"],
            ["light", "turn_on", {"entity_id": "light.hall", "device_id": "x"}, "name its entities"],
            ["light", "turn_on", {"entity_id": "light.hall", "label_id": "x"}, "name its entities"],
            ["light", "turn_on", {"entity_id": "light.hall", "floor_id": "x"}, "name its entities"],
            ["light", "turn_on", {"entity_id": "light.porch"}, "light.porch is not on it"],
            ["light", "turn_on", {"entity_id": ["light.hall", "light.porch"]}, "light.porch is not on it"],
            ["light", "turn_on", {"entity_id": "light.downstairs"}, "light.porch is not on it"],
            ["light", "turn_on", {"entity_id": "light.house"}, "light.porch is not on it"],
            ["light", "turn_on", {"entity_id": "light.unread"}, "nobody knows what light.unread changes"],
            ["light", "turn_on", {"entity_id": "light.a_text"}, "nobody knows what light.a_text changes"],
            ["light", "turn_on", {"entity_id": "light.slow_group"}, "nobody knows what light.slow"],
            ["light", "turn_on", {"entity_id": "light.hall"}, 1],
            ["light", "turn_on", {"entity_id": "light.upstairs"}, 2],
            ["light", "turn_on", {"entity_id": "light.circle"}, 2],
            ["scene", "turn_on", {"entity_id": "scene.leaving"}, "lock.front_door is not on it"],
            ["scene", "turn_on", {"entity_id": "scene.names_nothing"}, "nobody knows what scene.names_nothing changes"],
            ["scene", "turn_on", {"entity_id": "scene.evening"}, 3],
            ["media_player", "join", {"entity_id": "media_player.kitchen", "group_members": "media_player.hall"}, "media_player.hall is not on it"],
            ["media_player", "join", {"entity_id": "media_player.kitchen", "group_members": ["media_player.bath", "media_player.hall"]}, "media_player.hall is not on it"],
            ["media_player", "join", {"entity_id": "media_player.kitchen", "group_members": ["media_player.bath"]}, 2],
            ["notify", "owner_phone", {"message": "x"}, 0],
            ["notify", "send_message", {"entity_id": "notify.owner_phone", "message": "x"}, 1],
            ["run_script", null, {"entity_id": "script.other"}, "script.other is not on it"],
            ["run_script", null, {"entity_id": "script.lamp"}, 1],
            ["trigger_automation", null, {"entity_id": "automation.lamp"}, 1],
            ["set_input_helper", null, {"entity_id": "input_boolean.alarm", "value": true}, "input_boolean.alarm is not on it"],
            ["set_input_helper", null, {"entity_id": "input_boolean.guests", "value": true}, 1]
        ]"#;
        let table: Vec<(String, Option<String>, Value, Value)> =
            serde_json::from_str(table).unwrap();
        for (tool, service, data, expected) in table {
            let (tool, mut args) = match service {
                Some(service) => {
                    let args = json!({ "domain": tool, "service": service, "service_data": data });
                    ("call_service", args)
                }
                None => (tool.as_str(), data),
            };
            args["confirm_sensitive"] = json!(true);
            match expected.as_str() {
                Some(reason) => assert_refused(&list, tool, &args, reason).await,
                None => {
                    let read = expected.as_u64().unwrap() as usize;
                    assert_sent(&list, tool, &args, read).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn an_automation_keeps_its_conditions_unless_the_caller_says_otherwise() {
        for (skip, sent) in [
            (Value::Null, false),
            (json!(false), false),
            (json!(true), true),
        ] {
            let args = json!({ "entity_id": "automation.lamp", "skip_condition": skip, "confirm_sensitive": true });
            let request = assert_sent(&[], "trigger_automation", &args, 1).await;
            let expected = format!("\"skip_condition\":{sent}");
            assert!(request.contains(&expected), "{args}");
        }
    }

    #[tokio::test]
    async fn mcp_endpoint_enforces_auth_and_dispatches_tools_list() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, client) =
            build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        let cfg = ServerConfig::with_defaults(
            SERVICE_NAME,
            SERVICE_VERSION,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8774),
            "example-mcp-token-123456",
        );
        let app = build_router(cfg, reg, Arc::new(HomeAssistantHealthProbe::new(client)));

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8774")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8774")
                    .header(header::AUTHORIZATION, "Bearer example-mcp-token-123456")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let bytes = ok.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["result"]["tools"].as_array().unwrap().len(),
            TOOL_COUNT
        );
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (reg, _client) = build_test_registry(
            base.clone(),
            "example-ha-token",
            AuditLogger::new(SERVICE_NAME),
        );
        mcp_core::test_support::assert_all_tools_enforce_schema(SERVICE_NAME, &reg, &hits).await;
        let (reg_templates, _) = build_test_registry_for_templates(
            base,
            "example-ha-token",
            AuditLogger::new(SERVICE_NAME),
        );
        mcp_core::test_support::assert_all_tools_enforce_schema(
            SERVICE_NAME,
            &reg_templates,
            &hits,
        )
        .await;
    }

    #[tokio::test]
    async fn every_tool_is_named_and_cannot_send_to_a_person() {
        let (refuse_base, _port, hits) =
            mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (refuse_reg, _) = build_test_registry_for_templates(
            refuse_base,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );
        let (allow_base, mock) = spawn_mock_ha().await;
        let (allow_reg, _) = build_test_registry_for_templates(
            allow_base,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );

        let (default_base, _) = spawn_mock_ha().await;
        let (default_reg, _) =
            build_test_registry(default_base, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        assert!(default_reg.get("render_template").is_none());
        assert_eq!(default_reg.len(), TOOL_COUNT);

        let listed: Vec<String> = refuse_reg.list().into_iter().map(|d| d.name).collect();
        let table = [
            ("get_config", json!({}), false),
            ("list_states", json!({}), false),
            (
                "get_state",
                json!({ "entity_id": "light.living_room" }),
                false,
            ),
            ("list_services", json!({}), false),
            (
                "get_history",
                json!({ "entity_id": "light.living_room" }),
                false,
            ),
            ("get_logbook", json!({}), false),
            ("list_calendars", json!({}), false),
            (
                "get_calendar_events",
                json!({
                    "entity_id": "calendar.family",
                    "start": "2026-12-21T00:00:00Z",
                    "end": "2026-12-22T00:00:00Z"
                }),
                false,
            ),
            ("render_template", json!({ "template": "{{ 1 }}" }), false),
            ("check_config", json!({}), false),
            ("list_error_log_summary", json!({}), false),
            (
                "call_service",
                json!({
                    "domain": "notify",
                    "service": "send_message",
                    "entity_id": "notify.guest_phone",
                    "service_data": { "message": "hello" }
                }),
                true,
            ),
            (
                "set_input_helper",
                json!({ "entity_id": "input_boolean.guest_mode", "value": true }),
                false,
            ),
        ];

        assert_eq!(listed.len(), TOOL_COUNT + 1);
        assert_eq!(table.len(), TOOL_COUNT + 1);
        for name in &listed {
            assert!(
                table.iter().any(|(tool, _, _)| tool == name),
                "table must name tool {name}"
            );
        }

        for (tool, args, refused) in table {
            if refused {
                let handler = refuse_reg
                    .get(tool)
                    .unwrap_or_else(|| panic!("missing tool {tool}"));
                let before = hits.load(std::sync::atomic::Ordering::SeqCst);
                let result = handler.call(args).await;
                assert!(
                    matches!(result, Err(McpError::Forbidden(_))),
                    "{tool} must refuse a send-to-person path, got {result:?}"
                );
                assert_eq!(
                    hits.load(std::sync::atomic::Ordering::SeqCst),
                    before,
                    "{tool}: refused call must make zero upstream calls"
                );
            } else {
                let handler = allow_reg
                    .get(tool)
                    .unwrap_or_else(|| panic!("missing tool {tool}"));
                let def = handler.definition();
                assert!(
                    !def.description.to_lowercase().contains("notify")
                        || def.annotations.read_only_hint,
                    "{tool} must not send to a person"
                );
                handler.call(args).await.unwrap_or_else(|e| {
                    panic!("{tool} should run without sending to a person, got {e}")
                });
            }
        }

        let allowed_calls = mock.calls.lock().unwrap().clone();
        assert!(
            allowed_calls
                .iter()
                .all(|call| !call.contains("/api/services/notify/")),
            "allowed tools must not call notify"
        );

        // Indirect call_service targets are refused with zero upstream calls.
        for (domain, service, entity_id) in [
            ("script", "turn_on", "script.movie_mode"),
            ("automation", "trigger", "automation.evening_lights"),
            ("group", "turn_on", "group.lights"),
            ("homeassistant", "turn_on", "light.living_room"),
        ] {
            let before = hits.load(std::sync::atomic::Ordering::SeqCst);
            let result = refuse_reg
                .get("call_service")
                .unwrap()
                .call(json!({
                    "domain": domain,
                    "service": service,
                    "entity_id": entity_id
                }))
                .await;
            assert!(matches!(result, Err(McpError::Forbidden(_))));
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before);
        }

        assert!(refuse_reg.get("fire_event").is_none());
        assert!(refuse_reg.get("run_script").is_none());
        assert!(refuse_reg.get("trigger_automation").is_none());
    }

    #[tokio::test]
    async fn allowed_actions_table_covers_empty_listed_and_unlisted_ids() {
        let (empty_base, _port, empty_hits) =
            mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (empty_reg, _) =
            build_test_registry(empty_base, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        assert!(empty_reg.get("run_script").is_none());
        assert!(empty_reg.get("trigger_automation").is_none());
        assert_eq!(empty_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        let (listed_base, mock) = spawn_mock_ha().await;
        let (listed_reg, _) = build_test_registry_with_lists(
            listed_base,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            Vec::new(),
            vec![
                "script.movie_mode".to_string(),
                "automation.evening_lights".to_string(),
            ],
        );
        listed_reg
            .get("run_script")
            .unwrap()
            .call(json!({ "entity_id": "script.movie_mode", "confirm_sensitive": true }))
            .await
            .unwrap();
        listed_reg
            .get("trigger_automation")
            .unwrap()
            .call(json!({ "entity_id": "automation.evening_lights", "confirm_sensitive": true }))
            .await
            .unwrap();
        let listed_calls = mock.calls.lock().unwrap().clone();
        assert_eq!(listed_calls.len(), 2);
        assert!(listed_calls
            .iter()
            .any(|call| call.contains("skip_condition") && call.contains("false")));

        let (refuse_base, _port, hits) =
            mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (refuse_reg, _) = build_test_registry_with_lists(
            refuse_base,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            Vec::new(),
            vec![
                "script.movie_mode".to_string(),
                "automation.evening_lights".to_string(),
            ],
        );
        for (tool, entity_id) in [
            ("run_script", "script.other_script"),
            ("trigger_automation", "automation.other_rule"),
        ] {
            let before = hits.load(std::sync::atomic::Ordering::SeqCst);
            let result = refuse_reg
                .get(tool)
                .unwrap()
                .call(json!({ "entity_id": entity_id }))
                .await;
            assert!(
                matches!(result, Err(McpError::Forbidden(_))),
                "{tool} must refuse an ID that is not listed"
            );
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before);
        }
    }

    fn marked_answer(path: &str) -> Value {
        let picture = |kind: &str| format!("/api/{kind}_proxy/{kind}.door?token={MARKER}&cache=1");
        let camera = json!({
            "entity_id": "camera.door", "state": "idle", "last_changed": "2026-12-21T10:00:00Z",
            "attributes": { "friendly_name": "Door", "entity_picture": picture("camera") },
            "context": { "id": "01J", "user_id": null }
        });
        let player = json!({
            "entity_id": "media_player.tv", "state": "playing",
            "attributes": { "source_list": ["TV", "Radio"], "total_tokens": 1500, "entity_picture": picture("media_player") }
        });
        let password = json!({
            "entity_id": "input_text.wifi", "state": MARKER, "attributes": { "mode": "password", "max": 64 }
        });
        let named = json!({
            "entity_id": "text.guest_wifi_password", "state": MARKER, "attributes": { "mode": "text" }
        });
        let choice = json!({
            "entity_id": "input_select.door", "state": MARKER,
            "attributes": { "friendly_name": "Door PIN", "options": [MARKER], "initial": MARKER }
        });
        match path.trim_start_matches("/api/") {
            "config" => json!({
                "location_name": "Example Home", "version": "2026.12.0", "unit_system": { "length": "km" }
            }),
            "states/camera.door" => camera,
            "states/input_text.wifi" => password,
            // The recorder does not store the mode.
            "history/period" => json!([[
                { "entity_id": "input_text.wifi", "state": MARKER, "attributes": { "friendly_name": "WiFi" } },
                { "state": MARKER, "last_changed": "2026-12-21T11:00:00Z" }
            ]]),
            "logbook" => json!([
                { "entity_id": "light.living_room", "state": "on", "context_name": "Evening lights",
                  "context_entity_id": "automation.evening", "context_message": "triggered by sunset" },
                { "entity_id": "input_text.wifi", "state": MARKER }
            ]),
            "calendars" => json!([{ "entity_id": "calendar.family", "name": "Family" }]),
            "calendars/calendar.family" => json!([{
                "summary": "Call", "start": { "dateTime": "2026-12-21T12:00:00Z" }, "end": { "date": "2026-12-22" },
                "description": format!("https://meet.example.com/j/1?pwd={MARKER}")
            }]),
            "config/core/check_config" => json!({
                "result": "invalid", "errors": format!("Invalid config, got {{'password': '{MARKER}'}}")
            }),
            "services" => json!([{ "domain": "lcn", "services": {
                "send_keys": { "name": "Send keys", "fields": { "keys": { "required": true } } },
                "set_pin": { "fields": { "pin": { "required": true, "default": MARKER, "example": MARKER } } }
            } }]),
            "template" => json!(format!("{{'access_token': '{MARKER}'}}")),
            "error_log" => json!(format!(
                "2026-12-21 10:00:00 ERROR (MainThread) [stream] rtsp://me:{MARKER}@192.0.2.30/live\n\
                 2026-12-21 10:00:01 ERROR (MainThread) [mqtt] got {{'user': 'me', 'password': '{MARKER}'}}\n\
                 2026-12-21 10:00:02 ERROR (MainThread) [homeassistant.components.shell_command] \
                 Error running command: `curl -o a\n  -u me:{MARKER}\n`, return code: 7"
            )),
            _ => json!([camera, player, password, named, choice]),
        }
    }

    /// History and logbook do not say in which mode a text field is.
    #[tokio::test]
    async fn history_and_logbook_ask_for_the_mode_of_a_text_field() {
        const NO_TEXT: [&str; 3] = ["unknown", "unavailable", ""];
        fn answer(path: &str) -> Value {
            let entry = |id: &str| json!({ "entity_id": id, "state": "typed" });
            let mode = |mode: &str| json!({ "state": "typed", "attributes": { "mode": mode } });
            match path.trim_start_matches("/api/") {
                "history/period" => {
                    let states = ["typed"].into_iter().chain(NO_TEXT);
                    json!([states
                        .map(|state| json!({ "state": state }))
                        .collect::<Value>()])
                }
                "logbook" => json!([
                    { "entity_id": "automation.a", "context_entity_id": "text.door", "context_state": "typed" },
                    entry("text.door"), entry("text.label"), entry("input_text.door_pin"),
                    entry("text.gone"), entry("sensor.door"),
                    { "entity_id": "text.door", "message": "was renamed" },
                    entry("number.door")
                ]),
                "states/text.door" => mode("password"),
                "states/text.label" | "states/input_text.door_pin" => mode("text"),
                "states/number.door" => json!({ "attributes": { "friendly_name": "Door PIN" } }),
                _ => json!({ "message": "Entity not found." }),
            }
        }
        let upstream = MarkedUpstream::spawn(answer, &[]).await;
        let audit = AuditLogger::new(SERVICE_NAME);
        let (reg, _) = build_test_registry(upstream.base.clone(), MOCK_HA_TOKEN, audit);
        let logbook = reg.get("get_logbook").unwrap().call(json!({})).await;
        let logbook = logbook.unwrap();
        assert_eq!(logbook[0]["context_state"], "[REDACTED]");
        assert!(logbook[6].get("state").is_none());
        for (i, id, shown) in [
            (1, "text.door", "[REDACTED]"),
            (2, "text.label", "typed"),
            (3, "input_text.door_pin", "[REDACTED]"),
            (4, "text.gone", "[REDACTED]"),
            (5, "sensor.door", "typed"),
            (7, "number.door", "[REDACTED]"),
        ] {
            assert_eq!(logbook[i]["state"], shown, "logbook: {id}");
            let args = json!({ "entity_id": id });
            let history = reg.get("get_history").unwrap().call(args).await.unwrap();
            assert_eq!(history[0][0]["state"], shown, "history: {id}");
            for (i, none) in NO_TEXT.iter().enumerate() {
                assert_eq!(history[0][i + 1]["state"], *none, "history: {id}");
            }
        }
    }

    /// The states of this house do not fit into memory as a whole, and its log is larger than the
    /// limit for one answer. The tools need only a small part of both.
    #[tokio::test]
    async fn a_big_house_fits() {
        let states = || async {
            let many = r#"{"entity_id":"sensor.a"},"#.repeat(80_000);
            format!(r#"[{many}{{"entity_id":"text.door","state":"8152"}}]"#)
        };
        let log = || async { "2026-12-21 ERROR no answer\n".repeat(400_000) };
        let app = Router::new()
            .route("/api/states", get(states))
            .route("/api/error_log", get(log))
            .route("/api/template", post(|| async { "door: 8152" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (reg, _) = build_test_registry_for_templates(
            base_url,
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
        );
        let (one, last) = (json!({ "limit": 1 }), json!({ "max_lines": 3 }));
        let template = json!({ "template": "x" });
        for (tool, args, field, shown) in [
            ("list_states", &one, "total", json!(80_001)),
            ("list_states", &one, "returned", json!(1)),
            (
                "render_template",
                &template,
                "rendered",
                json!("door: [REDACTED]"),
            ),
            (
                "list_error_log_summary",
                &last,
                "error_count",
                json!(400_000),
            ),
            ("list_error_log_summary", &last, "returned_lines", json!(3)),
        ] {
            let answer = reg.get(tool).unwrap().call(args.clone()).await.unwrap();
            assert!(answer[field] == shown, "{tool}: {field}");
        }
    }

    /// A condition that is not met, and a log without a problem.
    #[tokio::test]
    async fn an_empty_text_is_an_answer() {
        let empty = |path: &str| match path {
            "/api/states" => json!([]),
            _ => json!(""),
        };
        let upstream = MarkedUpstream::spawn(empty, &[]).await;
        let audit = AuditLogger::new(SERVICE_NAME);
        let (reg, _) =
            build_test_registry_for_templates(upstream.base.clone(), MOCK_HA_TOKEN, audit);
        let template = json!({ "template": "x" });
        let rendered = reg.get("render_template").unwrap().call(template).await;
        assert!(rendered.unwrap()["rendered"] == "");
        let log = reg
            .get("list_error_log_summary")
            .unwrap()
            .call(json!({}))
            .await;
        assert_eq!(log.unwrap()["total_lines"], 0);
    }

    #[tokio::test]
    async fn a_web_page_is_an_error() {
        let upstream = MarkedUpstream::spawn(|_| json!("<!doctype html>"), &[]).await;
        let audit = AuditLogger::new(SERVICE_NAME);
        let (reg, _) = build_test_registry(upstream.base.clone(), MOCK_HA_TOKEN, audit);
        let states = reg.get("list_states").unwrap().call(json!({})).await;
        assert!(states.unwrap_err().to_string().contains("web page"));
    }

    #[tokio::test]
    async fn tools_show_their_fields_and_no_secret() {
        const FREE: &[&str] = &["attributes", "unit_system", "fields"];
        let upstream = MarkedUpstream::spawn(marked_answer, FREE).await;
        let (reg, _) = build_test_registry_with_templates(
            upstream.base.clone(),
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            Vec::new(),
            vec!["script.movie".to_string(), "automation.dusk".to_string()],
            true,
        );
        let all = Some("");
        assert_answers(
            &reg,
            &upstream,
            &[
                ("get_config", json!({}), all),
                ("list_states", json!({}), all),
                ("get_state", json!({ "entity_id": "camera.door" }), all),
                ("get_state", json!({ "entity_id": "input_text.wifi" }), all),
                ("list_services", json!({}), None),
                // These two also read the state of the text field, so look at their own answer only.
                (
                    "get_history",
                    json!({ "entity_id": "input_text.wifi" }),
                    Some("/0"),
                ),
                ("get_logbook", json!({}), Some("/0")),
                ("list_calendars", json!({}), all),
                (
                    "get_calendar_events",
                    json!({
                        "entity_id": "calendar.family",
                        "start": "2026-12-21T00:00:00Z",
                        "end": "2026-12-22T00:00:00Z"
                    }),
                    all,
                ),
                ("check_config", json!({}), Some("/result")),
                ("render_template", json!({ "template": "x" }), None),
                ("list_error_log_summary", json!({}), None),
                ("list_error_log_summary", json!({ "max_lines": 2 }), None),
                // These answer with the states that they changed.
                (
                    "call_service",
                    json!({ "domain": "light", "service": "turn_on", "entity_id": "light.a" }),
                    all,
                ),
                (
                    "set_input_helper",
                    json!({ "entity_id": "input_boolean.a", "value": true }),
                    all,
                ),
                (
                    "run_script",
                    json!({ "entity_id": "script.movie", "confirm_sensitive": true }),
                    all,
                ),
                (
                    "trigger_automation",
                    json!({ "entity_id": "automation.dusk", "confirm_sensitive": true }),
                    all,
                ),
            ],
        )
        .await;

        let services = reg.get("list_services").unwrap().call(json!({})).await;
        let services = &services.unwrap()["services"][0]["services"];
        assert_eq!(services[0]["service"], "send_keys");
        assert_eq!(services[0]["fields"][0]["field"], "keys");
        assert_eq!(services[1]["service"], "set_pin");
        assert_eq!(services[1]["fields"][0]["required"], true);
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let (reg, client) = build_test_registry_with_templates(
            upstream.base.clone(),
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            Vec::new(),
            vec!["script.movie".to_string(), "automation.dusk".to_string()],
            true,
        );
        let probe = HomeAssistantHealthProbe::new(client);
        assert_health(&probe, &upstream, &["", "OK\n"]).await;
        let day = json!({
            "entity_id": "calendar.family",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z"
        });
        let helper = json!({ "entity_id": "input_boolean.guests", "value": true });
        let args = [
            (
                "call_service",
                json!({ "domain": "light", "service": "turn_on" }),
            ),
            ("get_calendar_events", day),
            ("get_history", json!({ "entity_id": "sensor.a" })),
            ("get_state", json!({ "entity_id": "sensor.a" })),
            (
                "run_script",
                json!({ "entity_id": "script.movie", "confirm_sensitive": true }),
            ),
            ("set_input_helper", helper),
            (
                "trigger_automation",
                json!({ "entity_id": "automation.dusk", "confirm_sensitive": true }),
            ),
        ];
        assert_broken_answers(&reg, &upstream, &args).await;
    }
}
