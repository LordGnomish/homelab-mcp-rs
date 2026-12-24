pub mod client;
pub mod config;
pub mod tools;
pub mod validate;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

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
    use mcp_core::test_support::{assert_answers, MarkedUpstream, R5_SECRET_MARKER as MARKER};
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
                        let members = match entity_id.as_str() {
                            "scene.dinner" | "scene.evening" | "group.lights" => {
                                Some(json!(["light.living_room"]))
                            }
                            "script.movie_mode" | "script.movie" | "script.evening" | "script.gone" => {
                                Some(json!(["light.living_room"]))
                            }
                            "automation.evening_lights" | "automation.dusk" | "automation.lights" => {
                                Some(json!(["light.living_room"]))
                            }
                            _ => None,
                        };
                        let mut body = json!({ "entity_id": entity_id, "state": "on" });
                        if let Some(entity_ids) = members {
                            body["attributes"] = json!({ "entity_id": entity_ids });
                        }
                        (StatusCode::OK, Json(body))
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
        build_test_registry_with_entities(
            base_url,
            token,
            audit,
            owner_devices,
            allowed_actions,
            Vec::new(),
        )
    }

    fn build_test_registry_with_entities(
        base_url: String,
        token: &str,
        audit: AuditLogger,
        owner_devices: Vec<String>,
        allowed_actions: Vec<String>,
        allowed_entities: Vec<String>,
    ) -> (ToolRegistry, HomeAssistantClient) {
        let cfg = HomeAssistantConfig {
            base_url,
            token: token.to_string(),
            tls_fingerprint: None,
            timeout_secs: 5,
            owner_devices,
            allowed_actions,
            allowed_entities,
        };
        let client = HomeAssistantClient::new(cfg).unwrap();
        let mut reg = ToolRegistry::new();
        register_tools(&mut reg, client.clone(), audit);
        (reg, client)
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
        assert!(parse_allowed_entities("").unwrap().is_empty());
        assert_eq!(
            parse_allowed_entities("light.kitchen, lock.front_door").unwrap(),
            vec!["light.kitchen".to_string(), "lock.front_door".to_string()]
        );
        assert!(parse_allowed_entities("not-an-entity").is_err());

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
        assert_eq!(ro_count, 11);
        assert_eq!(write_count, 2);
        assert!(reg.get("fire_event").is_none());
        assert!(reg.get("run_script").is_none());
        assert!(reg.get("trigger_automation").is_none());
    }

    #[tokio::test]
    async fn read_only_tools_and_filters_work() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));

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
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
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
        let states = get(|Path(entity_id): Path<String>| async move {
            let state = match entity_id.as_str() {
                "input_text.late" if !SET_BY_ANOTHER_CALL.swap(true, Ordering::Relaxed) => "",
                "input_text.late" | "input_text.note" => "Welcome",
                "input_number.target" => "21.5",
                "input_select.mode" => "home",
                "input_boolean.guests" | "light.hall" => "on",
                "lock.cellar" => "unavailable",
                "light.slow" => return Err(StatusCode::BAD_GATEWAY),
                _ => return Err(StatusCode::NOT_FOUND),
            };
            Ok(Json(
                json!({ "state": state, "attributes": { "mode": "text" } }),
            ))
        });
        let services = post(|| async { Json(json!([])) });
        let app = Router::new()
            .route("/api/states/{entity_id}", states)
            .route("/api/services/{domain}/{service}", services);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let audit = AuditLogger::new(SERVICE_NAME);
        let scripts = vec!["script.gone".to_string()];
        let (reg, _) =
            build_test_registry_with_lists(base_url, MOCK_HA_TOKEN, audit, vec![], scripts);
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
            [false, "run_script", {"entity_id": "script.gone"}]
        ]"#;
        let table: Vec<(bool, String, Value)> = serde_json::from_str(table).unwrap();
        for (is_ok, tool, args) in table {
            let answer = reg.get(&tool).unwrap().call(args.clone()).await;
            assert_eq!(answer.is_ok(), is_ok, "{tool} {args}");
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
        let (reg, _client) =
            build_test_registry(base, "example-ha-token", AuditLogger::new(SERVICE_NAME));
        mcp_core::test_support::assert_all_tools_enforce_schema(SERVICE_NAME, &reg, &hits).await;
    }

    #[tokio::test]
    async fn every_tool_is_named_and_cannot_send_to_a_person() {
        let (refuse_base, _port, hits) =
            mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (refuse_reg, _) =
            build_test_registry(refuse_base, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        let (allow_base, mock) = spawn_mock_ha().await;
        let (allow_reg, _) =
            build_test_registry(allow_base, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));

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

        assert_eq!(listed.len(), TOOL_COUNT);
        assert_eq!(table.len(), TOOL_COUNT);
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

        // Scripts and automations stay off call_service, with zero upstream calls.
        for (domain, service, entity_id) in [
            ("script", "turn_on", "script.movie_mode"),
            ("automation", "trigger", "automation.evening_lights"),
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
            .call(json!({ "entity_id": "script.movie_mode" }))
            .await
            .unwrap();
        listed_reg
            .get("trigger_automation")
            .unwrap()
            .call(json!({ "entity_id": "automation.evening_lights" }))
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
        let (reg, _) = build_test_registry_with_lists(
            upstream.base.clone(),
            MOCK_HA_TOKEN,
            AuditLogger::new(SERVICE_NAME),
            Vec::new(),
            vec!["script.movie".to_string(), "automation.dusk".to_string()],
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
                ("run_script", json!({ "entity_id": "script.movie" }), all),
                (
                    "trigger_automation",
                    json!({ "entity_id": "automation.dusk" }),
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

    #[derive(Default, Clone)]
    struct R6HaState {
        writes: Arc<Mutex<Vec<String>>>,
    }

    async fn spawn_r6_ha() -> (String, R6HaState) {
        let state = R6HaState::default();
        let app = Router::new()
            .route(
                "/api/states/{entity_id}",
                get(|headers: HeaderMap, Path(entity_id): Path<String>| async move {
                    if verify_bearer(&headers).is_err() {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "message": "Unauthorized" })),
                        );
                    }
                    let body = match entity_id.as_str() {
                        "scene.movie" => json!({
                            "entity_id": entity_id,
                            "state": "scening",
                            "attributes": { "entity_id": ["light.living_room", "lock.front_door"] }
                        }),
                        "scene.lights" => json!({
                            "entity_id": entity_id,
                            "state": "scening",
                            "attributes": { "entity_id": ["light.living_room"] }
                        }),
                        "scene.unknown" => json!({
                            "entity_id": entity_id,
                            "state": "scening",
                            "attributes": {}
                        }),
                        "lock.doors" => json!({
                            "entity_id": entity_id,
                            "state": "locked",
                            "attributes": { "entity_id": ["lock.front_door"] }
                        }),
                        "light.hallway" => json!({
                            "entity_id": entity_id,
                            "state": "on",
                            "attributes": { "entity_id": ["light.living_room"] }
                        }),
                        "light.entry" => json!({
                            "entity_id": entity_id,
                            "state": "on",
                            "attributes": { "entity_id": ["light.living_room", "lock.front_door"] }
                        }),
                        "script.unlock_door" | "automation.unlock_door" => json!({
                            "entity_id": entity_id,
                            "state": "off",
                            "attributes": { "entity_id": ["lock.front_door"] }
                        }),
                        "script.lights" | "automation.lights" => json!({
                            "entity_id": entity_id,
                            "state": "off",
                            "attributes": { "entity_id": ["light.living_room"] }
                        }),
                        "script.unknown" | "automation.unknown" => json!({
                            "entity_id": entity_id,
                            "state": "off",
                            "attributes": {}
                        }),
                        _ => json!({ "entity_id": entity_id, "state": "on" }),
                    };
                    (StatusCode::OK, Json(body))
                }),
            )
            .route(
                "/api/config/script/config/{id}",
                get(|headers: HeaderMap, Path(id): Path<String>| async move {
                    if verify_bearer(&headers).is_err() {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "message": "Unauthorized" })),
                        );
                    }
                    if id == "unknown" {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "Entity not found." })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "sequence": [{ "action": "light.turn_on", "target": { "entity_id": "light.living_room" } }]
                        })),
                    )
                }),
            )
            .route(
                "/api/config/automation/config/{id}",
                get(|headers: HeaderMap, Path(id): Path<String>| async move {
                    if verify_bearer(&headers).is_err() {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "message": "Unauthorized" })),
                        );
                    }
                    if id == "unknown" {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "Entity not found." })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "action": [{ "action": "light.turn_on", "target": { "entity_id": "light.living_room" } }]
                        })),
                    )
                }),
            )
            .route(
                "/api/services/{domain}/{service}",
                post(
                    |State(st): State<R6HaState>,
                     headers: HeaderMap,
                     Path((domain, service)): Path<(String, String)>,
                     Json(body): Json<Value>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({ "message": "Unauthorized" })),
                            );
                        }
                        st.writes
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/services/{domain}/{service} {body}"));
                        (
                            StatusCode::OK,
                            Json(json!([{ "entity_id": "light.living_room", "state": "on" }])),
                        )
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

    fn r6_registry(
        base_url: String,
        audit: AuditLogger,
        allowed_entities: Vec<String>,
    ) -> ToolRegistry {
        build_test_registry_with_entities(
            base_url,
            MOCK_HA_TOKEN,
            audit,
            Vec::new(),
            vec![
                "script.unlock_door".to_string(),
                "script.lights".to_string(),
                "script.unknown".to_string(),
                "automation.unlock_door".to_string(),
                "automation.lights".to_string(),
                "automation.unknown".to_string(),
            ],
            allowed_entities,
        )
        .0
    }

    async fn r6_refused(reg: &ToolRegistry, writes: &Mutex<Vec<String>>, tool: &str, args: Value) {
        let before = writes.lock().unwrap().len();
        let result = reg.get(tool).unwrap().call(args).await;
        assert!(
            matches!(result, Err(McpError::Forbidden(_))),
            "{tool} must refuse without the confirm, got {result:?}"
        );
        assert_eq!(
            writes.lock().unwrap().len(),
            before,
            "{tool}: refused call must make zero write calls"
        );
    }

    #[tokio::test]
    async fn a_scene_that_changes_a_lock_needs_the_confirm() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(base, AuditLogger::new(SERVICE_NAME), Vec::new());
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({ "domain": "scene", "service": "turn_on", "entity_id": "scene.movie" }),
        )
        .await;
        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "scene",
                "service": "turn_on",
                "entity_id": "scene.lights"
            }))
            .await
            .unwrap();
        assert_eq!(mock.writes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_script_that_changes_a_lock_needs_the_confirm() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(base, AuditLogger::new(SERVICE_NAME), Vec::new());
        r6_refused(
            &reg,
            &mock.writes,
            "run_script",
            json!({ "entity_id": "script.unlock_door" }),
        )
        .await;
        reg.get("run_script")
            .unwrap()
            .call(json!({ "entity_id": "script.lights" }))
            .await
            .unwrap();
        assert_eq!(mock.writes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_automation_that_changes_a_lock_needs_the_confirm() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(base, AuditLogger::new(SERVICE_NAME), Vec::new());
        r6_refused(
            &reg,
            &mock.writes,
            "trigger_automation",
            json!({ "entity_id": "automation.unlock_door" }),
        )
        .await;
        reg.get("trigger_automation")
            .unwrap()
            .call(json!({ "entity_id": "automation.lights" }))
            .await
            .unwrap();
        assert_eq!(mock.writes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_group_that_changes_a_lock_needs_the_confirm() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(base, AuditLogger::new(SERVICE_NAME), Vec::new());
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({ "domain": "light", "service": "turn_on", "entity_id": "light.entry" }),
        )
        .await;
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({ "domain": "group", "service": "turn_on", "entity_id": "group.lights" }),
        )
        .await;
        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "light",
                "service": "turn_on",
                "entity_id": "light.hallway"
            }))
            .await
            .unwrap();
        assert_eq!(mock.writes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unknown_affected_devices_need_the_confirm() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(base, AuditLogger::new(SERVICE_NAME), Vec::new());
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({ "domain": "scene", "service": "turn_on", "entity_id": "scene.unknown" }),
        )
        .await;
        r6_refused(
            &reg,
            &mock.writes,
            "run_script",
            json!({ "entity_id": "script.unknown" }),
        )
        .await;
        r6_refused(
            &reg,
            &mock.writes,
            "trigger_automation",
            json!({ "entity_id": "automation.unknown" }),
        )
        .await;
    }

    #[tokio::test]
    async fn trigger_automation_keeps_conditions_unless_asked() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(base, AuditLogger::new(SERVICE_NAME), Vec::new());
        reg.get("trigger_automation")
            .unwrap()
            .call(json!({ "entity_id": "automation.lights" }))
            .await
            .unwrap();
        reg.get("trigger_automation")
            .unwrap()
            .call(json!({
                "entity_id": "automation.lights",
                "skip_condition": true
            }))
            .await
            .unwrap();
        let writes = mock.writes.lock().unwrap().clone();
        assert_eq!(writes.len(), 2);
        assert!(writes[0].contains("\"skip_condition\":false"));
        assert!(writes[1].contains("\"skip_condition\":true"));
    }

    #[tokio::test]
    async fn allowed_entities_refuse_a_write_outside_the_list() {
        let (base, mock) = spawn_r6_ha().await;
        let reg = r6_registry(
            base,
            AuditLogger::new(SERVICE_NAME),
            vec!["light.living_room".to_string(), "scene.lights".to_string()],
        );
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({
                "domain": "light",
                "service": "turn_on",
                "entity_id": "light.kitchen"
            }),
        )
        .await;
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({
                "domain": "light",
                "service": "turn_on",
                "entity_id": "light.hallway"
            }),
        )
        .await;
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({
                "domain": "scene",
                "service": "turn_on",
                "entity_id": "scene.movie",
                "confirm_sensitive": true
            }),
        )
        .await;
        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "light",
                "service": "turn_on",
                "entity_id": "light.living_room"
            }))
            .await
            .unwrap();
        assert_eq!(mock.writes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_refused_confirm_is_written_to_the_audit_log() {
        let (base, mock) = spawn_r6_ha().await;
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_path = audit_dir.join(format!("ha-mcp-r6-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&audit_path);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let reg = r6_registry(base, audit, Vec::new());
        r6_refused(
            &reg,
            &mock.writes,
            "call_service",
            json!({ "domain": "scene", "service": "turn_on", "entity_id": "scene.movie" }),
        )
        .await;
        let contents = std::fs::read_to_string(&audit_path).unwrap();
        let refused: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|line: &Value| line["outcome"] == "refused")
            .collect();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["tool"], "call_service");
        assert_eq!(refused[0]["target"], "scene.movie");
        let _ = std::fs::remove_file(&audit_path);
    }
}
