//! Login, page and queue together. Only Bridge SMTP is replaced.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use mcp_core::approval::{jwk_set, sign_test_token, ApprovalHub, ApprovalSettings};
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{build_router_with_approval, ServerConfig};
use proton_mcp::client::ProtonClient;
use proton_mcp::config::{ProtonConfig, TlsMode};
use proton_mcp::tools;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const OWNER: &str = "owner@example.com";
const AUD: &str = "approval-aud-tag";
const TEAM: &str = "https://team.cloudflareaccess.com";
const PAGE_HOST: &str = "approve.example.com";
const MCP_TOKEN: &str = "example-secret-token-value-123456";

struct SmtpState {
    messages: Vec<Vec<u8>>,
}

#[tokio::test]
async fn nothing_goes_out_without_the_page_and_an_approved_mail_goes_out_once() {
    let env = TestEnv::start().await;
    let app = env.router();

    let queued = env
        .call_tool(
            "proton_request_send",
            json!({
                "to": [{"name": "Ada Lovelace", "address": "ada@example.com"}],
                "subject": "Invoice",
                "body": "Please see the invoice.",
                "attachments": [{"filename": "invoice.pdf", "content_base64": "Zg=="}]
            }),
        )
        .await;
    assert_eq!(queued["status"], "waiting_for_owner");
    let id = queued["id"].as_str().unwrap().to_string();
    assert!(queued["approval_url"]
        .as_str()
        .unwrap()
        .starts_with("https://approve.example.com/approve/"));
    assert_eq!(env.smtp.lock().await.messages.len(), 0);

    // Without the page.
    let bare = app
        .clone()
        .oneshot(page_get(&id, None, None))
        .await
        .unwrap();
    assert_eq!(bare.status(), StatusCode::FORBIDDEN);

    // Service token: no e-mail.
    let service = env.token(json!({
        "iss": TEAM,
        "aud": AUD,
        "exp": now() + 600,
        "email": ""
    }));
    let resp = app
        .clone()
        .oneshot(page_get(&id, Some(&service), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // MCP token in Authorization.
    let owner = env.owner_token();
    let resp = app
        .clone()
        .oneshot(page_get(
            &id,
            Some(&owner),
            Some(&format!("Bearer {MCP_TOKEN}")),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Another e-mail.
    let other = env.token(json!({
        "iss": TEAM,
        "aud": AUD,
        "exp": now() + 600,
        "email": "other@example.com"
    }));
    let resp = app
        .clone()
        .oneshot(page_get(&id, Some(&other), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Bad signature.
    let mut bad = owner.clone();
    bad.replace_range(bad.len() - 4.., "xxxx");
    let resp = app
        .clone()
        .oneshot(page_get(&id, Some(&bad), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let page = app
        .clone()
        .oneshot(page_get(&id, Some(&owner), None))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html = body_text(page).await;
    assert!(html.contains("Ada Lovelace"), "{html}");
    assert!(html.contains("ada@example.com"), "{html}");
    assert!(html.contains("Invoice"), "{html}");
    assert!(html.contains("Please see the invoice."), "{html}");
    assert!(html.contains("invoice.pdf"), "{html}");
    assert!(
        html.contains("1 bytes") || html.contains("(1 bytes)"),
        "{html}"
    );
    let csrf = csrf_from(&html);

    // Without the one-time value.
    let resp = app
        .clone()
        .oneshot(page_post(&id, "send", "", Some(&owner)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(env.smtp.lock().await.messages.len(), 0);

    // First step.
    let resp = app
        .clone()
        .oneshot(page_post(&id, "send", &csrf, Some(&owner)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let page = app
        .clone()
        .oneshot(page_get(&id, Some(&owner), None))
        .await
        .unwrap();
    let html = body_text(page).await;
    assert!(html.contains("Yes, send to"), "{html}");
    assert!(html.contains("further down"), "{html}");
    let confirm = csrf_from(&html);

    // Two presses at the same time: one send.
    let (a, b) = tokio::join!(
        app.clone()
            .oneshot(page_post(&id, "confirm", &confirm, Some(&owner))),
        app.clone()
            .oneshot(page_post(&id, "confirm", &confirm, Some(&owner))),
    );
    assert_eq!(a.unwrap().status(), StatusCode::SEE_OTHER);
    assert_eq!(b.unwrap().status(), StatusCode::SEE_OTHER);

    wait_for_smtp(&env.smtp, 1).await;
    assert_eq!(env.smtp.lock().await.messages.len(), 1);
    let sent = String::from_utf8_lossy(&env.smtp.lock().await.messages[0]).into_owned();
    assert!(sent.contains("ada@example.com"), "{sent}");
    assert!(sent.contains("Invoice"), "{sent}");

    let page = app
        .clone()
        .oneshot(page_get(&id, Some(&owner), None))
        .await
        .unwrap();
    let html = body_text(page).await;
    assert!(html.contains("Sent"), "{html}");

    // Second press and reload say the same, and nothing goes out again.
    let _ = app
        .clone()
        .oneshot(page_post(&id, "confirm", &confirm, Some(&owner)))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(env.smtp.lock().await.messages.len(), 1);

    // /mcp on the page host never answers, and a page audience is refused on /mcp.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, PAGE_HOST)
                .header(header::AUTHORIZATION, format!("Bearer {MCP_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    let page_jwt = env.owner_token();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:8776")
                .header(header::AUTHORIZATION, format!("Bearer {MCP_TOKEN}"))
                .header("cf-access-jwt-assertion", page_jwt)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn after_the_time_limit_nothing_goes_out() {
    let env = TestEnv::start().await;
    let app = env.router();
    let queued = env
        .call_tool(
            "proton_request_send",
            json!({
                "to": ["ada@example.com"],
                "subject": "Later",
                "body": "Too late."
            }),
        )
        .await;
    let id = queued["id"].as_str().unwrap().to_string();
    expire_entry(&env.store, &id);
    let owner = env.owner_token();
    let page = app
        .clone()
        .oneshot(page_get(&id, Some(&owner), None))
        .await
        .unwrap();
    let html = body_text(page).await;
    assert!(html.contains("Nothing was sent"), "{html}");
    assert_eq!(env.smtp.lock().await.messages.len(), 0);
}

#[tokio::test]
async fn a_restart_keeps_the_result() {
    let env = TestEnv::start().await;
    let queued = env
        .call_tool(
            "proton_request_send",
            json!({
                "to": ["ada@example.com"],
                "subject": "Keep",
                "body": "Once."
            }),
        )
        .await;
    let id = queued["id"].as_str().unwrap().to_string();
    let owner = env.owner_token();
    let app = env.router();
    let html = body_text(
        app.clone()
            .oneshot(page_get(&id, Some(&owner), None))
            .await
            .unwrap(),
    )
    .await;
    let csrf = csrf_from(&html);
    let _ = app
        .clone()
        .oneshot(page_post(&id, "reject", &csrf, Some(&owner)))
        .await
        .unwrap();

    let restarted = env.restart_hub().await;
    let html = body_text(
        restarted
            .oneshot(page_get(&id, Some(&owner), None))
            .await
            .unwrap(),
    )
    .await;
    assert!(html.contains("Nothing was sent"), "{html}");
    assert!(html.contains("You said no."), "{html}");
}

#[tokio::test]
async fn a_failed_key_download_does_not_look_like_a_bad_login() {
    let env = TestEnv::start().await;
    let queued = env
        .call_tool(
            "proton_request_send",
            json!({
                "to": ["ada@example.com"],
                "subject": "Keys",
                "body": "Wait"
            }),
        )
        .await;
    let id = queued["id"].as_str().unwrap().to_string();
    let settings = ApprovalSettings::for_test(
        PAGE_HOST,
        TEAM,
        AUD,
        OWNER,
        &env.store,
        "http://127.0.0.1:1/cdn-cgi/access/certs",
    );
    let hub = ApprovalHub::open(
        settings,
        Arc::clone(&env.client) as Arc<dyn mcp_core::approval::Outbound>,
        AuditLogger::new("proton-mcp"),
        vec!["127.0.0.1:*".into()],
    )
    .unwrap();
    let mut cfg = ServerConfig::with_defaults(
        "proton-mcp",
        "0.1.0",
        "127.0.0.1:8776".parse().unwrap(),
        MCP_TOKEN,
    );
    cfg.allowed_hosts = vec!["127.0.0.1:*".into()];
    let app = build_router_with_approval(
        cfg,
        env.registry(),
        Arc::clone(&env.client) as Arc<dyn mcp_core::server::HealthProbe>,
        Some(hub),
    );
    let owner = env.owner_token();
    let resp = app
        .oneshot(page_get(&id, Some(&owner), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(resp).await;
    assert!(text.contains("cannot be checked right now"), "{text}");
}

#[tokio::test]
async fn the_limit_is_checked_before_anything_goes_upstream() {
    let env = TestEnv::start().await;
    for i in 0..10 {
        env.call_tool(
            "proton_request_send",
            json!({
                "to": ["ada@example.com"],
                "subject": format!("n{i}"),
                "body": "wait"
            }),
        )
        .await;
    }
    let err = env
        .try_tool(
            "proton_request_send",
            json!({
                "to": ["ada@example.com"],
                "subject": "n11",
                "body": "no"
            }),
        )
        .await
        .unwrap_err();
    assert!(err.contains("too many"), "{err}");
    assert_eq!(env.smtp.lock().await.messages.len(), 0);
}

struct TestEnv {
    store: std::path::PathBuf,
    smtp: Arc<Mutex<SmtpState>>,
    key: RsaPrivateKey,
    kid: String,
    client: Arc<ProtonClient>,
    hub: Arc<ApprovalHub>,
}

impl TestEnv {
    async fn start() -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "proton-approval-{}-{}-{}",
            std::process::id(),
            now(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let kid = "test-kid".to_string();
        let certs = spawn_certs(jwk_set(&kid, &key.to_public_key())).await;
        let (smtp_port, smtp, cert_sha256) = spawn_smtp().await;

        let settings = ApprovalSettings::for_test(
            PAGE_HOST,
            TEAM,
            AUD,
            OWNER,
            &dir,
            &format!("http://127.0.0.1:{certs}/cdn-cgi/access/certs"),
        );
        let cfg = ProtonConfig {
            bridge_host: "127.0.0.1".into(),
            bridge_imap_port: 1143,
            bridge_smtp_port: smtp_port,
            allow_non_loopback: false,
            tls_mode: TlsMode::StartTls,
            tls_server_name: "127.0.0.1".into(),
            cert_path: None,
            cert_sha256: Some(cert_sha256),
            username: "bob@example.com".into(),
            password: "bridge-test-password-123".into(),
            default_from: Some("bob@example.com".into()),
            drafts_mailbox: "Drafts".into(),
            read_only: false,
            timeout: std::time::Duration::from_secs(5),
            max_body_bytes: 65_536,
        };
        let client = ProtonClient::from_config(cfg, AuditLogger::new("proton-mcp")).unwrap();
        let hub = ApprovalHub::open(
            settings,
            Arc::new(client.clone()),
            AuditLogger::new("proton-mcp"),
            vec!["127.0.0.1:*".into(), "localhost:*".into()],
        )
        .unwrap();
        let client = Arc::new(client.with_hub(Arc::clone(&hub)));
        Self {
            store: dir,
            smtp,
            key,
            kid,
            client,
            hub,
        }
    }

    fn registry(&self) -> ToolRegistry {
        let mut registry = ToolRegistry::new();
        tools::register_all(&mut registry, Arc::clone(&self.client));
        registry.set_read_only(false);
        registry
    }

    fn router(&self) -> axum::Router {
        let mut cfg = ServerConfig::with_defaults(
            "proton-mcp",
            "0.1.0",
            "127.0.0.1:8776".parse().unwrap(),
            MCP_TOKEN,
        );
        cfg.allowed_hosts = vec!["127.0.0.1:*".into(), "localhost:*".into()];
        build_router_with_approval(
            cfg,
            self.registry(),
            Arc::clone(&self.client) as Arc<dyn mcp_core::server::HealthProbe>,
            Some(Arc::clone(&self.hub)),
        )
    }

    async fn restart_hub(&self) -> axum::Router {
        let settings = ApprovalSettings::for_test(
            PAGE_HOST,
            TEAM,
            AUD,
            OWNER,
            &self.store,
            &self.hub.settings.certs_url,
        );
        let hub = ApprovalHub::open(
            settings,
            Arc::clone(&self.client) as Arc<dyn mcp_core::approval::Outbound>,
            AuditLogger::new("proton-mcp"),
            vec!["127.0.0.1:*".into()],
        )
        .unwrap();
        let mut cfg = ServerConfig::with_defaults(
            "proton-mcp",
            "0.1.0",
            "127.0.0.1:8776".parse().unwrap(),
            MCP_TOKEN,
        );
        cfg.allowed_hosts = vec!["127.0.0.1:*".into()];
        build_router_with_approval(
            cfg,
            self.registry(),
            Arc::clone(&self.client) as Arc<dyn mcp_core::server::HealthProbe>,
            Some(hub),
        )
    }

    fn token(&self, claims: Value) -> String {
        sign_test_token(&self.key, &self.kid, &claims)
    }

    fn owner_token(&self) -> String {
        self.token(json!({
            "iss": TEAM,
            "aud": AUD,
            "exp": now() + 600,
            "email": OWNER
        }))
    }

    async fn call_tool(&self, name: &str, args: Value) -> Value {
        self.try_tool(name, args).await.unwrap()
    }

    async fn try_tool(&self, name: &str, args: Value) -> Result<Value, String> {
        self.registry()
            .get(name)
            .unwrap()
            .call(args)
            .await
            .map_err(|e| e.to_string())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn page_get(id: &str, jwt: Option<&str>, auth: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .uri(format!("/approve/{id}"))
        .header(header::HOST, PAGE_HOST);
    if let Some(jwt) = jwt {
        b = b.header("cf-access-jwt-assertion", jwt);
    }
    if let Some(auth) = auth {
        b = b.header(header::AUTHORIZATION, auth);
    }
    b.body(Body::empty()).unwrap()
}

fn page_post(id: &str, action: &str, csrf: &str, jwt: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/approve/{id}/{action}"))
        .header(header::HOST, PAGE_HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(jwt) = jwt {
        b = b.header("cf-access-jwt-assertion", jwt);
    }
    b.body(Body::from(format!("csrf={csrf}"))).unwrap()
}

async fn body_text(resp: axum::response::Response) -> String {
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

fn csrf_from(html: &str) -> String {
    let key = "name=\"csrf\" value=\"";
    let start = html.find(key).expect("csrf") + key.len();
    html[start..].split('"').next().unwrap().to_string()
}

async fn wait_for_smtp(smtp: &Arc<Mutex<SmtpState>>, n: usize) {
    for _ in 0..50 {
        if smtp.lock().await.messages.len() >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

fn expire_entry(dir: &std::path::Path, id: &str) {
    let path = dir.join("queue.json");
    let mut store: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for item in store["items"].as_array_mut().unwrap() {
        if item["id"] == id {
            item["expires_at"] = json!(1);
        }
    }
    std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();
}

async fn spawn_certs(set: Value) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new().route(
        "/cdn-cgi/access/certs",
        get(move || {
            let set = set.clone();
            async move { Json(set) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    port
}

async fn spawn_smtp() -> (u16, Arc<Mutex<SmtpState>>, [u8; 32]) {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let dir = std::env::temp_dir();
    static CERT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let pid = std::process::id();
    let seq = CERT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let key_path = dir.join(format!("smtp-key-{pid}-{seq}.pem"));
    let cert_path = dir.join(format!("smtp-cert-{pid}-{seq}.pem"));
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ])
        .output()
        .expect("openssl");
    assert!(status.status.success());
    let cert_der = CertificateDer::from_pem_file(&cert_path).unwrap();
    let key_der = PrivateKeyDer::from_pem_file(&key_path).unwrap();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_file(&cert_path);
    let digest = Sha256::digest(cert_der.as_ref());
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&digest);

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(SmtpState {
        messages: Vec::new(),
    }));
    let state2 = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let state = Arc::clone(&state2);
            tokio::spawn(async move {
                let _ = handle_smtp(tcp, acceptor, state).await;
            });
        }
    });
    (port, state, sha)
}

async fn handle_smtp(
    mut tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<SmtpState>>,
) -> std::io::Result<()> {
    tcp.write_all(b"220 mock ESMTP\r\n").await?;
    let mut buf = vec![0u8; 1024];
    // EHLO
    let _ = tcp.read(&mut buf).await?;
    tcp.write_all(b"250-mock\r\n250 STARTTLS\r\n").await?;
    let _ = tcp.read(&mut buf).await?;
    tcp.write_all(b"220 ready\r\n").await?;
    let tls = acceptor.accept(tcp).await?;
    let mut reader = BufReader::new(tls);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            reader
                .get_mut()
                .write_all(b"250-mock\r\n250 AUTH PLAIN\r\n")
                .await?;
        } else if upper.starts_with("AUTH") {
            reader.get_mut().write_all(b"235 ok\r\n").await?;
        } else if upper.starts_with("MAIL") || upper.starts_with("RCPT") {
            reader.get_mut().write_all(b"250 ok\r\n").await?;
        } else if upper.starts_with("DATA") {
            reader.get_mut().write_all(b"354 go\r\n").await?;
            let mut data = Vec::new();
            loop {
                let mut l = String::new();
                reader.read_line(&mut l).await?;
                if l == ".\r\n" || l == ".\n" {
                    break;
                }
                data.extend(l.as_bytes());
            }
            state.lock().await.messages.push(data);
            reader.get_mut().write_all(b"250 stored\r\n").await?;
        } else if upper.starts_with("QUIT") {
            reader.get_mut().write_all(b"221 bye\r\n").await?;
            break;
        } else {
            reader.get_mut().write_all(b"250 ok\r\n").await?;
        }
    }
    Ok(())
}
