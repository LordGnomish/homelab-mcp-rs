//! Login, page and queue together. Only Cloudflare Access and Bridge are replaced, by one fake each.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use mail_parser::{MessageParser, MimeHeaders};
use mcp_core::approval::ApprovalSettings;
use mcp_core::audit::AuditLogger;
use mcp_core::server::{build_router_with, Parts, ServerConfig};
use mcp_core::test_support::{
    assert_all_tools_enforce_schema, assert_program_obeys_write_switch, break_or_repair, empty_dir,
    openssl, run_program, serve, spawn_counting_tcp_upstream, test_certificate,
};
use proton_mcp::client::ProtonClient;
use proton_mcp::config::{ProtonConfig, TlsMode, DEFAULT_BRIDGE_SMTP_PORT};
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RsaPublicKeyComponents, RSA_PKCS1_SHA256};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const PAGE: &str = "approve.example.com";
const MCP: &str = "127.0.0.1:8776";
const MCP_TOKEN: &str = "example-secret-token-value-123456";
const LOGIN: &str = "cf-access-jwt-assertion";

/// The signing keys `k1` and `k2` of the fake Access. Each run makes new ones.
fn key(id: &str) -> &'static RsaKeyPair {
    static KEYS: OnceLock<[RsaKeyPair; 2]> = OnceLock::new();
    let new = || {
        let bits = "rsa_keygen_bits:2048";
        let pem = openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", bits]);
        let key = PrivatePkcs8KeyDer::from_pem_slice(&pem).unwrap();
        RsaKeyPair::from_pkcs8(key.secret_pkcs8_der()).unwrap()
    };
    &KEYS.get_or_init(|| [new(), new()])[usize::from(id != "k1")]
}

/// The team domain of Cloudflare Access. It answers with the published keys, or with an error. The form of the keys is
/// the one of Cloudflare's documentation in 2026, nobody has recorded it.
#[derive(Clone)]
struct Access {
    team: String,
    published: Arc<Mutex<Option<Value>>>,
}

impl Access {
    async fn new() -> Self {
        let published = Arc::new(Mutex::new(None));
        let shown = Arc::clone(&published);
        let certs = move || async move {
            let keys: Option<Value> = shown.lock().unwrap().clone();
            keys.map(Json)
                .ok_or(StatusCode::BAD_GATEWAY)
                .into_response()
        };
        let team = serve(Router::new().route("/cdn-cgi/access/certs", get(certs))).await;
        let access = Self { team, published };
        access.publish(&["k1"]);
        access
    }

    /// Next to these keys stand one of another kind and one without an id.
    fn publish(&self, ids: &[&str]) {
        let mut keys = vec![
            json!({ "kid": "ec", "kty": "EC" }),
            json!({ "n": "AQAB", "e": "AQAB" }),
        ];
        for id in ids {
            let public = RsaPublicKeyComponents::<Vec<u8>>::from(key(id).public());
            let [n, e] = [public.n, public.e].map(|part| URL_SAFE_NO_PAD.encode(part));
            keys.push(json!({ "kid": id, "kty": "RSA", "alg": "RS256", "n": n, "e": e }));
        }
        *self.published.lock().unwrap() = Some(json!({ "keys": keys }));
    }

    /// The login of the owner, with these changes in its header or in its claims.
    fn login(&self, changes: Value) -> String {
        let mut head = json!({ "alg": "RS256", "kid": "k1" });
        let mut claims = json!({ "iss": self.team, "aud": ["the-page"], "exp": 4_000_000_000_u64, "email": "Owner@example.com" });
        for (name, value) in changes.as_object().unwrap() {
            let part = if head.get(name).is_some() {
                &mut head
            } else {
                &mut claims
            };
            part[name] = value.clone();
        }
        let [a, b] = [&head, &claims].map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
        let (signed, key) = (format!("{a}.{b}"), key(head["kid"].as_str().unwrap()));
        let mut signature = vec![0; key.public().modulus_len()];
        let random = SystemRandom::new();
        key.sign(
            &RSA_PKCS1_SHA256,
            &random,
            signed.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

const GONE: &str = "554 5.0.0 Error: No email was sent. The address ada@example.com does not exist. Correct the recipient and resend the message";
const LOST: &str = "554 5.0.0 Error: smtp: send message: failed to send draft: 422 POST /mail/v4/messages/1: Message has already been sent (Code=15034, Status=422)";
/// More answers of Bridge 3.27.3, from its steps before the one that sends. Recorded on 30 December 2026, only the web
/// addresses are shorter. The last six are not recorded, only read in its source (`internal/services/smtp/smtp.go`).
const BEFORE_THE_SEND: &[&str] = &[
    "554 5.0.0 Error: failed to read message: smtp: too long a line in input stream",
    "554 5.0.0 Error: failed to create parser: message: malformed MIME header line: no colon here",
    "554 5.0.0 Error: failed to parse message: failed to parse message header: failed to parse to: [Error offset=24]: expected ':' for group start",
    "554 5.0.0 Error: failed to get mail settings: received no response from API: Get \"/mail/v4/settings\": EOF",
    "554 5.0.0 Error: smtp: send message: smtp: invalid list of recipients draft",
    "554 5.0.0 Error: smtp: send message: smtp: message too large draft",
    "554 5.0.0 Error: smtp: send message: failed to create draft: 422 POST /mail/v4/messages: Storage quota exceeded (Code=2011, Status=422)",
    "554 5.0.0 Error: smtp: send message: failed to create attachments: failed to create attachments: failed to upload attachment: 422 POST /mail/v4/attachments: Too large (Code=2024, Status=422)",
    "554 5.0.0 Error: smtp: send message: smtp: get recipients: smtp: get send preferences: smtp: lookup recipient public key: failed to get public key for ada@example.com: 500 GET /core/v4/keys: Internal error (Code=0, Status=500)",
    "554 5.0.0 Error: failed to unlock user keys: no",
    "554 5.0.0 Error: failed to unlock address keys: no",
    "554 5.0.0 Error: failed to get first key: no",
    "554 5.0.0 Error: failed to get sending key: no",
    "554 5.0.0 Error: failed to get public key: no",
    "554 5.0.0 Error: smtp: send message: failed to create packages: no",
];

/// What is not SMTP, or does not agree with itself. The first one of each pair looks like "sent", the second one like
/// "not sent".
const NO_SMTP: &[[&str; 2]] = &[
    ["ok, sent", "no"],
    ["2500 OK: queued", "5540 5.0.0 Error: No email was sent"],
    ["25O 2.0.0 OK: queued", "S54 5.0.0 Error: No email was sent"],
    ["290 2.0.0 OK: queued", "954 5.0.0 Error: No email was sent"],
    ["250OK: queued", "554:5.0.0 Error: No email was sent"],
    [
        "250 2.0.0 OK: \0queued",
        "554 5.0.0 Error: No email was sent\u{7}.",
    ],
    [
        "250 2.0.0 OK: queued\r.",
        "554 5.0.0 Error: No email was sent\r.",
    ],
    [
        "250 2.0.0 OK: queued\n554 5.0.0 Error: no",
        "554 5.0.0 Error: No email was sent\n250 2.0.0 OK: queued",
    ],
    [
        "250-2.0.0 OK: queued\r\nno",
        "554-5.0.0 Error: No email was sent\r\nno",
    ],
    [
        "554-5.0.0 Error: no\r\n250 2.0.0 OK: queued",
        "250-2.0.0 OK: queued\r\n554 5.0.0 Error: No email was sent",
    ],
];

/// A Bridge that knows one login and one order of commands. Its lines, `GONE` and `LOST` were recorded on 24 December
/// 2026 from Bridge 3.27.3, with the fake Proton of its own tests behind it. Only the web address in `LOST` is shorter.
#[derive(Default)]
struct Bridge {
    /// Another answer to a command. The empty one ends the connection, `...` never comes, and with `...` behind it the
    /// connection ends in the middle of the answer.
    says: Mutex<HashMap<&'static str, &'static str>>,
    /// All commands, also of older connections.
    heard: Mutex<Vec<String>>,
    /// The addresses of an envelope, the sender first, and the mail.
    mails: Mutex<Vec<(Vec<String>, String)>>,
}

impl Bridge {
    async fn talk(&self, tcp: TcpStream, tls: TlsAcceptor) -> Option<()> {
        let hello = |more: &str| {
            format!("250-Hello localhost\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n{more}250-AUTH PLAIN LOGIN\r\n250 SIZE")
        };
        let mut plain = BufReader::new(tcp);
        self.say(&mut plain, "", "220 127.0.0.1 ESMTP Service Ready")
            .await?;
        self.hear(&mut plain, "EHLO localhost").await?;
        self.say(&mut plain, "EHLO", &hello("250-STARTTLS\r\n"))
            .await?;
        self.hear(&mut plain, "STARTTLS").await?;
        self.say(&mut plain, "STARTTLS", "220 2.0.0 Ready to start TLS")
            .await?;
        let mut stream = BufReader::new(tls.accept(plain.into_inner()).await.ok()?);
        self.hear(&mut stream, "EHLO localhost").await?;
        self.say(&mut stream, "EHLO", &hello("")).await?;
        let login = STANDARD.encode("\0bob@example.com\0example-bridge-password");
        let right = self.hear(&mut stream, "AUTH PLAIN ").await? == login;
        let welcome = if right {
            "235 2.0.0 Authentication succeeded"
        } else {
            "454 4.7.0 unknown error"
        };
        self.say(&mut stream, "AUTH", welcome).await?;
        let from = self.hear(&mut stream, "MAIL FROM:<").await?;
        let from = from.strip_suffix('>')?;
        let roger = format!("250 2.0.0 Roger, accepting mail from <{from}>");
        self.say(&mut stream, "MAIL", &roger).await?;
        let (mut envelope, mut text) = (vec![from.to_string()], String::new());
        loop {
            let line = self.hear(&mut stream, "").await?;
            if line == "DATA" {
                break;
            }
            let address = line.strip_prefix("RCPT TO:<")?.strip_suffix('>')?;
            let sure = format!("250 2.0.0 I'll make sure <{address}> gets this");
            self.say(&mut stream, "RCPT", &sure).await?;
            envelope.push(address.to_string());
        }
        self.say(
            &mut stream,
            "DATA",
            "354 2.0.0 Go ahead. End your data with <CR><LF>.<CR><LF>",
        )
        .await?;
        while !text.ends_with("\r\n.\r\n") {
            if stream.read_line(&mut text).await.ok()? == 0 {
                return None;
            }
        }
        self.heard.lock().unwrap().push(".".to_string());
        text.truncate(text.len() - 3);
        if !self.says.lock().unwrap().contains_key(".") {
            self.mails
                .lock()
                .unwrap()
                .push((envelope, text.replace("\r\n..", "\r\n.")));
        }
        self.say(&mut stream, ".", "250 2.0.0 OK: queued").await
    }

    /// The rest of a line that starts with `start`.
    async fn hear<S: AsyncRead + Unpin>(
        &self,
        stream: &mut BufReader<S>,
        start: &str,
    ) -> Option<String> {
        let mut line = String::new();
        stream.read_line(&mut line).await.ok().filter(|n| *n > 0)?;
        let line = line.trim_end();
        self.heard.lock().unwrap().push(line.to_string());
        line.strip_prefix(start).map(str::to_string)
    }

    async fn say<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut BufReader<S>,
        command: &str,
        normal: &str,
    ) -> Option<()> {
        let answer = self
            .says
            .lock()
            .unwrap()
            .get(command)
            .copied()
            .unwrap_or(normal)
            .to_string();
        match answer.as_str() {
            "" => return None,
            "..." => std::future::pending().await,
            _ => {}
        }
        let half = answer.strip_suffix("...");
        let line = half.map_or(format!("{answer}\r\n"), str::to_string);
        stream.get_mut().write_all(line.as_bytes()).await.ok()?;
        half.is_none().then_some(())
    }
}

/// The server with its page, in front of the two fakes.
struct House {
    app: Router,
    access: Access,
    bridge: Arc<Bridge>,
    config: ProtonConfig,
    server: ServerConfig,
    dir: PathBuf,
}

impl House {
    async fn new(name: &str) -> Self {
        let (certificate, bridge) = (test_certificate(), Arc::new(Bridge::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = ProtonConfig {
            bridge_host: "127.0.0.1".into(),
            bridge_imap_port: 1,
            bridge_smtp_port: listener.local_addr().unwrap().port(),
            allow_non_loopback: false,
            tls_mode: TlsMode::StartTls,
            tls_server_name: "127.0.0.1".into(),
            cert_path: None,
            cert_sha256: Some(certificate.sha256),
            username: "bob@example.com".into(),
            password: "example-bridge-password".into(),
            default_from: Some("bob@example.com".into()),
            drafts_mailbox: "Drafts".into(),
            read_only: false,
            timeout: Duration::from_secs(5),
            max_body_bytes: 65_536,
        };
        let (tls, fake) = (TlsAcceptor::from(certificate.server), Arc::clone(&bridge));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (fake, tls) = (Arc::clone(&fake), tls.clone());
                tokio::spawn(async move { fake.talk(tcp, tls).await });
            }
        });
        let dir = empty_dir(&format!("proton-{name}"));
        let access = Access::new().await;
        let mut server =
            ServerConfig::with_defaults("proton-mcp", "0", MCP.parse().unwrap(), MCP_TOKEN);
        server.rate_limit_max_requests = 100_000;
        let mut house = Self {
            app: Router::new(),
            access,
            bridge,
            config,
            server,
            dir,
        };
        house.start();
        house
    }

    /// What the program brings.
    fn parts(&self) -> Parts {
        let settings = ApprovalSettings {
            host: PAGE.into(),
            team: self.access.team.clone(),
            audience: "the-page".into(),
            owner: "owner@example.com".into(),
            dir: self.dir.join("queue"),
        };
        let audit = AuditLogger::with_file("proton-mcp", self.dir.join("audit.jsonl"));
        let client = ProtonClient::from_config(self.config.clone(), audit).unwrap();
        proton_mcp::parts(client, Some(settings)).unwrap()
    }

    /// Also a restart: only the files in the folder are left of the time before.
    fn start(&mut self) {
        let (tools, health, page) = self.parts();
        self.app = build_router_with(self.server.clone(), tools, health, page);
    }

    /// The assistant asks for a mail. Returns the path of the page on which it waits.
    async fn request(&self, mail: Value) -> Result<String, String> {
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "proton_request_send", "arguments": mail }
        });
        let token = format!("Bearer {MCP_TOKEN}");
        let head = [
            ("host", MCP),
            ("authorization", &token),
            ("content-type", "application/json"),
        ];
        let (_, _, answer) = self.http("POST", "/mcp", &head, &call.to_string()).await;
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        let text = answer["result"]["content"][0]["text"].as_str();
        if answer["result"]["isError"] != false {
            return Err(text.map_or(answer.to_string(), str::to_string));
        }
        let answer: Value = serde_json::from_str(text.unwrap()).unwrap();
        assert!(answer["status"] == "waiting_for_owner" && answer["valid_minutes"] == 30);
        let path = format!("/approve/{}", answer["id"].as_str().unwrap());
        assert_eq!(answer["approval_url"], format!("https://{PAGE}{path}"));
        Ok(path)
    }

    /// The word that the tool has for a mail. Next to it stands only the id, in every state.
    async fn became(&self, page: &str) -> String {
        let id = page.rsplit('/').next().unwrap();
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "proton_mail_status", "arguments": { "id": id } }
        });
        let token = format!("Bearer {MCP_TOKEN}");
        let head = [
            ("host", MCP),
            ("authorization", &token),
            ("content-type", "application/json"),
        ];
        let (_, _, answer) = self.http("POST", "/mcp", &head, &call.to_string()).await;
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(answer["result"]["isError"], false, "{answer}");
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        let answer: Value = serde_json::from_str(text).unwrap();
        let word = answer["status"].as_str().unwrap().to_string();
        assert_eq!(answer, json!({ "id": id, "status": word }));
        word
    }

    async fn http(
        &self,
        method: &str,
        path: &str,
        head: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in head {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let (parts, body) = self
            .app
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .into_parts();
        // No other page can show an answer inside of it or hold on to its window, also not an error.
        for (name, value) in [
            ("x-frame-options", "DENY"),
            ("cross-origin-opener-policy", "same-origin"),
            ("x-content-type-options", "nosniff"),
        ] {
            assert_eq!(parts.headers[name], value, "{method} {name}");
        }
        assert!(parts.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert!(parts.headers["cache-control"]
            .to_str()
            .unwrap()
            .starts_with("no-store"));
        (
            parts.status,
            parts.headers,
            body.collect().await.unwrap().to_bytes().to_vec(),
        )
    }

    /// What the owner gets. A button is a path behind the page, with its one-time value.
    async fn owner(&self, path: &str, value: Option<&str>) -> (StatusCode, String) {
        let login = self.access.login(json!({}));
        let own = format!("https://{PAGE}");
        let form = "application/x-www-form-urlencoded";
        let head = [
            ("host", PAGE),
            (LOGIN, &login),
            ("content-type", form),
            ("origin", &own),
        ];
        let (status, _, body) = match value {
            None => self.http("GET", path, &head[..2], "").await,
            Some(value) => {
                self.http("POST", path, &head, &format!("csrf={value}"))
                    .await
            }
        };
        (status, String::from_utf8(body).unwrap())
    }

    async fn see(&self, page: &str) -> String {
        let (status, html) = self.owner(page, None).await;
        assert_eq!(status, StatusCode::OK);
        html
    }

    /// The answer to every press leads back to the page, so a reload never presses again.
    async fn press(&self, page: &str, button: &str, value: &str) {
        let (status, _) = self.owner(&format!("{page}/{button}"), Some(value)).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{button}");
    }

    /// Send, and then the page of the second step.
    async fn first_yes(&self, page: &str) -> String {
        let value = one_time(&self.see(page).await);
        self.press(page, "send", &value).await;
        let html = self.see(page).await;
        assert_eq!(title(&html), "Really send it?");
        html
    }

    /// Both presses, and then the page with the result.
    async fn send(&self, page: &str) -> String {
        let value = one_time(&self.first_yes(page).await);
        self.press(page, "confirm", &value).await;
        self.result(page).await
    }

    async fn result(&self, page: &str) -> String {
        for _ in 0..500 {
            let html = self.see(page).await;
            if title(&html) != "It is being sent" {
                return html;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the send does not end")
    }

    fn mails(&self) -> usize {
        self.bridge.mails.lock().unwrap().len()
    }

    fn says(&self, command: &'static str, answer: &'static str) {
        self.bridge.says.lock().unwrap().insert(command, answer);
    }

    /// The one file of the queue.
    fn file(&self) -> PathBuf {
        let files = std::fs::read_dir(self.dir.join("queue")).unwrap();
        let mut files: Vec<_> = files.map(|file| file.unwrap().path()).collect();
        assert_eq!(files.len(), 1, "nothing old is left");
        files.remove(0)
    }

    /// Action, phase and outcome of each line in the audit log. Every line has the id of a mail.
    fn log(&self) -> Vec<[String; 3]> {
        let log = std::fs::read_to_string(self.dir.join("audit.jsonl")).unwrap();
        let lines = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap());
        let word = |value: &Value| value.as_str().unwrap_or("-").to_string();
        lines
            .map(|line| {
                assert_eq!(word(&line["target"]).len(), 32, "the id of a mail");
                ["action", "phase", "outcome"].map(|name| word(&line[name]))
            })
            .collect()
    }

    /// Whether something of a `short_mail` is still on the disk, in the queue or in the log.
    fn is_on_the_disk(&self) -> bool {
        let queue = std::fs::read_dir(self.dir.join("queue")).unwrap();
        let files = queue.map(|file| file.unwrap().path());
        let words = ["ada@example.com", "Hello", "The text.", "VGhlIGZpbGUu"];
        let found = |text: String| words.iter().any(|word| text.contains(word));
        // If a file has just gone, a server is at work and nobody knows yet.
        files
            .chain([self.dir.join("audit.jsonl")])
            .any(|file| std::fs::read_to_string(file).map_or(true, found))
    }
}

/// The title of the page. Every answer that the owner reads can be read on a phone too.
fn title(html: &str) -> &str {
    assert!(
        html.contains("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    );
    html.split("<h1>")
        .nth(1)
        .unwrap()
        .split("</h1>")
        .next()
        .unwrap()
}

/// The one-time value of the buttons.
fn one_time(html: &str) -> String {
    let value = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .expect("a button");
    value.split('"').next().unwrap().to_string()
}

/// Every text between `start` and `end`, as the owner reads it.
fn texts(html: &str, start: &str, end: &str) -> Vec<String> {
    let parts = html
        .split(start)
        .skip(1)
        .map(|part| part.split(end).next().unwrap());
    let read = |part: &str| {
        part.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&amp;", "&")
    };
    parts.map(read).collect()
}

/// So many seconds are over.
async fn later(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

/// Waits for something that comes in a moment.
async fn soon(ready: impl Fn() -> bool) {
    for _ in 0..500 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it does not come")
}

fn short_mail() -> Value {
    json!({
        "to": [{ "address": "ada@example.com" }], "subject": "Hello", "body": "The text.",
        "attachments": [{ "filename": "a.txt", "content_base64": "VGhlIGZpbGUu" }]
    })
}

#[tokio::test]
async fn only_the_owner_sees_the_page_and_presses_its_buttons() {
    let house = House::new("login").await;
    let page = house.request(short_mail()).await.unwrap();
    let (owner, mcp) = (house.access.login(json!({})), format!("Bearer {MCP_TOKEN}"));
    let (signed, signature) = owner.rsplit_once('.').unwrap();
    let mut other = URL_SAFE_NO_PAD.decode(signature).unwrap();
    other[100] ^= 1;
    let forged = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(other));
    let mut refused = vec![
        ("no login", 403, vec![("host", PAGE)]),
        ("no token", 403, vec![("host", PAGE), (LOGIN, "x")]),
        (
            "the token of /mcp",
            403,
            vec![("host", PAGE), ("authorization", &mcp)],
        ),
        (
            "the owner with the token of /mcp",
            403,
            vec![("host", PAGE), (LOGIN, &owner), ("authorization", &mcp)],
        ),
        (
            "the owner on another page",
            403,
            vec![
                ("host", PAGE),
                (LOGIN, &owner),
                ("origin", "https://example.org"),
            ],
        ),
        (
            "the owner on the host of /mcp",
            421,
            vec![("host", MCP), (LOGIN, &owner)],
        ),
        (
            "one bit of the signature",
            403,
            vec![("host", PAGE), (LOGIN, &forged)],
        ),
    ];
    let wrong = [
        (
            "a service token",
            json!({ "email": "", "common_name": "robot.access" }),
        ),
        ("another address", json!({ "email": "other@example.com" })),
        ("another audience", json!({ "aud": ["mcp"] })),
        ("almost the audience", json!({ "aud": "the-page-2" })),
        (
            "another team",
            json!({ "iss": "https://other.cloudflareaccess.com" }),
        ),
        ("a login that is over", json!({ "exp": 1_700_000_000 })),
        (
            "a login from the future",
            json!({ "nbf": 3_900_000_000_u64 }),
        ),
        ("no signature needed", json!({ "alg": "none" })),
        ("the key of somebody else", json!({ "kid": "k2" })),
    ];
    let wrong = wrong.map(|(what, change)| (what, house.access.login(change)));
    for (what, login) in &wrong {
        refused.push((what, 403, vec![("host", PAGE), (LOGIN, login)]));
    }
    for (step, button) in [("Send this mail?", "send"), ("Really send it?", "confirm")] {
        let value = one_time(&house.see(&page).await);
        for (what, expected, head) in &refused {
            let mut head = head.clone();
            head.push(("content-type", "application/x-www-form-urlencoded"));
            for (method, path) in [
                ("GET", ""),
                ("GET", "/files/0"),
                ("POST", "/send"),
                ("POST", "/confirm"),
                ("POST", "/reject"),
            ] {
                let (path, body) = (format!("{page}{path}"), format!("csrf={value}"));
                let (status, _, answer) = house.http(method, &path, &head, &body).await;
                assert_eq!(status, *expected, "{what}: {method}");
                let answer = String::from_utf8(answer).unwrap();
                let learns = title(&answer).len() > 60 || answer.contains("<p>");
                assert!(!learns, "{what} learns something");
            }
        }
        // None of that has changed anything, and the owner can go on.
        let html = house.see(&page).await;
        assert!(title(&html) == step && one_time(&html) == value, "{step}");
        house.press(&page, button, &value).await;
    }
    assert_eq!(title(&house.result(&page).await), "Sent");
    assert_eq!(house.mails(), 1);
    // The clock of Access is a little ahead, and the audience is a name instead of a list.
    let soon = SystemTime::now() + Duration::from_secs(30);
    let soon = soon.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let changes = json!({ "nbf": soon, "aud": "the-page" });
    let head = [("host", PAGE), (LOGIN, &house.access.login(changes))];
    assert_eq!(house.http("GET", &page, &head, "").await.0, 200);
}

#[tokio::test]
async fn mcp_and_the_page_do_not_share_a_host_or_a_login() {
    let house = House::new("mcp").await;
    let owner = house.access.login(json!({}));
    let name = house.access.login(json!({ "aud": "the-page" }));
    let (mcp, bearer) = (format!("Bearer {MCP_TOKEN}"), format!("Bearer {owner}"));
    for (what, host, authorization, login, expected) in [
        ("a normal call", MCP, &mcp, "", 200),
        ("the host of the page", PAGE, &mcp, "", 403),
        ("the login of the page", MCP, &mcp, owner.as_str(), 403),
        ("the same without a list", MCP, &mcp, name.as_str(), 403),
        ("the login of the page as the token", MCP, &bearer, "", 401),
    ] {
        let head = [
            ("host", host),
            ("authorization", authorization),
            ("content-type", "application/json"),
            (LOGIN, login),
        ];
        let ping = r#"{ "jsonrpc": "2.0", "id": 1, "method": "ping" }"#;
        assert_eq!(
            house.http("POST", "/mcp", &head, ping).await.0,
            expected,
            "{what}"
        );
    }
    let (status, ..) = house
        .http("GET", "/healthz", &[("host", PAGE), (LOGIN, &owner)], "")
        .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn a_withdrawn_key_ends_within_the_hour_and_a_failed_download_locks_nobody_out() {
    let house = House::new("keys").await;
    let page = house.request(short_mail()).await.unwrap();
    let look = |id: &'static str| {
        let (house, page) = (&house, &page);
        async move {
            let login = house.access.login(json!({ "kid": id }));
            house
                .http("GET", page, &[("host", PAGE), (LOGIN, &login)], "")
                .await
        }
    };
    let down = || *house.access.published.lock().unwrap() = None;
    down();
    let (status, _, text) = look("k1").await;
    assert_eq!(status, 503);
    assert!(String::from_utf8(text)
        .unwrap()
        .contains("cannot be checked right now"));
    house.access.publish(&["k1"]);
    later(5).await;
    assert_eq!(look("k1").await.0, 200);
    // Another key: the owner is not called a stranger only because the download fails.
    down();
    later(2 * 60).await;
    assert_eq!(look("k2").await.0, 503);
    assert_eq!(look("k1").await.0, 200, "the known key still counts");
    later(23 * 60 * 60).await;
    assert_eq!(look("k1").await.0, 200, "for a day");
    later(60 * 60).await;
    assert_eq!(look("k1").await.0, 503, "but not longer");
    house.access.publish(&["k1"]);
    later(60).await;
    assert_eq!(look("k1").await.0, 200);
    house.access.publish(&["k2"]);
    later(61 * 60).await;
    assert_eq!(look("k1").await.0, 403, "it was withdrawn");
    assert_eq!(look("k2").await.0, 200);
    // At most one download a minute, whoever asks.
    house.access.publish(&["k1", "k2"]);
    assert_eq!(look("k1").await.0, 403);
    later(60).await;
    assert_eq!(look("k1").await.0, 200);
}

/// People, texts and files as the page shows them, and as a parser reads them out of the mail.
#[tokio::test]
async fn what_the_owner_sees_is_what_goes_out() {
    let house = House::new("mail").await;
    let body =
        "Hello Ada,\r\n.a dot\r\n.\r\n\n<b>Grüße</b> &amp; \"quotes\"\rBcc: eve@example.org\n"
            .to_string()
            + &"x".repeat(2_000);
    let mail = json!({
        "from": "bob+news@example.com",
        "from_name": "Bob, the \"Boss\"",
        "to": [
            { "address": "ada@example.com", "name": " Lovelace, Ada (home); \"Countess\": \\ " },
            { "address": "eve@example.org" }
        ],
        "cc": [{ "address": "cy@example.org", "name": "Çiğdem Örnek ".repeat(7) }, { "address": "ADA@example.com" }],
        "bcc": [{ "address": "dan@example.net", "name": "Dr. Dan" }],
        "subject": "  Grüße = ? the \"office\", <1> ".to_string() + &"ü".repeat(200),
        "body": body,
        "attachments": [
            { "filename": " Rechnung März, 100%.pdf", "content_base64": "AJ8N\nCi4=\n" },
            { "filename": "a\"; x=.txt", "content_base64": "" }
        ]
    });
    let page = house.request(mail).await.unwrap();
    let html = house.see(&page).await;
    let people = |title: &str| -> Vec<(String, String)> {
        let lines = texts(&html, &format!("<p>{title}: <b><bdi>"), "</p>");
        let person = |line: &String| {
            let (address, name) = line.split_once("</bdi></b>").unwrap();
            let name = name.strip_prefix(", <bdi>").unwrap_or_default();
            (
                address.to_string(),
                name.trim_end_matches("</bdi>").to_string(),
            )
        };
        lines.iter().map(person).collect()
    };
    let [from, to, cc, bcc] = ["From", "To", "Cc", "Bcc"].map(people);
    assert_eq!([from.len(), to.len(), cc.len(), bcc.len()], [1, 2, 2, 1]);
    assert!(bcc[0].1 == "Dr. Dan", "names too");
    assert!(html.contains("Names come from the assistant."));
    let shown = texts(&html, "<pre dir=\"auto\">\n", "</pre>").remove(0);
    assert!(
        shown == body.replace("\r\n", "\n").replace('\r', "\n"),
        "the whole text"
    );
    let length = format!("<p>The text has {} characters:</p>", shown.chars().count());
    assert!(html.contains(&length));
    let subject = texts(&html, "<p>Subject: <b><bdi>", "</bdi>").remove(0);
    let names = texts(&html, "\"><bdi>", "</bdi></a>");
    let sizes = texts(&html, "</bdi></a>, ", "</p>");
    assert_eq!(sizes, ["5 bytes", "0 bytes"]);
    let mut files = vec![];
    for (number, name) in names.iter().enumerate() {
        let login = house.access.login(json!({}));
        let path = format!("{page}/files/{number}");
        let link = format!("<a href=\"{path}\" download=\"");
        let saved = texts(&html, &link, "\"><bdi>");
        assert!(saved == [name.as_str()], "a link for each file");
        let (status, head, bytes) = house
            .http("GET", &path, &[("host", PAGE), (LOGIN, &login)], "")
            .await;
        assert_eq!(
            (status.as_u16(), &head["content-disposition"]),
            (200, &"attachment".parse().unwrap())
        );
        assert_eq!(head["content-type"], "application/octet-stream");
        files.push((name.clone(), bytes));
    }

    let second = house.first_yes(&page).await;
    assert!(second.contains("<button>Yes, send to <bdi>ada@example.com</bdi> and 3 more</button>"));
    house.press(&page, "confirm", &one_time(&second)).await;
    assert_eq!(title(&house.result(&page).await), "Sent");
    let (envelope, raw) = house.bridge.mails.lock().unwrap().remove(0);
    let all = [&from[..], &to, &cc, &bcc]
        .concat()
        .into_iter()
        .map(|(address, _)| address);
    assert!(
        envelope == all.collect::<Vec<_>>(),
        "everybody on the page and nobody else"
    );
    // The longest line of a mail, and the longest encoded word (RFC 5322 and RFC 2047).
    let mut words = raw.split_whitespace().filter(|word| word.starts_with("=?"));
    assert!(raw.is_ascii() && raw.lines().all(|line| line.len() <= 998));
    assert!(words.all(|word| word.len() <= 75), "short words");
    assert!(
        !raw.contains("dan@example.net"),
        "the others see who is in Bcc"
    );
    let mail = MessageParser::default().parse(&raw).unwrap();
    let read = |list: Option<&mail_parser::Address>| -> Vec<(String, String)> {
        let list = list.unwrap().clone().into_list();
        let text = |part: Option<&str>| part.unwrap_or_default().to_string();
        list.iter()
            .map(|one| (text(one.address()), text(one.name())))
            .collect()
    };
    assert!(
        read(mail.from()) == from && read(mail.to()) == to && read(mail.cc()) == cc,
        "the same people"
    );
    assert!(mail.subject() == Some(&subject), "the same subject");
    assert!(mail.message_id().unwrap().ends_with("@example.com"));
    assert!(
        mail.body_text(0).unwrap().replace("\r\n", "\n") == shown,
        "the same text"
    );
    let sent = mail.attachments().map(|a| {
        (
            a.attachment_name().unwrap().to_string(),
            a.contents().to_vec(),
        )
    });
    assert!(sent.collect::<Vec<_>>() == files, "the same files");
}

#[tokio::test]
async fn what_could_not_go_out_as_it_is_shown_is_refused() {
    let house = House::new("names").await;
    let long = "x".repeat(101);
    for name in [
        "Tax <eve@example.org>, Ada",
        "eve@example.org",
        "eve\u{ff20}example.org",
        "eve\u{fe6b}example.org",
        "=?UTF-8?B?RXZl?=",
        "Ada >",
        "Ada\r\nBcc: x",
        "Ada\tx",
        &long,
    ] {
        let mut mail = short_mail();
        mail["from_name"] = json!(name);
        assert!(house
            .request(mail)
            .await
            .unwrap_err()
            .contains("a name in 'from'"));
        for list in ["to", "cc", "bcc"] {
            let mut mail = short_mail();
            mail[list] = json!([{ "address": "ada@example.com", "name": name }]);
            let error = house.request(mail).await.unwrap_err();
            assert!(error.contains(&format!("a name in '{list}'")), "{list}");
        }
    }
    let two = json!([{ "address": "ada@example.com, eve@example.org" }]);
    let many = json!(vec![json!({ "address": "ada@example.com" }); 51]);
    let files = json!(vec![short_mail()["attachments"][0].clone(); 6]);
    for (field, value) in [
        ("to", two.clone()),
        ("cc", two.clone()),
        ("bcc", two),
        ("from", json!("a@example.com,b@example.com")),
        ("from", json!("bob+a+b@example.com")),
        ("subject", json!("a\nBcc: b")),
        ("subject", json!("a =?UTF-8?Q?b?=")),
        ("to", many),
        ("attachments", files),
    ] {
        let mut mail = short_mail();
        mail[field] = value;
        assert!(
            house.request(mail).await.unwrap_err().contains(field),
            "{field}"
        );
    }
    for (name, content) in [
        ("a/b", "YQ=="),
        ("a\\b", "YQ=="),
        ("a\nb", "YQ=="),
        (" ", "YQ=="),
        ("=?UTF-8?Q?a?=", "YQ=="),
        ("a", "YQ"),
    ] {
        let mut mail = short_mail();
        mail["attachments"] = json!([{ "filename": name, "content_base64": content }]);
        assert!(house.request(mail).await.is_err(), "a file");
    }
}

#[tokio::test]
async fn hidden_characters_are_marked_everywhere() {
    let house = House::new("marks").await;
    let hidden = "a\u{200b}b";
    let mail = json!({
        "from_name": hidden, "subject": hidden, "body": hidden,
        "to": [{ "address": "ada@example.com", "name": hidden }],
        "attachments": [{ "filename": hidden, "content_base64": "YQ==" }]
    });
    let html = house.see(&house.request(mail).await.unwrap()).await;
    assert_eq!(html.matches("a<mark>[U+200B]</mark>b").count(), 5);
    assert!(html.contains("are not in the mail"));
    let html = house.see(&house.request(short_mail()).await.unwrap()).await;
    assert!(!html.contains("<mark>"));
}

#[tokio::test]
async fn two_steps_with_a_one_time_value_each_and_then_one_mail() {
    let house = House::new("steps").await;
    let page = house.request(short_mail()).await.unwrap();
    let html = house.see(&page).await;
    let first = one_time(&html);
    // Both were tried in Chromium at 390 x 844 on 25 December 2026. If one of them changes, press both buttons there
    // once more.
    let [script, style] = ["script", "style"].map(|tag| {
        let text = texts(&html, &format!("<{tag}>"), &format!("</{tag}>")).remove(0);
        STANDARD.encode(Sha256::digest(text))
    });
    assert_eq!(script, "3jXY28w1kYggrcK0BvGMlTC59e2jo5lnk0O8jhCGs1E=");
    assert_eq!(style, "XXvmTBDkYcLSy7k54UQdrrxdXRZKhwZcbryMgwLpEcI=");
    let login = house.access.login(json!({}));
    let (_, head, _) = house
        .http("GET", &page, &[("host", PAGE), (LOGIN, &login)], "")
        .await;
    // This script is the only one that may run.
    let rules = format!("default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script}'; base-uri 'none'; frame-ancestors 'none'");
    assert_eq!(head["content-security-policy"], rules);
    assert!(html.contains("<html lang=\"en\" translate=\"no\">"));
    // Cloudflare hides addresses in a page that it may change. A press needs its Origin.
    assert_eq!(head["cache-control"], "no-store, no-transform");
    assert_eq!(head["referrer-policy"], "same-origin");

    for (button, value) in [
        ("send", ""),
        ("send", "x"),
        ("confirm", &first),
        ("reject", "x"),
        ("reject", ""),
    ] {
        house.press(&page, button, value).await;
        let html = house.see(&page).await;
        assert!(
            title(&html) == "Send this mail?" && one_time(&html) == first,
            "{button}"
        );
    }
    let html = house.first_yes(&page).await;
    let second = one_time(&html);
    // The No stands where Send was, and the Yes far below.
    let place = |part: &str| html.find(part).unwrap();
    assert!(
        place("/reject\"") < place("<form class=\"far\"")
            && place("<form class=\"far\"") < place("/confirm\"")
    );
    assert!(html.contains("The button to send it is further down."));
    for (button, value) in [
        ("confirm", ""),
        ("confirm", "x"),
        ("confirm", &first),
        ("send", &first),
        ("reject", "x"),
    ] {
        house.press(&page, button, value).await;
        let html = house.see(&page).await;
        assert!(
            title(&html) == "Really send it?" && one_time(&html) == second,
            "{button}"
        );
    }
    let press = || house.press(&page, "confirm", &second);
    tokio::join!(press(), press());
    assert_eq!(title(&house.result(&page).await), "Sent");
    press().await;
    // The browser comes back to the address of the button after a new login.
    for address in [format!("{page}/confirm"), format!("{page}/")] {
        let html = house.see(&address).await;
        assert!(title(&html) == "Sent" && html.contains("Bridge has taken the mail."));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(house.mails(), 1);

    let lines = [
        ["request", "-", "waiting"],
        ["send", "intent", "intent"],
        ["send", "result", "ok"],
    ];
    assert_eq!(
        house.log(),
        lines,
        "one line for the request, and two for the decision that counted"
    );
    assert!(!house.is_on_the_disk() && !house.see(&page).await.contains("The text."));
}

#[tokio::test]
async fn a_no_counts_in_both_steps_and_after_a_restart() {
    let mut house = House::new("no").await;
    let (one, two) = (
        house.request(short_mail()).await.unwrap(),
        house.request(short_mail()).await.unwrap(),
    );
    let no = "<button>No, do not send</button>";
    let html = house.see(&one).await;
    assert!(html.contains(no));
    house.press(&one, "reject", &one_time(&html)).await;
    // With the value of a page that is still open from the first step.
    let old = one_time(&house.see(&two).await);
    let second = one_time(&house.first_yes(&two).await);
    house.press(&two, "reject", &old).await;
    house.press(&two, "confirm", &second).await;
    house.start();
    for page in [&one, &two] {
        let html = house.see(page).await;
        assert!(title(&html) == "Nothing was sent" && html.contains("You said no."));
    }
    let three = house.request(short_mail()).await.unwrap();
    let html = house.first_yes(&three).await;
    assert!(html.contains(no));
    house.press(&three, "reject", &one_time(&html)).await;
    assert_eq!(title(&house.see(&three).await), "Nothing was sent");
    assert_eq!(house.mails(), 0);
    assert_eq!(
        house
            .log()
            .iter()
            .filter(|line| line[2] == "rejected")
            .count(),
        3
    );
    assert!(!house.is_on_the_disk());
}

#[tokio::test]
async fn a_tool_says_what_became_of_a_mail_without_the_text() {
    let house = House::new("became").await;
    let waiting = house.request(short_mail()).await.unwrap();
    let sent = house.request(short_mail()).await.unwrap();
    let refused = house.request(short_mail()).await.unwrap();
    let unsure = house.request(short_mail()).await.unwrap();

    assert_eq!(house.became(&waiting).await, "waiting");
    house.first_yes(&waiting).await;
    assert_eq!(house.became(&waiting).await, "waiting");

    house.send(&sent).await;
    assert_eq!(house.became(&sent).await, "sent");

    let html = house.see(&refused).await;
    house.press(&refused, "reject", &one_time(&html)).await;
    assert_eq!(house.became(&refused).await, "not sent");

    house.says(".", LOST);
    house.send(&unsure).await;
    assert_eq!(house.became(&unsure).await, "not certain");
    assert_eq!(house.mails(), 1);

    // A certain no: the mail waits again, and the reason, which names a receiver, stays on the page.
    house.says(".", GONE);
    house.send(&waiting).await;
    assert_eq!(house.became(&waiting).await, "waiting");
    // Bridge is still at work.
    house.says(".", "...");
    let value = one_time(&house.first_yes(&waiting).await);
    house.press(&waiting, "confirm", &value).await;
    assert_eq!(house.became(&waiting).await, "not certain");

    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "proton_mail_status", "arguments": { "id": "0".repeat(32) } }
    });
    let token = format!("Bearer {MCP_TOKEN}");
    let head = [
        ("host", MCP),
        ("authorization", &token),
        ("content-type", "application/json"),
    ];
    let (_, _, answer) = house.http("POST", "/mcp", &head, &call.to_string()).await;
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["result"]["isError"], true);
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("no mail with this id"));
    assert!(!text.contains("The text."));
}

#[tokio::test]
async fn compatible_queue_files_survive_restarts_without_sending() {
    let mut house = House::new("compatible").await;
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mail = json!({
        "from": { "address": "bob@example.com", "name": "Bob" },
        "to": [{ "address": "ada@example.com", "name": "Ada" }],
        "cc": [],
        "bcc": [],
        "subject": "Hello",
        "body": "The text.",
        "attachments": [{ "name": "a.txt", "content": "VGhlIGZpbGUu" }]
    });
    let entry = |id: &str, state: &str, problem: &str, mail: Value| {
        json!({
            "id": id,
            "state": state,
            "first": "1".repeat(32),
            "second": "2".repeat(32),
            "problem": problem,
            "created": created,
            "mail": mail,
        })
    };
    let fixture = json!([
        ["0123456789abcdef0123456789abcdef"],
        [
            entry(
                "00000000000000000000000000000001",
                "Waiting",
                "",
                mail.clone()
            ),
            entry("00000000000000000000000000000002", "Sent", "", Value::Null),
            entry(
                "00000000000000000000000000000003",
                "NotCertain",
                "the server ended during the send",
                mail,
            ),
        ]
    ]);
    let dir = house.dir.join("queue");
    for file in std::fs::read_dir(&dir).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    std::fs::write(
        dir.join("queue-7.json"),
        serde_json::to_vec(&fixture).unwrap(),
    )
    .unwrap();

    for number in 8..=9 {
        house.start();
        assert_eq!(house.file(), dir.join(format!("queue-{number}.json")));
        for (id, expected) in [
            ("00000000000000000000000000000001", "Send this mail?"),
            ("00000000000000000000000000000002", "Sent"),
            ("00000000000000000000000000000003", "Not certain"),
        ] {
            let html = house.see(&format!("/approve/{id}")).await;
            assert_eq!(title(&html), expected);
        }
        let other = house.access.login(json!({ "email": "other@example.com" }));
        let (status, _, _) = house
            .http(
                "GET",
                "/approve/00000000000000000000000000000001",
                &[("host", PAGE), (LOGIN, &other)],
                "",
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(house.mails(), 0);
    }
}

#[tokio::test]
async fn without_a_mail_out_the_owner_decides_again_and_otherwise_it_is_not_certain() {
    let mut house = House::new("results").await;
    let endless: &str = "354 ".repeat(1_000).leak();
    let steps = BEFORE_THE_SEND.iter();
    let steps = steps.map(|answer| (".", *answer, &answer[..40]));
    for (command, answer, reason) in [
        ("EHLO", "421 4.3.0 not now", "not now"),
        ("STARTTLS", "454 4.7.0 no", "no"),
        (
            "AUTH",
            "454 4.7.0 unknown error",
            "the login to Bridge did not work",
        ),
        ("MAIL", "550 5.0.0 no", "Bridge said: 550"),
        ("RCPT", "550 5.0.0 no", "Bridge said: 550"),
        ("RCPT", "", "the connection to Bridge broke off"),
        ("DATA", "", "the connection to Bridge broke off"),
        ("DATA", "554 5.0.0 no", "Bridge said: 554"),
        ("DATA", endless, "the connection to Bridge broke off"),
        (".", GONE, "does not exist"),
        // Mapped refusals of Bridge 3.27.3, from internal/services/smtp/errormapper.go on 29 December 2026.
        // go-smtp of that Bridge writes `554 5.0.0 Error: ` in front of the mapped text.
        (
            ".",
            "554 5.0.0 Error: The sender address is not valid for this account. Check your email client and Proton settings, or choose a different sender address",
            "sender address",
        ),
        (
            ".",
            "554 5.0.0 Error: You cannot send from this address: bob@example.com. Check your email client and Bridge settings",
            "cannot send from this address",
        ),
        (
            ".",
            "554 5.0.0 Error: The sender or recipient address is not valid. Review the addresses and resend the message",
            "sender or recipient",
        ),
        (
            ".",
            "554 5.0.0 Error: This message couldn't be sent because the email client sent a malformed message",
            "malformed message",
        ),
        (
            ".",
            "554 5.0.0 Error: This message uses an unsupported message format. Try plain text or HTML",
            "unsupported message format",
        ),
        (
            ".",
            "554 5.0.0 Error: Too many failed send attempts. Try again later",
            "Too many failed send attempts",
        ),
        (
            ".",
            "554 5.0.0 Error: The account is not available in Bridge. Verify the outgoing server settings in your mail client and try again",
            "account is not available",
        ),
        (
            ".",
            "554 5.0.0 Error: No email was sent. One or more addresses do not exist. Correct the recipients and resend the message",
            "do not exist",
        ),
    ]
    .into_iter()
    .chain(steps)
    {
        let page = house.request(short_mail()).await.unwrap();
        house.says(command, answer);
        let before = one_time(&house.see(&page).await);
        let html = house.send(&page).await;
        assert_eq!(title(&html), "Send this mail?", "{command}");
        assert!(
            html.contains("<p class=\"problem\">Nothing was sent, the mail keeps waiting")
                && html.contains(reason),
            "{command}"
        );
        assert_ne!(one_time(&html), before, "new values");
        assert_eq!(house.log().last().unwrap()[2], "error", "{command}");
        assert_eq!(house.mails(), 0);
        assert!(!std::fs::read_to_string(house.dir.join("audit.jsonl"))
            .unwrap()
            .contains("ada@example.com"));
        house.start();
        house.bridge.says.lock().unwrap().clear();
        let second = house.first_yes(&page).await;
        assert!(second.contains(reason), "so no button has moved");
        house.press(&page, "confirm", &one_time(&second)).await;
        assert_eq!(title(&house.result(&page).await), "Sent", "{command}");
        assert_eq!(house.bridge.mails.lock().unwrap().drain(..).count(), 1);
    }
    for answer in [
        LOST,
        "",
        "451 4.0.0 not now",
        "354 go",
        "552 5.3.4 more than 250 MB",
        "554 5.0.0 The email was sent",
        "554 5.0.0 Error: failed to check send hash: failed to wait for message to be sent: context deadline exceeded",
        // Behind the step that sends, Proton may use any words. These are invented.
        "554 5.0.0 Error: smtp: send message: failed to send draft: 422 POST /mail/v4/messages/1: No email was sent (Code=2001, Status=422)",
        "250 2.0.0 OK: queued...",
        "554 5.0.0 Error: No email was sent...",
    ]
    .iter()
    .chain(NO_SMTP.as_flattened())
    {
        let page = house.request(short_mail()).await.unwrap();
        house.says(".", answer);
        let html = house.send(&page).await;
        assert_eq!(title(&html), "Not certain", "{answer}");
        let no_smtp = html.contains("an answer that is not SMTP");
        assert_eq!(no_smtp, NO_SMTP.as_flattened().contains(answer), "{answer}");
        assert!(html.contains("Look in your mailbox") && html.contains("<p class=\"problem\">"));
        assert!(html.contains("The text."));
        assert!(!html.contains("<button>"), "nobody sends it twice");
        house.start();
        assert!(house.see(&page).await == html, "the same after a restart");
        let (status, _) = house.owner(&format!("{page}/files/0"), None).await;
        assert_eq!(status, 404, "files are only there for the decision");
        assert_eq!(house.log().last().unwrap()[2], "unknown");
    }
    for answer in ["250", "250 ", "250-2.0.0 OK\r\n250 2.0.0 für\tada"] {
        let page = house.request(short_mail()).await.unwrap();
        house.says(".", answer);
        assert_eq!(title(&house.send(&page).await), "Sent", "{answer}");
    }
    // Another program with another certificate answers on the port.
    house.config.cert_sha256 = Some([0; 32]);
    house.start();
    let page = house.request(short_mail()).await.unwrap();
    let html = house.send(&page).await;
    assert!(title(&html) == "Send this mail?" && html.contains("no secure connection to Bridge"));
    let heard = house.bridge.heard.lock().unwrap().join(" ");
    assert!(heard.ends_with(" STARTTLS"), "it does not get the password");
}

#[tokio::test]
async fn the_send_has_time_limits_of_its_own() {
    let house = House::new("limits").await;
    let page = house.request(short_mail()).await.unwrap();
    for (command, last, expected) in [
        ("RCPT", "RCPT TO:<ada@example.com>", "Send this mail?"),
        (".", ".", "Not certain"),
    ] {
        house.says(command, "...");
        let value = one_time(&house.first_yes(&page).await);
        house.press(&page, "confirm", &value).await;
        let heard = || house.bridge.heard.lock().unwrap().last() == Some(&last.to_string());
        soon(heard).await;
        let html = house.see(&page).await;
        let again = "<meta http-equiv=\"refresh\" content=\"2\">";
        assert!(title(&html) == "It is being sent" && html.contains(again));
        assert!(!html.contains("class=\"problem\""), "nothing old");
        house.press(&page, "reject", &value).await; // too late
        later(115).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            title(&house.see(&page).await),
            "It is being sent",
            "Bridge may need some time"
        );
        later(6).await;
        assert_eq!(title(&house.result(&page).await), expected);
        house.bridge.says.lock().unwrap().clear();
    }
}

#[tokio::test]
async fn the_page_says_what_is_missing_as_long_as_it_is_missing() {
    let mut house = House::new("missing").await;
    let page = house.request(short_mail()).await.unwrap();
    let second = one_time(&house.first_yes(&page).await);
    let right = house.config.bridge_smtp_port;
    for (read_only, port, missing) in [
        (true, right, "the server is in read-only mode"),
        (false, 1, "Bridge cannot be reached"),
    ] {
        (house.config.read_only, house.config.bridge_smtp_port) = (read_only, port);
        house.start();
        for _ in 0..2 {
            let html = house.see(&page).await;
            assert!(title(&html) == "Really send it?" && html.contains(missing));
            house.press(&page, "confirm", &second).await;
        }
    }
    house.config.bridge_smtp_port = right;
    house.start();
    house.says("", "...");
    let five_seconds = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        later(5).await;
    };
    let (html, ()) = tokio::join!(house.see(&page), five_seconds);
    assert!(html.contains("Its connection mode for SMTP has to be STARTTLS"));
    house.bridge.says.lock().unwrap().clear();
    let html = house.see(&page).await;
    assert!(title(&html) == "Really send it?" && !html.contains("class=\"problem\""));
    assert_eq!(
        (house.mails(), house.log().len()),
        (0, 1),
        "no press has counted"
    );
    house.press(&page, "confirm", &second).await;
    assert_eq!(title(&house.result(&page).await), "Sent");
}

#[tokio::test]
async fn after_thirty_minutes_nothing_goes_out() {
    let mut house = House::new("time").await;
    // The last mail gets older in the file.
    let older = |house: &House, seconds: u64| {
        let file = house.file();
        let mut queue: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let mail = queue[1].as_array_mut().unwrap().last_mut().unwrap();
        mail["created"] = json!(mail["created"].as_u64().unwrap() - seconds);
        std::fs::write(&file, queue.to_string()).unwrap();
    };
    let page = house.request(short_mail()).await.unwrap();
    let second = one_time(&house.first_yes(&page).await);
    older(&house, 30 * 60);
    house.start();
    house.press(&page, "confirm", &second).await;
    assert_eq!(house.became(&page).await, "not sent");
    let html = house.see(&page).await;
    assert!(title(&html) == "Nothing was sent" && html.contains("The time to decide is over."));
    assert!(house.mails() == 0 && !house.is_on_the_disk());

    // A timer deletes a mail, also if nobody looks.
    house.request(short_mail()).await.unwrap();
    older(&house, 30 * 60 - 2);
    house.start();
    tokio::time::sleep(Duration::from_secs(2)).await;
    later(60).await;
    soon(|| !house.is_on_the_disk()).await;
}

#[tokio::test]
async fn after_the_last_press_the_browser_may_leave() {
    let house = House::new("leave").await;
    let page = house.request(short_mail()).await.unwrap();
    let value = one_time(&house.first_yes(&page).await);
    tokio::select! {
        biased;
        _ = house.press(&page, "confirm", &value) => panic!("it did not wait for anything"),
        () = std::future::ready(()) => {}
    }
    soon(|| house.mails() == 1).await;
    assert_eq!(title(&house.result(&page).await), "Sent");
}

#[tokio::test]
async fn an_end_of_the_program_during_the_send_is_not_certain() {
    let mut house = House::new("end").await;
    let page = house.request(short_mail()).await.unwrap();
    house.says("AUTH", "...");
    let value = one_time(&house.first_yes(&page).await);
    house.press(&page, "confirm", &value).await;
    house.start();
    let html = house.see(&page).await;
    assert!(title(&html) == "Not certain" && html.contains("The text."));
    assert!(html.contains("the server ended during the send"));
    let mut log = house.log();
    log.retain(|line| line[1] != "intent"); // it can come later than the restart
    assert_eq!(log[1..], [["send", "-", "unknown"]]);
}

/// A pipe is like a disk that does not answer. At the end of a test, also of one that fails, both of its ends open.
/// Otherwise somebody would wait for ever.
struct Pipe(PathBuf);

impl Pipe {
    fn new(path: PathBuf) -> Self {
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.unwrap().success());
        Self(path)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        // Whoever waits for it goes on, and nobody starts to wait again.
        let mut both = std::fs::OpenOptions::new();
        let _open = both.read(true).write(true).open(&self.0);
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn a_queue_that_does_not_answer_has_a_sentence_for_the_owner() {
    let house = House::new("stuck").await;
    let page = house.request(short_mail()).await.unwrap();
    house.see(&page).await;
    let _stuck = Pipe::new(house.dir.join("queue/queue-99.json"));
    let time = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        later(20).await;
    };
    let ((status, html), ()) = tokio::join!(house.owner(&page, None), time);
    assert!(status == 503 && title(&html).starts_with("The server is too slow."));
}

#[tokio::test]
async fn nothing_is_sent_without_the_line_in_the_audit_log() {
    let house = House::new("log").await;
    let page = house.request(short_mail()).await.unwrap();
    let log = house.dir.join("audit.jsonl");
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    let html = house.send(&page).await;
    let why = "Nothing was sent, the mail keeps waiting: the audit log cannot be stored:";
    assert!(title(&html) == "Send this mail?" && html.contains(why));

    std::fs::remove_dir(&log).unwrap();
    let _stuck = Pipe::new(log);
    let value = one_time(&house.first_yes(&page).await);
    house.press(&page, "confirm", &value).await;
    assert_eq!(title(&house.see(&page).await), "It is being sent");
    later(31).await;
    let html = house.result(&page).await;
    assert!(html.contains("the audit log does not answer"));
    assert_eq!(house.mails(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn a_press_that_cannot_be_stored_does_not_count() {
    use std::os::unix::fs::PermissionsExt;
    let house = House::new("disk").await;
    let page = house.request(short_mail()).await.unwrap();
    for file in std::fs::read_dir(house.dir.join("queue")).unwrap() {
        let mode = file.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "nobody else reads the mails");
    }
    let queue = house.dir.join("queue");
    let why = "the mail keeps waiting: the queue cannot be read or written:";
    let first = one_time(&house.see(&page).await);
    break_or_repair(&queue);
    for button in ["send", "reject"] {
        house.press(&page, button, &first).await;
        let html = house.see(&page).await;
        assert!(
            title(&html) == "Send this mail?" && html.contains(why),
            "{button}"
        );
    }
    let refused = house.request(short_mail()).await.unwrap_err();
    assert!(refused.contains("cannot be read or written"));
    break_or_repair(&queue);
    let html = house.first_yes(&page).await;
    assert!(!html.contains(why), "only as long as it is true");
    break_or_repair(&queue);
    house.press(&page, "confirm", &one_time(&html)).await;
    assert_eq!(title(&house.see(&page).await), "Really send it?");
    break_or_repair(&queue);
    assert_eq!((house.mails(), house.log().len()), (0, 1));
}

#[tokio::test]
async fn ten_mails_may_wait_also_with_many_requests_at_once() {
    let house = Arc::new(House::new("ten").await);
    let ask = |_| {
        let house = Arc::clone(&house);
        tokio::spawn(async move { house.request(short_mail()).await })
    };
    let asked: Vec<_> = (0..30).map(ask).collect();
    let mut taken = vec![];
    for answer in asked {
        taken.extend(answer.await.unwrap().ok());
    }
    assert_eq!(taken.len(), 10);
    let second = one_time(&house.first_yes(&taken[0]).await);
    let refused = house.request(short_mail()).await.unwrap_err();
    assert!(
        refused.contains("10 mails wait"),
        "one in the second step too"
    );
    house.press(&taken[0], "reject", &second).await;
    assert!(house.request(short_mail()).await.is_ok());
}

#[tokio::test]
async fn the_page_has_the_limits_of_the_server_and_an_answer_for_a_wrong_address() {
    let mut house = House::new("rate").await;
    house.server.rate_limit_max_requests = 3;
    house.start();
    let (status, text) = house
        .owner(&format!("/approve/{}", "0".repeat(32)), None)
        .await;
    assert!(status == 404 && title(&text) == "There is no mail behind this link.");
    let status = |_| async { house.owner("/approve/x", None).await.0 };
    assert_eq!(
        [status(1).await, status(2).await, status(3).await],
        [404, 404, 429]
    );
}

#[tokio::test]
async fn all_ten_tools_take_only_what_they_know() {
    let mut house = House::new("tools").await;
    let (_, port, calls) = spawn_counting_tcp_upstream().await;
    (house.config.bridge_imap_port, house.config.bridge_smtp_port) = (port, port);
    house.start();
    let (tools, ..) = house.parts();
    assert_eq!(tools.len(), 10);
    assert_all_tools_enforce_schema("proton-mcp", &tools, &calls).await;
    house.request(short_mail()).await.unwrap(); // it only stores the mail
    let mut mail = short_mail();
    mail["to"][0]["approved"] = json!(true);
    let refused = house.request(mail).await.unwrap_err();
    assert!(refused.contains("approved"), "nobody can say yes in a call");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// The answer of the running program to one HTTP request, and the rest of its log.
async fn ask_program(program: &str, env: &[(&str, &str)], request: &str) -> [String; 2] {
    let mut command = tokio::process::Command::new(program);
    command.env_clear().envs(env.iter().copied());
    command.envs([("MCP_PORT", "0"), ("MCP_BEARER_TOKEN", MCP_TOKEN)]);
    let mut child = command
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stdout.take().unwrap()).lines();
    let address = loop {
        let line = log.next_line().await.unwrap().expect("it starts");
        let line: Value = serde_json::from_str(&line).unwrap();
        if let Some(address) = line["fields"]["bind"].as_str() {
            break address.to_string();
        }
    };
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let (mut answer, mut rest) = (String::new(), String::new());
    stream.read_to_string(&mut answer).await.unwrap();
    child.start_kill().unwrap();
    let mut log = log.into_inner();
    log.read_to_string(&mut rest).await.unwrap();
    [answer, rest]
}

#[tokio::test]
async fn the_program_has_the_page_only_with_all_its_settings() {
    // Nobody answers there.
    const TEAM: &str = "https://127.0.0.1";
    let (dir, sha256) = (empty_dir("proton-program"), "a".repeat(64));
    let program = env!("CARGO_BIN_EXE_proton-mcp");
    let settings = [
        ("PROTON_BRIDGE_USERNAME", "bob@example.com"),
        ("PROTON_BRIDGE_PASSWORD", "example-bridge-password"),
        ("PROTON_BRIDGE_CERT_SHA256", sha256.as_str()),
        ("PROTON_APPROVAL_BASE_URL", "https://approve.example.com"),
        ("CF_ACCESS_TEAM_DOMAIN", TEAM),
        ("CF_ACCESS_AUD", "the-page"),
        ("PROTON_OWNER_EMAIL", "owner@example.com"),
        ("PROTON_APPROVAL_DIR", dir.to_str().unwrap()),
    ];
    let tool = "proton_request_send";
    assert_program_obeys_write_switch(program, &settings, Some(tool)).await;
    let id = json!({ "id": "0".repeat(32) });
    let (answers, ..) = run_program(program, &settings, "proton_mail_status", id).await;
    let (tools, answer) = answers.expect("it starts");
    let tools = tools["result"]["tools"].as_array().unwrap().len();
    assert!(tools == 5 && answer.to_string().contains("no mail with this id"));
    let mut env = settings.to_vec();
    env.push(("MCP_READ_ONLY", "false"));
    let (answers, ..) = run_program(program, &env, tool, short_mail()).await;
    let (tools, answer) = answers.expect("it starts");
    let tools = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 10, "the same tools as in these tests");
    let link = "https://approve.example.com/approve/";
    assert!(answer.to_string().contains(link));
    // The owner is refused, and the log of the program says why.
    let nobody = Access {
        team: TEAM.to_string(),
        published: Arc::default(),
    };
    let login = format!("{LOGIN}: {}\r\n", nobody.login(json!({})));
    for (host, login, status, why) in [
        ("approve.example.com", "", 403, "no login"),
        ("typo.example.com", "", 421, "its own host name"),
        (
            "approve.example.com",
            &login,
            503,
            "keys of Cloudflare Access did not come",
        ),
    ] {
        let request =
            format!("GET /approve/x HTTP/1.1\r\nHost: {host}\r\n{login}Connection: close\r\n\r\n");
        let [answer, log] = ask_program(program, &env, &request).await;
        assert!(answer.starts_with(&format!("HTTP/1.1 {status}")));
        assert!(log.contains(why), "{why}");
    }
    assert_eq!(DEFAULT_BRIDGE_SMTP_PORT, 1025, "as in the README");
    env.remove(7);
    let (answers, code, log) = run_program(program, &env, tool, json!({})).await;
    assert!(answers.is_none() && code == Some(1) && log.contains("PROTON_APPROVAL_DIR"));
}
