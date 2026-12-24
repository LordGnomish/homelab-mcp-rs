use std::sync::Arc;

use mcp_core::approval::{ApprovalHub, ApprovalSettings};
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve_with_approval, ServerConfig};

use proton_mcp::client;
use proton_mcp::tools;

const SERVICE_NAME: &str = "proton-mcp";
const DEFAULT_PORT: u16 = 8776;

#[tokio::main]
async fn main() {
    mcp_core::server::init_tracing();

    let config = match ServerConfig::from_env(SERVICE_NAME, env!("CARGO_PKG_VERSION"), DEFAULT_PORT)
    {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(service = SERVICE_NAME, error = %err, "configuration error");
            eprintln!("Configuration error: {err}");
            std::process::exit(1);
        }
    };

    let read_only = match mcp_core::read_only::enabled_for_service(SERVICE_NAME) {
        Ok(read_only) => read_only,
        Err(err) => {
            tracing::error!(service = SERVICE_NAME, error = %err, "write switch error");
            eprintln!("{SERVICE_NAME}: {err}");
            std::process::exit(1);
        }
    };
    if let Some(old_name) = mcp_core::read_only::legacy_env_name(SERVICE_NAME)
        .filter(|name| std::env::var_os(name).is_some())
    {
        tracing::warn!(
            service = SERVICE_NAME,
            "{old_name} is an old name and will be removed, use {} instead",
            mcp_core::read_only::ENV_NAME
        );
    }

    let approval = match ApprovalSettings::from_env("PROTON", &config.allowed_hosts) {
        Ok(settings) => settings,
        Err(err) => {
            tracing::error!(service = SERVICE_NAME, error = %err, "approval settings error");
            eprintln!("{SERVICE_NAME}: {err}");
            std::process::exit(1);
        }
    };

    let client = match client::ProtonClient::from_env() {
        Ok(client) => client,
        Err(err) => {
            tracing::error!(service = SERVICE_NAME, error = %err, "client initialization error");
            eprintln!("{SERVICE_NAME} client error: {err}");
            std::process::exit(1);
        }
    };

    let hub = if let Some(settings) = approval {
        let audit = AuditLogger::new(SERVICE_NAME);
        match ApprovalHub::open(
            settings,
            Arc::new(client.clone()),
            audit,
            config.allowed_hosts.clone(),
        ) {
            Ok(hub) => Some(hub),
            Err(err) => {
                tracing::error!(service = SERVICE_NAME, error = %err, "approval store error");
                eprintln!("{SERVICE_NAME}: {err}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let client = Arc::new(match hub.clone() {
        Some(hub) => client.with_hub(hub),
        None => client,
    });
    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, Arc::clone(&client));
    registry.set_read_only(read_only);

    AuditLogger::new(SERVICE_NAME).check_file();

    let bind = config.bind_addr;
    if let Err(err) = serve_with_approval(config, registry, client, hub).await {
        tracing::error!(service = SERVICE_NAME, %bind, error = %err, "server exited with error");
        eprintln!("Server error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::server::HealthProbe;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use tokio_rustls::TlsAcceptor;

    use crate::SERVICE_NAME;
    use proton_mcp::client::ProtonClient;
    use proton_mcp::config::{
        build_tls_client_config, validate_bridge_host, ProtonConfig, TlsMode,
    };
    use proton_mcp::imap::{chunk_uids, decode_imap_utf7, encode_imap_utf7, format_uid_set};
    use proton_mcp::tools;
    use proton_mcp::validate::{
        build_rfc5322_draft, format_imap_quoted, strip_html_to_text, validate_email_address,
        validate_header_value, validate_iso_date_to_imap, validate_limit, validate_mailbox,
        validate_message_id, validate_offset, validate_search_term, validate_uid,
        validate_uid_batch, validate_uid_validity,
    };

    fn test_artifact_dir() -> PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_audit_path(label: &str) -> PathBuf {
        let path =
            test_artifact_dir().join(format!("proton-mcp-{label}-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// Without the `intent` lines, one table looks at them for all tools.
    fn read_audit_events(path: &PathBuf) -> Vec<Value> {
        let mut events = audit_lines(path);
        events.retain(|event| event["phase"] != "intent");
        events
    }

    fn audit_lines(path: &PathBuf) -> Vec<Value> {
        let content = std::fs::read_to_string(path).unwrap_or_default();
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[derive(Clone, Default)]
    struct MockMessage {
        uid: u32,
        flags: Vec<String>,
        raw: Vec<u8>,
        /// Both recorded from the IMAP server of Bridge (gluon).
        envelope: String,
        structure: String,
        /// Number and content of the text part. Bridge has no answer for any other part.
        text: (String, Vec<u8>),
    }

    struct MockBridgeState {
        mailboxes: BTreeMap<String, Vec<MockMessage>>,
        next_uid: u32,
        uid_validity: u32,
        commands: Vec<String>,
        partial_move: bool,
        /// Like Bridge after its first sync, which runs from the newest message to the oldest.
        newest_has_lowest_uid: bool,
        move_answer: MoveAnswer,
        /// The audit file. Its lines at the moment of each write go into `lines_at_write`.
        audit_file: Option<PathBuf>,
        lines_at_write: Vec<Vec<Value>>,
        /// A command with this text in it does nothing. It gets a NO, or the connection ends.
        refused: Option<(&'static str, bool)>,
        /// LOGOUT gets no answer.
        silent_logout: bool,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum MoveAnswer {
        Ok,
        /// From this `UID MOVE` on (1 = the first) the answer is NO and the source
        /// still shows everything. Bridge does this when a call to Proton fails, also
        /// if Proton has moved a part: it shows that only after its next sync.
        NoFrom(usize),
        ConnectionLost,
        /// Bridge does this for a target under `Labels/`: it adds the label and
        /// answers OK, and the message stays in the source.
        OnlyLabelled,
        /// Somebody else moves this message shortly before. Bridge answers OK all the same.
        TakenBefore(u32),
    }

    fn parse_imap_id_set(spec: &str) -> Vec<u32> {
        let mut out = Vec::new();
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((a, b)) = part.split_once(':') {
                let start: u32 = a.parse().unwrap_or(0);
                let end: u32 = if b == "*" {
                    u32::MAX
                } else {
                    b.parse().unwrap_or(0)
                };
                if start == 0 || end == 0 {
                    continue;
                }
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                for n in lo..=hi {
                    if n != u32::MAX {
                        out.push(n);
                    }
                }
            } else if let Ok(n) = part.parse::<u32>() {
                if n > 0 {
                    out.push(n);
                }
            }
        }
        out
    }

    fn mock_mailbox_name(raw: &str) -> String {
        decode_imap_utf7(raw).unwrap_or_else(|_| raw.to_string())
    }

    fn quoted_mailbox_arg(rest: &str, fallback: &str) -> String {
        mock_mailbox_name(rest.split('"').nth(1).unwrap_or(fallback))
    }

    /// The answer of Bridge to a FETCH about this mail. Its parts come in the order of the question.
    fn fetch_answer(m: &MockMessage, seq: usize, year: u32, question: &str) -> Vec<u8> {
        let (number, text) = &m.text;
        let text = &text[..text.len().min(1_048_576)];
        let (_, question) = question.split_once('(').unwrap();
        let mut answer = format!("* {seq} FETCH (").into_bytes();
        for part in question.trim_end_matches(')').split(' ') {
            let value = match part {
                "UID" => m.uid.to_string(),
                "FLAGS" => format!("({})", m.flags.join(" ")),
                "INTERNALDATE" => format!("\"22-Dec-{year} 10:00:00 +0000\""),
                "RFC822.SIZE" => m.raw.len().to_string(),
                "ENVELOPE" => m.envelope.clone(),
                "BODYSTRUCTURE" => m.structure.clone(),
                _ if part == format!("BODY.PEEK[{number}]<0.1048576>") => {
                    let name = format!("BODY[{number}]<0> {{{}}}\r\n", text.len());
                    answer.extend([name.as_bytes(), text, b" "].concat());
                    continue;
                }
                _ => continue,
            };
            answer.extend(format!("{part} {value} ").bytes());
        }
        answer.pop();
        answer.extend(b")\r\n");
        answer
    }

    // What Bridge says about invented mails, letter by letter. Recorded on 24 December 2026 from the
    // IMAP server of Bridge 3.27.3, gluon v0.17.1-0.20260901104218-7e800978ab4a: the mails went into
    // its test connector, and this stood behind `ENVELOPE` in its answers.
    const INVOICE: &str = r#"("Tue, 22 Dec 2026 10:00:00 +0000" "Quarterly Invoice" (("Alice" NIL "alice" "example.com")) (("Alice" NIL "alice" "example.com")) (("Alice" NIL "alice" "example.com")) ((NIL NIL "bob" "example.com")) NIL NIL NIL "<msg1@example.com>")"#;
    const NOTICE: &str = r#"("Wed, 23 Dec 2026 08:30:00 +0000" "HTML Only Notice" (("Carol" NIL "carol" "example.com")) (("Carol" NIL "carol" "example.com")) (("Carol" NIL "carol" "example.com")) ((NIL NIL "bob" "example.com")) NIL NIL NIL "<msg2@example.com>")"#;
    const BULK: &str = r#"("Tue, 22 Dec 2026 10:00:00 +0000" "Bulk notice" (("Notices" NIL "notices" "example.com")) (("Notices" NIL "notices" "example.com")) (("Notices" NIL "notices" "example.com")) ((NIL NIL "user" "example.com")) NIL NIL NIL "<bulk@example.com>")"#;
    const OUTER: &str = r#"(NIL "outer" (("Alice" NIL "alice" "example.com")) (("Alice" NIL "alice" "example.com")) (("Alice" NIL "alice" "example.com")) NIL NIL NIL NIL NIL)"#;
    const UNREADABLE: &str = "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)";

    impl MockBridgeState {
        fn sample() -> Self {
            let mut mailboxes = BTreeMap::new();
            let msg1 = concat!(
                "From: Alice <alice@example.com>\r\n",
                "To: bob@example.com\r\n",
                "Subject: Quarterly Invoice\r\n",
                "Date: Tue, 22 Dec 2026 10:00:00 +0000\r\n",
                "Message-ID: <msg1@example.com>\r\n",
                "MIME-Version: 1.0\r\n",
                r#"Content-Type: multipart/mixed; boundary="BOUND1""#,
                "\r\n\r\n",
                "--BOUND1\r\n",
                r#"Content-Type: text/plain; charset="utf-8""#,
                "\r\n\r\n",
                "Hello Bob, please find the invoice attached.\r\n",
                "--BOUND1\r\n",
                r#"Content-Type: application/pdf; name="invoice.pdf""#,
                "\r\n",
                r#"Content-Disposition: attachment; filename="invoice.pdf""#,
                "\r\n",
                "Content-Transfer-Encoding: base64\r\n\r\n",
                "JVBERi0xLjQK\r\n",
                "--BOUND1--\r\n"
            );
            let msg2 = concat!(
                "From: Carol <carol@example.com>\r\n",
                "To: bob@example.com\r\n",
                "Subject: HTML Only Notice\r\n",
                "Date: Wed, 23 Dec 2026 08:30:00 +0000\r\n",
                "Message-ID: <msg2@example.com>\r\n",
                r#"Content-Type: text/html; charset="utf-8""#,"\r\n\r\n",
                "<html><body><style>p{color:red}</style><p>Hello <b>Bob</b>!</p><script>alert(1)</script></body></html>"
            );
            mailboxes.insert(
                "INBOX".to_string(),
                vec![
                    MockMessage {
                        uid: 101,
                        flags: vec!["\\Seen".to_string()],
                        raw: msg1.as_bytes().to_vec(),
                        envelope: INVOICE.to_string(),
                        structure: r#"(("text" "plain" ("charset" "utf-8") NIL NIL "7BIT" 44 1 NIL NIL NIL NIL)("application" "pdf" ("name" "invoice.pdf") NIL NIL "base64" 12 NIL ("attachment" ("filename" "invoice.pdf")) NIL NIL) "mixed" ("boundary" "BOUND1") NIL NIL NIL)"#.to_string(),
                        text: ("1".to_string(), b"Hello Bob, please find the invoice attached.".to_vec()),
                    },
                    MockMessage {
                        uid: 102,
                        flags: vec![],
                        raw: msg2.as_bytes().to_vec(),
                        envelope: NOTICE.to_string(),
                        structure: r#"("text" "html" ("charset" "utf-8") NIL NIL "7BIT" 102 1 NIL NIL NIL NIL)"#.to_string(),
                        text: ("1".to_string(), msg2.split_once("\r\n\r\n").unwrap().1.into()),
                    },
                ],
            );
            mailboxes.insert("Archive".to_string(), vec![]);
            mailboxes.insert("Drafts".to_string(), vec![]);
            mailboxes.insert("Trash".to_string(), vec![]);
            mailboxes.insert("Rechnungen/Übersicht".to_string(), vec![]);
            mailboxes.insert("Arşiv".to_string(), vec![]);
            Self {
                mailboxes,
                next_uid: 200,
                uid_validity: 1,
                commands: Vec::new(),
                partial_move: false,
                newest_has_lowest_uid: false,
                move_answer: MoveAnswer::Ok,
                audit_file: None,
                lines_at_write: Vec::new(),
                refused: None,
                silent_logout: false,
            }
        }

        fn with_inbox_count(count: u32) -> Self {
            let mut state = Self::sample();
            let raw = concat!(
                "From: Notices <notices@example.com>\r\n",
                "To: user@example.com\r\n",
                "Subject: Bulk notice\r\n",
                "Date: Tue, 22 Dec 2026 10:00:00 +0000\r\n",
                "Message-ID: <bulk@example.com>\r\n",
                "MIME-Version: 1.0\r\n",
                r#"Content-Type: text/plain; charset="utf-8""#,
                "\r\n\r\n",
                "Notice body.\r\n"
            )
            .as_bytes()
            .to_vec();
            let mut inbox = Vec::with_capacity(count as usize);
            for uid in 1..=count {
                inbox.push(MockMessage {
                    uid,
                    flags: if uid % 2 == 0 {
                        vec!["\\Seen".to_string()]
                    } else {
                        vec![]
                    },
                    raw: raw.clone(),
                    envelope: BULK.to_string(),
                    ..Default::default()
                });
            }
            state.mailboxes.insert("INBOX".to_string(), inbox);
            state.next_uid = count + 1;
            state
        }
    }

    struct SpawnedBridge {
        port: u16,
        cert_sha256: [u8; 32],
        cert_pem: String,
    }

    async fn spawn_mock_starttls_bridge(state: Arc<Mutex<MockBridgeState>>) -> SpawnedBridge {
        use rustls::pki_types::pem::PemObject;
        static CERT_SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = test_artifact_dir();
        let pid = std::process::id();
        let seq = CERT_SEQ.fetch_add(1, Ordering::Relaxed);
        let key_path = dir.join(format!("mock-bridge-key-{pid}-{seq}.pem"));
        let cert_path = dir.join(format!("mock-bridge-cert-{pid}-{seq}.pem"));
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
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ])
            .output()
            .expect("openssl must be available for TLS integration tests");
        assert!(
            status.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let cert_pem = std::fs::read_to_string(&cert_path).unwrap();
        let cert_der = CertificateDer::from_pem_file(&cert_path).unwrap();
        let key_der = PrivateKeyDer::from_pem_file(&key_path).unwrap();
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(&cert_path);

        let digest_slice = Sha256::digest(cert_der.as_ref());
        let mut cert_sha256 = [0u8; 32];
        cert_sha256.copy_from_slice(&digest_slice);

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

        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = tcp
                        .write_all(
                            b"* OK [CAPABILITY IMAP4rev1 STARTTLS MOVE] Proton Mock Bridge\r\n",
                        )
                        .await;

                    // Read STARTTLS line unbuffered
                    let mut line_buf = Vec::new();
                    let mut b = [0u8; 1];
                    while let Ok(1) = tcp.read(&mut b).await {
                        line_buf.push(b[0]);
                        if b[0] == b'\n' {
                            break;
                        }
                    }
                    let first_line = String::from_utf8_lossy(&line_buf);
                    let tag = first_line.split_whitespace().next().unwrap_or("A0000");
                    if !first_line.to_ascii_uppercase().contains("STARTTLS") {
                        let _ = tcp
                            .write_all(format!("{tag} BAD STARTTLS required\r\n").as_bytes())
                            .await;
                        return;
                    }
                    let _ = tcp
                        .write_all(format!("{tag} OK Begin TLS negotiation\r\n").as_bytes())
                        .await;
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut reader = BufReader::new(tls);
                    let mut selected: Option<String> = None;

                    loop {
                        let mut cmd_line = String::new();
                        match reader.read_line(&mut cmd_line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = cmd_line.trim_end_matches(['\r', '\n']);
                        let mut parts = trimmed.splitn(2, ' ');
                        let tag = parts.next().unwrap_or("");
                        let rest = parts.next().unwrap_or("").trim();
                        let upper = rest.to_ascii_uppercase();
                        if !upper.starts_with("LOGIN ") {
                            state.lock().await.commands.push(upper.clone());
                        }
                        let writes = ["APPEND ", "UID MOVE ", "UID STORE "];
                        if writes.iter().any(|w| upper.starts_with(w)) {
                            let mut st = state.lock().await;
                            let lines = st.audit_file.as_ref().map(audit_lines);
                            st.lines_at_write.extend(lines);
                        }

                        let refused = state.lock().await.refused;
                        if let Some((_, no)) = refused.filter(|(text, _)| upper.contains(text)) {
                            let line = format!("{tag} NO refused\r\n");
                            if !no || reader.get_mut().write_all(line.as_bytes()).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        if upper.starts_with("LOGIN ") {
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                                .await;
                        } else if upper == "NOOP" {
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
                                .await;
                        } else if upper == "LOGOUT" {
                            if state.lock().await.silent_logout {
                                continue;
                            }
                            let _ = reader
                                .get_mut()
                                .write_all(
                                    format!("* BYE closing\r\n{tag} OK LOGOUT completed\r\n")
                                        .as_bytes(),
                                )
                                .await;
                            break;
                        } else if upper.starts_with("LIST ") {
                            let st = state.lock().await;
                            let target_arg = rest.splitn(3, ' ').nth(2).unwrap_or(r#""*""#);
                            // Recorded: `* LIST (\Unmarked) "/" "Notes "`, and nothing at all for
                            // `LIST "" "Folders/Inbox"`. Bridge reads that as `Folders/INBOX`.
                            let target_arg = mock_mailbox_name(target_arg.trim_matches('"'))
                                .split('/')
                                .map(|part| match part.eq_ignore_ascii_case("inbox") {
                                    true => "INBOX",
                                    false => part,
                                })
                                .collect::<Vec<_>>()
                                .join("/");
                            let mut out = String::new();
                            for name in st.mailboxes.keys() {
                                if target_arg == "*" || target_arg == *name {
                                    let encoded = encode_imap_utf7(name);
                                    out.push_str(&format!(
                                        "* LIST (\\Unmarked) \"/\" \"{encoded}\"\r\n"
                                    ));
                                }
                            }
                            out.push_str(&format!("{tag} OK LIST completed\r\n"));
                            let _ = reader.get_mut().write_all(out.as_bytes()).await;
                        } else if upper.starts_with("STATUS ") {
                            let st = state.lock().await;
                            let mb = quoted_mailbox_arg(rest, "INBOX");
                            let msgs = st.mailboxes.get(&mb).map(Vec::as_slice).unwrap_or(&[]);
                            let unseen = msgs
                                .iter()
                                .filter(|m| !m.flags.iter().any(|f| f == "\\Seen"))
                                .count();
                            let encoded = encode_imap_utf7(&mb);
                            let out = format!(
                                "* STATUS \"{encoded}\" (MESSAGES {} UNSEEN {unseen})\r\n{tag} OK STATUS completed\r\n",
                                msgs.len()
                            );
                            let _ = reader.get_mut().write_all(out.as_bytes()).await;
                        } else if upper.starts_with("EXAMINE ") || upper.starts_with("SELECT ") {
                            let mb = quoted_mailbox_arg(rest, "INBOX");
                            if !state.lock().await.mailboxes.contains_key(&mb) {
                                let line = format!("{tag} NO no such mailbox\r\n");
                                let _ = reader.get_mut().write_all(line.as_bytes()).await;
                                continue;
                            }
                            let (exists, code) = {
                                let st = state.lock().await;
                                (
                                    st.mailboxes[&mb].len(),
                                    match st.uid_validity {
                                        0 => String::new(),
                                        n => format!("* OK [UIDVALIDITY {n}] UIDs valid\r\n"),
                                    },
                                )
                            };
                            selected = Some(mb);
                            let _ = reader
                                .get_mut()
                                .write_all(
                                    format!(
                                        "* {exists} EXISTS\r\n* 0 RECENT\r\n{code}{tag} OK selected\r\n"
                                    )
                                    .as_bytes(),
                                )
                                .await;
                        } else if upper.starts_with("UID SEARCH") {
                            let st = state.lock().await;
                            let mb = selected.as_deref().unwrap_or("INBOX");
                            let msgs = st.mailboxes.get(mb).map(Vec::as_slice).unwrap_or(&[]);
                            let unseen_only = upper.contains("UNSEEN");
                            let mut matched_uids = Vec::new();
                            for m in msgs {
                                if unseen_only && m.flags.iter().any(|f| f == "\\Seen") {
                                    continue;
                                }
                                let raw_str = String::from_utf8_lossy(&m.raw).to_ascii_lowercase();
                                if upper.contains(r#"FROM "ALICE"#)
                                    && !raw_str.contains("alice@example.com")
                                {
                                    continue;
                                }
                                matched_uids.push(m.uid.to_string());
                            }
                            let out = format!(
                                "* SEARCH {}\r\n{tag} OK SEARCH completed\r\n",
                                matched_uids.join(" ")
                            );
                            let _ = reader.get_mut().write_all(out.as_bytes()).await;
                        } else if upper.starts_with("UID FETCH ") || upper.starts_with("FETCH ") {
                            let st = state.lock().await;
                            let mb = selected.as_deref().unwrap_or("INBOX");
                            let msgs = st.mailboxes.get(mb).map(Vec::as_slice).unwrap_or(&[]);
                            let by_uid = upper.starts_with("UID FETCH ");
                            let id_part = if by_uid {
                                rest.split_whitespace().nth(2).unwrap_or("")
                            } else {
                                rest.split_whitespace().nth(1).unwrap_or("")
                            };
                            let wanted = parse_imap_id_set(id_part);
                            // A server may report other messages at any time, and flags of the same
                            // one. Such lines do not answer the question. Thousands of dates come
                            // without them, or there would be too many lines.
                            let mut out = b"* 99 FETCH (UID 999 FLAGS (\\Seen))\r\n".to_vec();
                            out.extend(b"* 9 FETCH (UID 999 BODY[] {5}\r\nother)\r\n");
                            let dates_only = upper.ends_with("(UID INTERNALDATE)");
                            for (idx, m) in msgs.iter().enumerate() {
                                let seq = (idx as u32) + 1;
                                let matched = if by_uid {
                                    wanted.contains(&m.uid)
                                } else {
                                    wanted.contains(&seq)
                                };
                                if !matched {
                                    continue;
                                }
                                let older = u32::from(st.newest_has_lowest_uid) * m.uid;
                                if !dates_only {
                                    out.extend(fetch_answer(m, idx + 1, 2026, "(UID FLAGS)"));
                                }
                                out.extend(fetch_answer(m, idx + 1, 2026 - older, &upper));
                            }
                            let _ = reader.get_mut().write_all(&out).await;
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} OK FETCH completed\r\n").as_bytes())
                                .await;
                            // Without this, more than about 128 lines stay in the TLS buffer.
                            let _ = reader.get_mut().flush().await;
                        } else if upper.starts_with("APPEND ") {
                            let lit_len: usize = trimmed
                                .rsplit('{')
                                .next()
                                .and_then(|s| s.strip_suffix('}'))
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            let _ = reader.get_mut().write_all(b"+ Ready for literal\r\n").await;
                            let mut payload = vec![0u8; lit_len];
                            if reader.read_exact(&mut payload).await.is_err() {
                                break;
                            }
                            let mut trailing = String::new();
                            let _ = reader.read_line(&mut trailing).await;
                            let mb = quoted_mailbox_arg(rest, "Drafts");
                            let mut st = state.lock().await;
                            let uid = st.next_uid;
                            st.next_uid += 1;
                            st.mailboxes.entry(mb).or_default().push(MockMessage {
                                uid,
                                flags: vec!["\\Draft".to_string(), "\\Seen".to_string()],
                                raw: payload,
                                ..Default::default()
                            });
                            if st.move_answer == MoveAnswer::ConnectionLost {
                                return;
                            }
                            let _ = reader
                                .get_mut()
                                .write_all(
                                    format!("{tag} OK [APPENDUID 1 {uid}] APPEND completed\r\n")
                                        .as_bytes(),
                                )
                                .await;
                        } else if upper.starts_with("UID MOVE ") {
                            let uid_part = rest.split_whitespace().nth(2).unwrap_or("");
                            let wanted = parse_imap_id_set(uid_part);
                            let dest = quoted_mailbox_arg(rest, "Archive");
                            let src = selected.clone().unwrap_or_else(|| "INBOX".to_string());
                            let mut st = state.lock().await;
                            let mut copied = Vec::new();
                            let partial = st.partial_move;
                            let answer = st.move_answer;
                            let moves = st.commands.iter();
                            let nth = moves.filter(|c| c.starts_with("UID MOVE ")).count();
                            if matches!(answer, MoveAnswer::NoFrom(first) if nth >= first) {
                                let line = format!("{tag} NO labeling messages failed\r\n");
                                let _ = reader.get_mut().write_all(line.as_bytes()).await;
                                continue;
                            }
                            if let Some(src_msgs) = st.mailboxes.get_mut(&src) {
                                src_msgs.retain(|m| answer != MoveAnswer::TakenBefore(m.uid));
                                let mut kept = Vec::new();
                                let mut moved = Vec::new();
                                let mut skipped_partial = false;
                                for m in src_msgs.drain(..) {
                                    if wanted.contains(&m.uid) {
                                        copied.push(m.uid);
                                        if answer == MoveAnswer::OnlyLabelled {
                                            kept.push(m);
                                        } else if partial && !skipped_partial {
                                            skipped_partial = true;
                                            kept.push(m);
                                        } else {
                                            moved.push(m);
                                        }
                                    } else {
                                        kept.push(m);
                                    }
                                }
                                *src_msgs = kept;
                                st.mailboxes.entry(dest).or_default().extend(moved);
                            }
                            if answer == MoveAnswer::ConnectionLost {
                                return;
                            }
                            let mut out = format!("{tag} OK MOVE completed\r\n");
                            if !copied.is_empty() {
                                let set = format_uid_set(&copied);
                                out = format!("* OK [COPYUID 1 {set} {set}]\r\n{out}");
                            }
                            let _ = reader.get_mut().write_all(out.as_bytes()).await;
                        } else if upper.starts_with("UID STORE ") {
                            let uid: u32 = rest
                                .split_whitespace()
                                .nth(2)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            let src = selected.clone().unwrap_or_else(|| "INBOX".to_string());
                            let mut st = state.lock().await;
                            if let Some(msg) = st
                                .mailboxes
                                .get_mut(&src)
                                .and_then(|v| v.iter_mut().find(|m| m.uid == uid))
                            {
                                let flag = if upper.contains("\\SEEN") {
                                    "\\Seen"
                                } else {
                                    "\\Flagged"
                                };
                                if upper.contains("+FLAGS") {
                                    if !msg.flags.iter().any(|f| f == flag) {
                                        msg.flags.push(flag.to_string());
                                    }
                                } else if upper.contains("-FLAGS") {
                                    msg.flags.retain(|f| f != flag);
                                }
                            }
                            if st.move_answer == MoveAnswer::ConnectionLost {
                                return;
                            }
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} OK STORE completed\r\n").as_bytes())
                                .await;
                        } else {
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} BAD Unsupported command\r\n").as_bytes())
                                .await;
                        }
                    }
                });
            }
        });

        SpawnedBridge {
            port,
            cert_sha256,
            cert_pem,
        }
    }

    fn make_test_config(
        port: u16,
        cert_sha256: Option<[u8; 32]>,
        cert_path: Option<PathBuf>,
        read_only: bool,
    ) -> ProtonConfig {
        ProtonConfig {
            bridge_host: "127.0.0.1".to_string(),
            bridge_imap_port: port,
            bridge_smtp_port: 1025,
            allow_non_loopback: false,
            tls_mode: TlsMode::StartTls,
            tls_server_name: "127.0.0.1".to_string(),
            cert_path,
            cert_sha256,
            username: "bob@example.com".to_string(),
            password: "bridge-test-password-123".to_string(),
            default_from: Some("bob@example.com".to_string()),
            drafts_mailbox: "Drafts".to_string(),
            read_only,
            timeout: Duration::from_secs(5),
            max_body_bytes: 65_536,
        }
    }

    #[test]
    fn loopback_enforcement_blocks_remote_hosts_by_default() {
        assert_eq!(
            validate_bridge_host("127.0.0.1", false).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(validate_bridge_host("::1", false).unwrap(), "::1");
        assert_eq!(validate_bridge_host("[::1]", false).unwrap(), "::1");
        assert_eq!(
            validate_bridge_host("localhost", false).unwrap(),
            "localhost"
        );

        assert!(validate_bridge_host("192.0.2.10", false).is_err());
        assert!(validate_bridge_host("10.0.0.5", false).is_err());
        assert!(validate_bridge_host("proton-bridge", false).is_err());
        assert!(validate_bridge_host("127.0.0.1\r\n", false).is_err());

        // Explicit container bridge override allowed when opted in
        assert_eq!(
            validate_bridge_host("proton-bridge", true).unwrap(),
            "proton-bridge"
        );
    }

    #[test]
    fn tls_config_refuses_unpinned_and_plaintext() {
        assert!(build_tls_client_config(None, None).is_err());
        assert!(TlsMode::parse("starttls").is_ok());
        assert!(TlsMode::parse("tls").is_ok());
        assert!(TlsMode::parse("ssl").is_ok());
        assert!(TlsMode::parse("none").is_err());
        assert!(TlsMode::parse("plain").is_err());
    }

    #[test]
    fn imap_search_sanitization_and_date_validation() {
        assert_eq!(
            validate_search_term("from", "alice@example.com").unwrap(),
            "alice@example.com"
        );
        assert!(validate_search_term("from", "alice\r\nA002 EXPUNGE").is_err());
        assert!(validate_search_term("subject", "hello\nworld").is_err());
        assert!(validate_search_term("text", "bad\0byte").is_err());
        assert!(validate_search_term("text", "   ").is_err());

        assert_eq!(
            format_imap_quoted(r#"hello "world" \ test"#).unwrap(),
            r#""hello \"world\" \\ test""#
        );

        assert_eq!(
            validate_iso_date_to_imap("since", "2026-12-23").unwrap(),
            "23-Dec-2026"
        );
        assert_eq!(
            validate_iso_date_to_imap("before", "2024-02-29").unwrap(),
            "29-Feb-2024"
        );
        assert!(validate_iso_date_to_imap("since", "2026-02-29").is_err());
        assert!(validate_iso_date_to_imap("since", "2026-13-01").is_err());
        assert!(validate_iso_date_to_imap("since", "2026-01-01 OR ALL").is_err());
    }

    #[test]
    fn mailbox_and_uid_validation() {
        assert_eq!(validate_mailbox("INBOX").unwrap(), "INBOX");
        assert_eq!(
            validate_mailbox("Folders/Tax 2026").unwrap(),
            "Folders/Tax 2026"
        );
        assert!(validate_mailbox("").is_err());
        for name in [" 100% of *\t ", &"ü".repeat(1_000)] {
            assert_eq!(validate_mailbox(name).unwrap(), name);
        }
        assert!(validate_mailbox("INBOX\r\nEXPUNGE").is_err());
        assert!(validate_mailbox(&"ü".repeat(1_001)).is_err());

        assert_eq!(validate_uid(1).unwrap(), 1);
        assert_eq!(validate_uid(u32::MAX as i64).unwrap(), u32::MAX);
        assert!(validate_uid(0).is_err());
        assert!(validate_uid(-5).is_err());
        assert!(validate_uid((u32::MAX as i64) + 1).is_err());
        let too_large = validate_uid_validity((u32::MAX as i64) + 1).unwrap_err();
        assert!(too_large.to_string().contains("uid_validity"));

        assert_eq!(validate_limit(None, 20, 50).unwrap(), 20);
        assert_eq!(validate_limit(Some(50), 20, 50).unwrap(), 50);
        assert!(validate_limit(Some(0), 20, 50).is_err());
        assert!(validate_limit(Some(51), 20, 50).is_err());

        assert_eq!(validate_offset(None).unwrap(), 0);
        assert_eq!(validate_offset(Some(0)).unwrap(), 0);
        assert!(validate_offset(Some(-1)).is_err());

        assert_eq!(validate_uid_batch(&[3, 1, 3, 2]).unwrap(), vec![3, 1, 2]);
        assert!(validate_uid_batch(&[]).is_err());
        assert!(validate_uid_batch(&[0]).is_err());
        let too_many: Vec<i64> = (1..=501).collect();
        assert!(validate_uid_batch(&too_many).is_err());
    }

    #[test]
    fn uid_set_helpers() {
        assert_eq!(format_uid_set(&[10, 11, 12, 20]), "10:12,20");
        assert_eq!(chunk_uids(&(1..=3).collect::<Vec<_>>(), 500).len(), 1);
    }

    #[test]
    fn rfc5322_draft_prevents_header_injection() {
        assert!(validate_email_address("to", "alice@example.com").is_ok());
        assert!(
            validate_email_address("to", "alice@example.com\r\nBcc: evil@attacker.tld").is_err()
        );
        assert!(validate_email_address("to", "not-an-email").is_err());
        assert!(validate_header_value("subject", "Hello\r\nBcc: evil@attacker.tld", 998).is_err());
        assert!(validate_message_id("in_reply_to", "<abc@example.com>").is_ok());
        assert!(validate_message_id("in_reply_to", "<abc@example.com>\r\nX-Evil: 1").is_err());

        let raw = build_rfc5322_draft(
            "bob@example.com",
            &["alice@example.com".to_string()],
            &["carol@example.com".to_string()],
            "Re: Rüttger Angebot",
            "Line 1\nLine 2",
            Some("<msg1@example.com>"),
        )
        .unwrap();
        let raw_str = String::from_utf8(raw).unwrap();
        assert!(raw_str.contains("From: bob@example.com\r\n"));
        assert!(raw_str.contains("To: alice@example.com\r\n"));
        assert!(raw_str.contains("Cc: carol@example.com\r\n"));
        assert!(raw_str.contains("Subject: =?UTF-8?B?"));
        assert!(raw_str.contains("In-Reply-To: <msg1@example.com>\r\n"));
        assert!(raw_str.contains("Content-Transfer-Encoding: base64\r\n"));

        // Injection attempt in subject must fail
        assert!(build_rfc5322_draft(
            "bob@example.com",
            &["alice@example.com".to_string()],
            &[],
            "Hi\r\nBcc: evil@example.com",
            "Body",
            None,
        )
        .is_err());
    }

    #[test]
    fn html_stripping_removes_scripts_and_tags() {
        let txt = strip_html_to_text(
            "<html><style>body{display:none}</style><p>Hello <b>World</b></p><script>evil()</script><br/>A &amp; B</html>",
        );
        assert!(txt.contains("Hello World"));
        assert!(txt.contains("A & B"));
        assert!(!txt.contains("evil()"));
        assert!(!txt.contains("display:none"));

        // Lines and cells stay apart, or 2 pieces for 50,00 become 250,00.
        let bill = "<p>2026</p><div>a<br>b</div><tr><td>2</td><td>50,00</td></tr><pre>c</pre>d";
        let bill = strip_html_to_text(bill);
        let words: Vec<&str> = bill.split_whitespace().collect();
        assert_eq!(words, ["2026", "a", "b", "2", "50,00", "cd"]);
    }

    #[test]
    fn tool_registry_annotations_and_read_only_mode() {
        let cfg = make_test_config(1143, Some([0x11; 32]), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 8);
        let defs = reg.list();
        let ro_count = defs
            .iter()
            .filter(|d| d.annotations.read_only_hint && !d.annotations.destructive_hint)
            .count();
        let write_safe_count = defs
            .iter()
            .filter(|d| !d.annotations.read_only_hint && !d.annotations.destructive_hint)
            .count();
        let destructive_count = defs
            .iter()
            .filter(|d| d.annotations.destructive_hint)
            .count();
        assert_eq!(ro_count, 4);
        assert_eq!(write_safe_count, 3);
        assert_eq!(destructive_count, 1);
        assert!(defs
            .iter()
            .any(|d| { d.name == "proton_move_messages" && d.annotations.destructive_hint }));

        // Read-only mode lists only the 4 read-only tools
        let ro_cfg = make_test_config(1143, Some([0x11; 32]), None, true);
        let ro_client =
            Arc::new(ProtonClient::from_config(ro_cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut ro_reg = ToolRegistry::new();
        tools::register_all(&mut ro_reg, ro_client);
        ro_reg.set_read_only(true);
        assert_eq!(ro_reg.len(), 4);
        assert!(ro_reg.list().iter().all(|d| d.annotations.read_only_hint));
    }

    #[tokio::test]
    async fn end_to_end_starttls_pinning_tools_and_audit_log() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;

        let audit_path = test_audit_path("e2e");
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client = Arc::new(
            ProtonClient::from_config(
                cfg,
                AuditLogger::with_file(SERVICE_NAME, audit_path.clone()),
            )
            .unwrap(),
        );

        // 1. HealthProbe succeeds with pinned SHA-256 over STARTTLS
        assert_eq!(client.check().await, (true, true));

        // 2. Wrong SHA-256 pin is strictly rejected!
        let bad_cfg = make_test_config(bridge.port, Some([0xFF; 32]), None, false);
        let bad_client =
            ProtonClient::from_config(bad_cfg, AuditLogger::new(SERVICE_NAME)).unwrap();
        assert_eq!(bad_client.check().await, (false, false));

        // 3. PEM certificate pinning (PROTON_BRIDGE_CERT_PATH) succeeds too!
        let pem_path =
            test_artifact_dir().join(format!("proton-bridge-test-{}.pem", std::process::id()));
        std::fs::write(&pem_path, &bridge.cert_pem).unwrap();
        let pem_cfg = make_test_config(bridge.port, None, Some(pem_path.clone()), false);
        let pem_client =
            ProtonClient::from_config(pem_cfg, AuditLogger::new(SERVICE_NAME)).unwrap();
        assert_eq!(pem_client.check().await, (true, true));
        let _ = std::fs::remove_file(&pem_path);

        // 4. Register all 8 tools and exercise every single one
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::clone(&client));

        // proton_list_mailboxes
        let mb_res = reg
            .get("proton_list_mailboxes")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(mb_res["count"], 6);
        let names: Vec<&str> = mb_res["mailboxes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["name"].as_str())
            .collect();
        assert!(names.contains(&"Rechnungen/Übersicht"));
        assert!(names.contains(&"Arşiv"));

        // proton_list_messages
        let list_res = reg
            .get("proton_list_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "limit": 10 }))
            .await
            .unwrap();
        assert_eq!(list_res["count"], 2);
        assert_eq!(list_res["uid_validity"], 1);
        assert_eq!(list_res["messages"][0]["uid"], 102);
        assert_eq!(list_res["messages"][0]["uid_validity"], 1);

        let page_res = reg
            .get("proton_list_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "limit": 1, "offset": 1 }))
            .await
            .unwrap();
        assert_eq!(page_res["count"], 1);
        assert_eq!(page_res["messages"][0]["uid"], 101);

        // proton_search_messages
        let search_res = reg
            .get("proton_search_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "from": "alice@example.com" }))
            .await
            .unwrap();
        assert_eq!(search_res["count"], 1);
        assert_eq!(search_res["uid_validity"], 1);
        assert_eq!(search_res["messages"][0]["uid"], 101);

        // proton_get_message (multipart + attachment metadata)
        let msg_res = reg
            .get("proton_get_message")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "uid": 101 }))
            .await
            .unwrap();
        assert_eq!(msg_res["uid_validity"], 1);
        assert_eq!(msg_res["subject"], "Quarterly Invoice");
        assert!(msg_res["body_text"]
            .as_str()
            .unwrap()
            .contains("please find the invoice attached"));
        assert_eq!(msg_res["attachments"][0]["filename"], "invoice.pdf");
        assert_eq!(msg_res["attachments"][0]["mime_type"], "application/pdf");

        // proton_get_message (HTML fallback stripping)
        let html_res = reg
            .get("proton_get_message")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "uid": 102 }))
            .await
            .unwrap();
        assert_eq!(html_res["body_source"], "text/html_stripped");
        assert!(html_res["body_text"]
            .as_str()
            .unwrap()
            .contains("Hello Bob!"));
        assert!(!html_res["body_text"].as_str().unwrap().contains("alert(1)"));

        // proton_create_draft
        let draft_res = reg
            .get("proton_create_draft")
            .unwrap()
            .call(json!({
                "to": ["alice@example.com"],
                "subject": "Draft Reply",
                "body": "Thanks Alice!",
                "in_reply_to": "<msg1@example.com>"
            }))
            .await
            .unwrap();
        assert_eq!(draft_res["appended"], true);
        assert_eq!(draft_res["mailbox"], "Drafts");
        assert_eq!(draft_res["uid"], 200);

        // proton_set_flags
        let flags_res = reg
            .get("proton_set_flags")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "uid": 102, "uid_validity": 1, "seen": true, "flagged": true }))
            .await
            .unwrap();
        assert_eq!(flags_res["seen"], true);
        assert_eq!(flags_res["flagged"], true);

        // proton_move_message
        let move_res = reg
            .get("proton_move_message")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uid": 101,
                "uid_validity": 1,
                "destination_mailbox": "Archive"
            }))
            .await
            .unwrap();
        assert_eq!(move_res["moved"], true);
        assert_eq!(move_res["destination_mailbox"], "Archive");

        // proton_move_messages (batch). UID 102 is still in INBOX; draft UID 200 is in Drafts.
        let batch_res = reg
            .get("proton_move_messages")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uids": [102, 102],
                "uid_validity": 1,
                "destination_mailbox": "Trash"
            }))
            .await
            .unwrap();
        assert_eq!(batch_res["moved"], true);
        assert_eq!(batch_res["moved_count"], 1);
        assert_eq!(batch_res["destination_mailbox"], "Trash");

        let empty_batch = reg
            .get("proton_move_messages")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uids": [],
                "uid_validity": 1,
                "destination_mailbox": "Trash"
            }))
            .await;
        assert!(empty_batch.is_err());

        // Verify nonexistent destination mailbox is rejected
        let bad_move = reg
            .get("proton_move_message")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uid": 102,
                "uid_validity": 1,
                "destination_mailbox": "DoesNotExist"
            }))
            .await;
        assert!(bad_move.is_err());

        // Verify structured JSON audit log captured write operations + failed moves
        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0]["tool"], "proton_create_draft");
        assert_eq!(events[0]["outcome"], "success");
        assert_eq!(events[1]["tool"], "proton_set_flags");
        assert_eq!(events[1]["outcome"], "success");
        assert_eq!(events[2]["tool"], "proton_move_message");
        assert_eq!(events[2]["outcome"], "success");
        assert_eq!(events[3]["tool"], "proton_move_messages");
        assert_eq!(events[3]["outcome"], "success");
        assert_eq!(events[3]["details"]["moved_uids"], json!([102]));
        assert_eq!(events[3]["details"]["old"]["mailbox"], "INBOX");
        assert_eq!(events[3]["details"]["new"]["mailbox"], "Trash");
        assert_eq!(events[4]["tool"], "proton_move_message");
        assert_eq!(events[4]["target"], "INBOX:102");
        assert_eq!(events[4]["outcome"], "error");

        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (_base, port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let cfg = make_test_config(port, Some([0x11; 32]), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    #[tokio::test]
    async fn list_and_search_survive_mailbox_larger_than_imap_line_cap() {
        // 13,000 UIDs on one SEARCH line exceeds the 64 KiB IMAP line cap that
        // previously made proton_list_messages fail with HTTP 502.
        let state = Arc::new(Mutex::new(MockBridgeState::with_inbox_count(13_000)));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let list_res = reg
            .get("proton_list_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "limit": 20 }))
            .await
            .unwrap();
        assert_eq!(list_res["count"], 20);
        assert_eq!(list_res["uid_validity"], 1);
        assert_eq!(list_res["messages"][0]["uid"], 13_000);
        assert_eq!(list_res["messages"][19]["uid"], 12_981);

        let unseen_res = reg
            .get("proton_list_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "limit": 5, "unseen_only": true }))
            .await
            .unwrap();
        assert_eq!(unseen_res["count"], 5);
        assert_eq!(unseen_res["messages"][0]["uid"], 12_999);

        let search_res = reg
            .get("proton_search_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "from": "notices@example.com", "limit": 10 }))
            .await
            .unwrap();
        assert_eq!(search_res["count"], 10);
        assert_eq!(search_res["uid_validity"], 1);
        assert_eq!(search_res["messages"][0]["uid"], 13_000);
    }

    #[tokio::test]
    async fn newest_first_goes_by_date_not_by_number() {
        let mut state = MockBridgeState::with_inbox_count(20);
        state.newest_has_lowest_uid = true;
        let bridge = spawn_mock_starttls_bridge(Arc::new(Mutex::new(state))).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client = ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap();
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let list = "proton_list_messages";
        for (tool, args, newest) in [
            (list, json!({ "limit": 3 }), [1, 2, 3]),
            (list, json!({ "limit": 3, "offset": 2 }), [3, 4, 5]),
            (list, json!({ "limit": 3, "unseen_only": true }), [1, 3, 5]),
            (
                "proton_search_messages",
                json!({ "from": "notices", "limit": 3 }),
                [1, 2, 3],
            ),
        ] {
            let result = reg.get(tool).unwrap().call(args.clone()).await.unwrap();
            let messages = result["messages"].as_array().unwrap().iter();
            let uids: Vec<u64> = messages.map(|m| m["uid"].as_u64().unwrap()).collect();
            assert_eq!(uids, newest, "{tool} {args}");
        }
    }

    #[tokio::test]
    async fn stale_uid_validity_refuses_move_and_flag_without_write() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let list_res = reg
            .get("proton_list_messages")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "limit": 10 }))
            .await
            .unwrap();
        let listed_validity = list_res["uid_validity"].as_u64().unwrap();
        assert_eq!(listed_validity, 1);

        state.lock().await.uid_validity = 2;
        state.lock().await.commands.clear();

        let stale_move = reg
            .get("proton_move_message")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uid": 101,
                "uid_validity": listed_validity,
                "destination_mailbox": "Archive"
            }))
            .await;
        assert!(stale_move.is_err());

        let stale_batch = reg
            .get("proton_move_messages")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uids": [101, 102],
                "uid_validity": listed_validity,
                "destination_mailbox": "Trash"
            }))
            .await;
        assert!(stale_batch.is_err());

        let stale_flags = reg
            .get("proton_set_flags")
            .unwrap()
            .call(json!({
                "mailbox": "INBOX",
                "uid": 102,
                "uid_validity": listed_validity,
                "seen": true
            }))
            .await;
        assert!(stale_flags.is_err());

        let commands = state.lock().await.commands.clone();
        assert!(
            commands.iter().all(|c| !c.starts_with("UID MOVE ")),
            "stale uid_validity must not issue UID MOVE: {commands:?}"
        );
        assert!(
            commands.iter().all(|c| !c.starts_with("UID STORE ")),
            "stale uid_validity must not issue UID STORE: {commands:?}"
        );
    }

    #[tokio::test]
    async fn partial_batch_move_reports_moved_and_unmoved_uids() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        state.lock().await.partial_move = true;
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let audit_path = test_audit_path("partial-move");
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client = Arc::new(
            ProtonClient::from_config(
                cfg,
                AuditLogger::with_file(SERVICE_NAME, audit_path.clone()),
            )
            .unwrap(),
        );
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let batch_res = reg
            .get("proton_move_messages")
            .unwrap()
            .call(json!({
                "source_mailbox": "INBOX",
                "uids": [101, 102],
                "uid_validity": 1,
                "destination_mailbox": "Trash"
            }))
            .await
            .unwrap();
        assert_eq!(batch_res["moved"], false);
        assert_eq!(batch_res["moved_uids"], json!([102]));
        assert_eq!(batch_res["unmoved_uids"], json!([101]));

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "proton_move_messages");
        assert_eq!(events[0]["outcome"], "error");
        assert_eq!(events[0]["details"]["moved_uids"], json!([102]));
        assert_eq!(events[0]["details"]["unmoved_uids"], json!([101]));
        let _ = std::fs::remove_file(&audit_path);
    }

    /// Moves `uids` to Trash with a Bridge that behaves as `state` says.
    /// Returns the answer and the details of the audit line.
    async fn move_with(state: MockBridgeState, uids: &[u32], name: &str) -> (Value, Value) {
        let bridge = spawn_mock_starttls_bridge(Arc::new(Mutex::new(state))).await;
        let audit_path = test_audit_path(name);
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(ProtonClient::from_config(cfg, audit).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let args = json!({ "uids": uids, "uid_validity": 1, "destination_mailbox": "Trash" });
        let result = reg.get("proton_move_messages").unwrap().call(args).await;
        let events = read_audit_events(&audit_path);
        let _ = std::fs::remove_file(&audit_path);
        assert_eq!(events.len(), 1);
        let is_certain = events[0]["details"]["unknown_uids"] == json!([]);
        let outcome = if is_certain { "error" } else { "unknown" };
        assert_eq!(events[0]["outcome"], outcome);
        (result.unwrap(), events[0]["details"].clone())
    }

    #[tokio::test]
    async fn failed_move_is_reported_as_unknown_not_as_unmoved() {
        for answer in [MoveAnswer::NoFrom(1), MoveAnswer::ConnectionLost] {
            let mut state = MockBridgeState::sample();
            state.move_answer = answer;
            let (result, audit) = move_with(state, &[101, 102], "failed-move").await;
            assert_eq!(result["moved"], false);
            assert!(result["error"].as_str().unwrap().contains("not certain"));
            for told in [result, audit] {
                assert_eq!(told["moved_uids"], json!([]), "{told}");
                assert_eq!(told["unmoved_uids"], json!([]), "{told}");
                assert_eq!(told["unknown_uids"], json!([101, 102]), "{told}");
            }
        }
    }

    #[tokio::test]
    async fn failure_in_the_middle_leaves_only_one_command_in_doubt() {
        let mut state = MockBridgeState::with_inbox_count(400);
        state.move_answer = MoveAnswer::NoFrom(2);
        let uids: Vec<u32> = (1..=400).collect();
        let (result, audit) = move_with(state, &uids, "failed-second").await;
        for told in [result, audit] {
            assert_eq!(told["moved_uids"], json!(uids[..150]));
            assert_eq!(told["unknown_uids"], json!(uids[150..300]));
            assert_eq!(told["unmoved_uids"], json!(uids[300..]));
        }
    }

    #[tokio::test]
    async fn message_that_stays_is_never_reported_as_moved() {
        let mut state = MockBridgeState::sample();
        state.move_answer = MoveAnswer::OnlyLabelled;
        let (batch, audit) = move_with(state, &[101, 102], "label-batch").await;
        assert_eq!(batch["moved"], false);
        assert_eq!(batch["unmoved_uids"], json!([101, 102]));
        let label = |told: &Value| told["error"].as_str().unwrap().contains("adds the label");
        assert!(label(&batch) && label(&audit));

        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        state.lock().await.move_answer = MoveAnswer::OnlyLabelled;
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let audit_path = test_audit_path("label-single");
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(ProtonClient::from_config(cfg, audit).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let single = reg
            .get("proton_move_message")
            .unwrap()
            .call(json!({ "uid": 101, "uid_validity": 1, "destination_mailbox": "Archive" }))
            .await
            .unwrap();
        assert_eq!(single["moved"], false);
        assert!(label(&single));
        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["outcome"], "error");
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn a_message_that_somebody_else_has_moved_is_not_a_success() {
        for uids in [&[101][..], &[101, 102]] {
            let mut state = MockBridgeState::sample();
            state.move_answer = MoveAnswer::TakenBefore(101);
            let (result, audit) = move_with(state, uids, "taken-before").await;
            for told in [result, audit] {
                assert_eq!(told["moved_uids"], json!([]));
                assert_eq!(told["unknown_uids"], json!(uids));
            }
        }
    }

    /// Runs one tool against a Bridge that behaves as `state` says. Returns the answer, `None` if a
    /// Bridge without a goodbye keeps it waiting, the state afterwards and the audit lines.
    async fn write_with(
        mut state: MockBridgeState,
        tool: &str,
        args: Value,
    ) -> (Option<Result<Value, String>>, MockBridgeState, Vec<Value>) {
        static RUNS: AtomicU64 = AtomicU64::new(0);
        let run = RUNS.fetch_add(1, Ordering::Relaxed);
        let own_file = || test_audit_path(&format!("write-{run}"));
        let audit_path = state.audit_file.get_or_insert_with(own_file).clone();
        let limit = Duration::from_secs(if state.silent_logout { 3 } else { 30 });
        let state = Arc::new(Mutex::new(state));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let mut reg = ToolRegistry::new();
        let client = ProtonClient::from_config(cfg, audit).unwrap();
        tools::register_all(&mut reg, Arc::new(client));
        let tool = reg.get(tool).unwrap();
        let answer = tokio::time::timeout(limit, tool.call(args)).await;
        let answer = answer.ok().map(|a| a.map_err(|e| e.to_string()));
        let events = audit_lines(&audit_path);
        let _ = std::fs::remove_file(&audit_path);
        let after = std::mem::replace(&mut *state.lock().await, MockBridgeState::sample());
        (answer, after, events)
    }

    /// The write tools, what the log has to say about the time before, and about the change.
    fn write_table() -> [(&'static str, Value, Value, Value); 4] {
        [
            (
                "proton_create_draft",
                json!({ "to": ["bob@example.com"], "subject": "SUBJECT", "body": "BODY" }),
                Value::Null,
                json!({
                    "mailbox": "Drafts", "from": "bob@example.com", "to": ["bob@example.com"],
                    "cc": [], "subject_len": 7, "body_bytes": 4, "has_in_reply_to": false,
                }),
            ),
            (
                "proton_move_message",
                json!({ "uid": 101, "uid_validity": 1, "destination_mailbox": "Archive" }),
                json!({ "mailbox": "INBOX", "uids": [101], "uid_validity": 1 }),
                json!({ "mailbox": "Archive" }),
            ),
            (
                "proton_move_messages",
                json!({ "uids": [101, 102], "uid_validity": 1, "destination_mailbox": "Archive" }),
                json!({ "mailbox": "INBOX", "uids": [101, 102], "uid_validity": 1 }),
                json!({ "mailbox": "Archive" }),
            ),
            (
                "proton_set_flags",
                json!({ "uid": 102, "uid_validity": 1, "seen": false, "flagged": true }),
                json!({ "seen": false, "flagged": false }),
                json!({ "seen": false, "flagged": true }),
            ),
        ]
    }

    #[tokio::test]
    async fn every_write_logs_old_and_new_before_bridge_gets_it() {
        for (tool, args, old, new) in write_table() {
            let (answer, bridge, events) = write_with(MockBridgeState::sample(), tool, args).await;
            answer.unwrap().unwrap();
            assert!(!bridge.lines_at_write.is_empty(), "{tool}: no write");
            for lines in &bridge.lines_at_write {
                assert_eq!(lines[..], events[..1], "{tool}: before the write");
            }
            assert_eq!(events.len(), 2, "{tool}");
            assert_eq!(events[0]["phase"], "intent", "{tool}");
            assert_eq!(events[1]["phase"], "result", "{tool}");
            assert_eq!(events[1]["outcome"], "success", "{tool}");
            assert_eq!(events[0]["id"], events[1]["id"], "{tool}");
            // The target hides the number if the mailbox has the name of a secret.
            let has_uid = events[0]["details"]["uid"] == 102;
            assert_eq!(has_uid, tool == "proton_set_flags");
            for event in &events {
                assert_eq!(event["details"]["old"], old, "{tool}: old");
                assert_eq!(event["details"]["new"], new, "{tool}: new");
                let line = event.to_string();
                assert!(!line.contains("SUBJECT") && !line.contains("BODY"));
            }
        }
    }

    #[tokio::test]
    async fn nothing_is_sent_if_the_intent_line_cannot_be_stored() {
        for (tool, args, ..) in write_table() {
            let mut state = MockBridgeState::sample();
            // A folder is no file.
            state.audit_file = Some(test_artifact_dir());
            let (answer, bridge, _) = write_with(state, tool, args).await;
            let error = answer.unwrap().unwrap_err();
            assert!(error.contains("nothing was sent"), "{tool}");
            assert!(bridge.lines_at_write.is_empty(), "{tool}: it was sent");
        }
    }

    #[tokio::test]
    async fn the_table_has_every_write_tool() {
        let cfg = make_test_config(1, Some([0x11; 32]), None, false);
        let client = ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap();
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let mut writes = reg.list();
        writes.retain(|tool| !tool.annotations.read_only_hint);
        let mut writes: Vec<String> = writes.into_iter().map(|tool| tool.name).collect();
        writes.sort_unstable();
        assert_eq!(writes, write_table().map(|(tool, ..)| tool));
    }

    /// Bridge has done it, but the answer is lost.
    #[tokio::test]
    async fn an_end_that_nobody_saw_is_logged_as_unknown() {
        for (tool, args, ..) in write_table() {
            let mut state = MockBridgeState::sample();
            state.move_answer = MoveAnswer::ConnectionLost;
            let (answer, _, events) = write_with(state, tool, args).await;
            let told = answer.unwrap();
            assert!(told.is_err() || told.unwrap()["moved"] == false, "{tool}");
            assert_eq!(events[1]["outcome"], "unknown", "{tool}");
        }
    }

    /// Bridge says no or is gone before the change itself. If only the look afterwards fails, nobody
    /// knows.
    #[tokio::test]
    async fn only_a_clear_no_is_logged_as_an_error() {
        let [draft, single, batch, flags] = write_table();
        for (refused, uid_validity, (tool, args, ..), outcome) in [
            (Some(("APPEND", true)), 1, draft.clone(), "error"),
            (Some(("LOGIN", false)), 1, draft, "error"),
            (Some(("STORE", true)), 1, flags.clone(), "error"),
            (Some(("SELECT", false)), 1, flags.clone(), "error"),
            (Some(("(UID FLAGS)", true)), 1, flags.clone(), "unknown"),
            (Some(("SELECT", false)), 1, single.clone(), "error"),
            (None, 0, single, "error"),
            (None, 0, batch, "error"),
            (None, 0, flags, "error"),
        ] {
            let mut state = MockBridgeState::sample();
            (state.refused, state.uid_validity) = (refused, uid_validity);
            let (answer, _, events) = write_with(state, tool, args).await;
            let error = answer.unwrap().unwrap_err();
            assert_eq!(events[1]["outcome"], outcome, "{tool} {refused:?}");
            let is_gone = refused.is_some_and(|(_, no)| !no);
            assert!(!is_gone || error.contains("nothing was sent"), "{tool}");
        }
    }

    #[tokio::test]
    async fn the_result_line_does_not_wait_for_the_goodbye() {
        let check = |row: usize| async move {
            let (tool, args, ..) = write_table()[row].clone();
            let mut state = MockBridgeState::sample();
            state.silent_logout = true;
            let (answer, _, events) = write_with(state, tool, args).await;
            assert!(answer.is_none(), "{tool}: Bridge does not say goodbye");
            assert_eq!(events.len(), 2, "{tool}");
            assert_eq!(events[1]["outcome"], "success", "{tool}");
        };
        tokio::join!(check(0), check(1), check(2), check(3));
    }

    #[tokio::test]
    async fn a_half_done_flag_change_says_what_was_done() {
        let mut state = MockBridgeState::sample();
        state.refused = Some(("\\FLAGGED", true));
        let args = json!({ "uid": 102, "uid_validity": 1, "seen": true, "flagged": true });
        let (answer, _, events) = write_with(state, "proton_set_flags", args).await;
        let error = answer.unwrap().unwrap_err();
        assert!(error.contains("seen is true now, but flagged failed"));
        assert_eq!(events[1]["outcome"], "error");
        assert_eq!(events[1]["details"]["error"], error);
    }

    #[tokio::test]
    async fn missing_uid_validity_refuses_every_write() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        state.lock().await.uid_validity = 0;
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        for (tool, args) in [
            (
                "proton_move_message",
                json!({ "uid": 101, "uid_validity": 1, "destination_mailbox": "Archive" }),
            ),
            (
                "proton_move_messages",
                json!({ "uids": [101], "uid_validity": 1, "destination_mailbox": "Archive" }),
            ),
            (
                "proton_set_flags",
                json!({ "uid": 101, "uid_validity": 1, "seen": true }),
            ),
        ] {
            let result = reg.get(tool).unwrap().call(args).await;
            let text = result.unwrap_err().to_string();
            assert!(text.contains("UIDVALIDITY"), "{tool}: {text}");
        }
        let commands = state.lock().await.commands.clone();
        assert!(
            !commands
                .iter()
                .any(|c| c.starts_with("UID MOVE ") || c.starts_with("UID STORE ")),
            "{commands:?}"
        );
    }

    #[tokio::test]
    async fn every_tool_is_named_and_cannot_send_to_a_person() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let debug = format!("{cfg:?}");
        assert!(
            debug.contains("bridge_smtp_port"),
            "approved send uses the Bridge SMTP port"
        );
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let listed: Vec<String> = reg.list().into_iter().map(|d| d.name).collect();
        let table = [
            ("proton_list_mailboxes", json!({}), false),
            (
                "proton_list_messages",
                json!({ "mailbox": "INBOX", "limit": 10 }),
                false,
            ),
            (
                "proton_search_messages",
                json!({ "mailbox": "INBOX", "from": "alice@example.com" }),
                false,
            ),
            (
                "proton_get_message",
                json!({ "mailbox": "INBOX", "uid": 101 }),
                false,
            ),
            (
                "proton_create_draft",
                json!({
                    "to": ["alice@example.com"],
                    "subject": "Draft only",
                    "body": "The owner sends this."
                }),
                false,
            ),
            (
                "proton_move_message",
                json!({
                    "uid": 101,
                    "uid_validity": 1,
                    "destination_mailbox": "Archive"
                }),
                false,
            ),
            (
                "proton_set_flags",
                json!({ "uid": 102, "uid_validity": 1, "seen": true }),
                false,
            ),
            (
                "proton_move_messages",
                json!({
                    "uids": [102],
                    "uid_validity": 1,
                    "destination_mailbox": "Trash"
                }),
                false,
            ),
        ];

        assert_eq!(listed.len(), 8);
        assert_eq!(table.len(), 8);
        for name in &listed {
            assert!(
                table.iter().any(|(tool, _, _)| tool == name),
                "table must name tool {name}"
            );
            assert_ne!(name, "proton_send");
            assert_ne!(name, "proton_send_message");
        }
        assert!(
            reg.get("proton_request_send").is_none(),
            "without the page settings nothing can be approved"
        );

        for (tool, args, refused) in table {
            assert!(!refused, "{tool} is not a refused send path");
            let handler = reg
                .get(tool)
                .unwrap_or_else(|| panic!("missing tool {tool}"));
            let def = handler.definition();
            let desc = def.description.to_lowercase();
            assert!(
                !desc.contains("smtp") && !desc.contains("send email"),
                "{tool} must not send to a person"
            );
            let result = handler.call(args).await.unwrap_or_else(|e| {
                panic!("{tool} should run without sending mail, got {e}");
            });
            if tool == "proton_create_draft" {
                assert_eq!(result["appended"], true);
                assert_eq!(result["mailbox"], "Drafts");
                assert!(
                    desc.contains("never sends") || desc.contains("draft"),
                    "proton_create_draft must stay draft-only"
                );
            }
        }

        assert!(reg.get("proton_send").is_none());
        assert!(reg.get("proton_send_message").is_none());
    }

    #[tokio::test]
    async fn get_message_fetches_text_parts_and_not_attachments() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let msg_res = reg
            .get("proton_get_message")
            .unwrap()
            .call(json!({ "mailbox": "INBOX", "uid": 101 }))
            .await
            .unwrap();
        assert!(msg_res["body_text"]
            .as_str()
            .unwrap()
            .contains("please find the invoice attached"));
        assert_eq!(msg_res["attachments"][0]["filename"], "invoice.pdf");
        assert_eq!(msg_res["attachments"][0]["mime_type"], "application/pdf");

        assert_eq!(msg_res["seen"], true);
        assert_eq!(msg_res["size_bytes"], 506);
        assert_eq!(msg_res["internal_date"], "22-Dec-2026 10:00:00 +0000");

        let commands = state.lock().await.commands.clone();
        let fetches: Vec<_> = commands.iter().filter(|c| c.contains("FETCH")).collect();
        assert_eq!(
            fetches,
            [
                "UID FETCH 101 (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)",
                "UID FETCH 101 (UID BODYSTRUCTURE)",
                "UID FETCH 101 (UID BODY.PEEK[1]<0.1048576>)",
            ]
        );
    }

    /// What `proton_get_message` says about a mail for which Bridge has these answers.
    async fn read_mail(
        envelope: &str,
        structure: &str,
        text: (&str, &[u8]),
    ) -> Result<Value, String> {
        let mut state = MockBridgeState::sample();
        let mail = MockMessage {
            uid: 7,
            envelope: envelope.to_string(),
            structure: structure.to_string(),
            text: (text.0.to_string(), text.1.to_vec()),
            ..Default::default()
        };
        state.mailboxes.insert("INBOX".to_string(), vec![mail]);
        let bridge = spawn_mock_starttls_bridge(Arc::new(Mutex::new(state))).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, true);
        let client = ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap();
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let tool = reg.get("proton_get_message").unwrap();
        let answer = tool.call(json!({ "uid": 7 })).await;
        answer.map_err(|e| e.to_string())
    }

    const HTML: &str = r#"("text" "html" ("charset" "utf-8") NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)"#;
    const PLAIN: &str =
        r#"("text" "plain" ("charset" "utf-8") NIL NIL "7BIT" 5 1 NIL NIL NIL NIL)"#;

    /// The structures were recorded from the IMAP server of Bridge (gluon). The one with the
    /// empty list `()` is from a version of 2025, which writes less into them.
    #[tokio::test]
    async fn a_mail_shows_its_own_text_and_lists_everything_else() {
        let html = ("1", &b"<p>OUTER</p>"[..], "text/html_stripped", "OUTER");
        let file =
            |name, kind, size| json!({ "filename": name, "mime_type": kind, "size_bytes": size });
        let inner = |size| file("inner.eml", "message/rfc822", size);
        for (name, structure, (part, loaded, source, text), files) in [
            (
                "attached mail with parts",
                format!(
                    r#"({HTML}({PLAIN}{HTML} "rfc822" NIL ("attachment" ("filename" "inner.eml")) NIL NIL) "mixed" ("boundary" "a") NIL NIL NIL)"#
                ),
                html,
                json!([inner(Value::Null)]),
            ),
            (
                "attached mail with one text",
                format!(
                    r#"({HTML}("message" "rfc822" NIL NIL NIL "7BIT" 112 (NIL "inner" (("Eve" NIL "eve" "example.com")) (("Eve" NIL "eve" "example.com")) (("Eve" NIL "eve" "example.com")) NIL NIL NIL NIL NIL){PLAIN} 6 NIL ("attachment" ("filename" "inner.eml")) NIL NIL) "mixed" ("boundary" "a") NIL NIL NIL)"#
                ),
                html,
                json!([inner(json!(112))]),
            ),
            (
                "the mail itself is an attached mail",
                format!(r#"({PLAIN}{HTML} "rfc822" ("name" "inner.eml") NIL NIL NIL)"#),
                ("", b"", "empty", ""),
                json!([inner(Value::Null)]),
            ),
            (
                "a text in two forms, a picture, files, and a type that Bridge cannot read",
                format!(
                    r#"((("text" "plain" ("charset" "iso-8859-9") NIL NIL "quoted-printable" 24 1 NIL NIL NIL NIL)({HTML}("image" "png" ("name" "logo.png") NIL NIL "base64" 80 NIL NIL NIL NIL) "related" ("boundary" "c") NIL NIL NIL) "alternative" ("boundary" "b") NIL NIL NIL)("application" "pdf" NIL NIL NIL "BASE64" 14014 NIL ("attachment" ("filename" "=?utf-8?q?=C3=9Cbersicht_M=C3=A4rz.pdf?=")) NIL NIL)("text" "plain" ("charset" "utf-8") NIL NIL "7BIT" 4 1 NIL ("inline" ("filename" "a \"b\" (1).txt")) NIL NIL)(NIL NIL NIL NIL NIL "7BIT" 1 NIL ("attachment" ("filename" "Scan 1.pdf")) NIL NIL) "mixed" ("boundary" "a") NIL NIL NIL)"#
                ),
                (
                    "1.1",
                    b"=DCbersicht =FEartlar=FD",
                    "text/plain",
                    "Übersicht şartları",
                ),
                json!([
                    file("logo.png", "image/png", json!(58)),
                    file("Übersicht März.pdf", "application/pdf", json!(10241)),
                    file("a \"b\" (1).txt", "text/plain", json!(4)),
                    file("Scan 1.pdf", "application/octet-stream", json!(1)),
                ]),
            ),
            (
                "a footer behind the text",
                format!(r#"({HTML}{PLAIN} "mixed" ("boundary" "a") NIL NIL NIL)"#),
                html,
                json!([file("unnamed-attachment", "text/plain", json!(5))]),
            ),
            (
                "a text file before the text",
                format!(
                    r#"(("text" "plain" () NIL NIL NIL 4 1 NIL ("attachment" ("filename" "log.txt")) NIL NIL){HTML} "mixed" ("boundary" "a") NIL NIL NIL)"#
                ),
                ("2", b"<p>OUTER</p>", "text/html_stripped", "OUTER"),
                json!([file("log.txt", "text/plain", json!(4))]),
            ),
            (
                "a text without a type",
                r#"(NIL NIL NIL NIL NIL "7BIT" 5 NIL NIL NIL NIL)"#.to_string(),
                ("1", b"OUTER", "text/plain", "OUTER"),
                json!([]),
            ),
        ] {
            let mail = read_mail(OUTER, &structure, (part, loaded)).await.unwrap();
            for (field, want) in [
                ("subject", json!("outer")),
                ("body_source", json!(source)),
                ("body_text", json!(text)),
                ("body_truncated", json!(false)),
                ("attachments", files),
            ] {
                assert!(mail[field] == want, "{name}: {field}");
            }
        }
    }

    #[tokio::test]
    async fn a_text_that_does_not_come_is_an_error() {
        let error = read_mail(OUTER, PLAIN, ("none", b"")).await.unwrap_err();
        assert!(error.contains("did not return the text"));
    }

    /// Bridge cannot read the third line of this header, so the text is the whole mail.
    #[tokio::test]
    async fn a_header_that_bridge_cannot_read_is_called_so() {
        let whole = "From: Alice <alice@example.com>\r\nX-Bad : 1\r\n\r\ntext";
        let mail = read_mail(UNREADABLE, PLAIN, ("1", whole.as_bytes())).await;
        let mail = mail.unwrap();
        assert!(mail["from"] == json!([]));
        assert!(mail["subject"] == "(header not readable)");
        assert!(mail["body_text"] == whole);
    }

    #[tokio::test]
    async fn a_mail_may_not_be_nested_without_a_limit() {
        let nested = |n: usize| {
            let end = r#" "mixed" ("boundary" "a") NIL NIL NIL)"#;
            format!("{}{PLAIN}{}", "(".repeat(n), end.repeat(n))
        };
        let number = ["1"; 64].join(".");
        let mail = read_mail(OUTER, &nested(64), (&number, b"text")).await;
        assert!(mail.unwrap()["body_text"] == "text");
        let error = read_mail(OUTER, &nested(12_000), ("", b"")).await;
        assert!(error.unwrap_err().contains("too deep"));
    }

    /// 1,500 pictures make a line of more than 64 KiB.
    #[tokio::test]
    async fn a_mail_with_very_many_attachments_is_read() {
        let picture = r#"("image" "png" NIL NIL NIL "base64" 80 NIL NIL NIL NIL)"#.repeat(1_500);
        let structure = format!(r#"({PLAIN}{picture} "mixed" NIL NIL NIL NIL)"#);
        let mail = read_mail(OUTER, &structure, ("1", b"text")).await.unwrap();
        assert!(mail["body_text"] == "text");
        assert_eq!(mail["attachments"].as_array().unwrap().len(), 1_500);
    }

    /// The text is short once the tags are gone, so only the size tells that some is missing.
    #[tokio::test]
    async fn only_the_beginning_of_a_large_text_is_loaded_and_the_answer_says_so() {
        for (tags, cut) in [(200_000, false), (300_000, true)] {
            let html = format!("TEXT{}", "<br>".repeat(tags));
            let mail = read_mail(OUTER, HTML, ("1", html.as_bytes())).await;
            let mail = mail.unwrap();
            assert!(mail["body_text"] == "TEXT");
            assert_eq!(mail["body_truncated"], cut, "{tags}");
        }
        // The answer holds at most `PROTON_MAX_BODY_BYTES` of it, and no half letter at its end.
        let text = "€".repeat(30_000);
        let mail = read_mail(OUTER, PLAIN, ("1", text.as_bytes())).await;
        let mail = mail.unwrap();
        assert!(mail["body_text"] == text[..65_535] && mail["body_truncated"] == true);
    }

    #[tokio::test]
    async fn non_ascii_mailbox_names_round_trip_on_the_wire() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let listed = reg
            .get("proton_list_mailboxes")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        let names: Vec<&str> = listed["mailboxes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["name"].as_str())
            .collect();
        assert!(names.contains(&"Rechnungen/Übersicht"), "{names:?}");
        assert!(names.contains(&"Arşiv"), "{names:?}");

        let list_res = reg
            .get("proton_list_messages")
            .unwrap()
            .call(json!({ "mailbox": "Rechnungen/Übersicht", "limit": 10 }))
            .await
            .unwrap();
        assert_eq!(list_res["mailbox"], "Rechnungen/Übersicht");
        assert_eq!(list_res["count"], 0);

        let commands = state.lock().await.commands.clone();
        assert!(
            commands
                .iter()
                .any(|c| c.contains("RECHNUNGEN/&ANW-BERSICHT")
                    || c.contains("RECHNUNGEN/&ANw-bersicht")),
            "{commands:?}"
        );
    }

    #[tokio::test]
    async fn create_draft_takes_one_address_per_entry() {
        let state = Arc::new(Mutex::new(MockBridgeState::sample()));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client =
            Arc::new(ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap());
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("proton_create_draft").unwrap();

        let two = "alice@example.com,bob@example.com";
        for (field, value) in [
            ("to", json!([two])),
            ("cc", json!([two])),
            ("from", json!(two)),
        ] {
            let mut args = json!({
                "to": ["alice@example.com"],
                "subject": "Nope",
                "body": "Should not append."
            });
            args[field] = value;
            let error = tool.call(args).await.unwrap_err().to_string();
            assert!(error.contains("exactly one email address"), "{field}");
        }
        assert!(state.lock().await.commands.is_empty());
    }

    /// All tools with a server that holds these folders, and its state.
    async fn tools_with(
        mailboxes: Vec<(&str, Vec<MockMessage>)>,
    ) -> (ToolRegistry, Arc<Mutex<MockBridgeState>>) {
        let mut state = MockBridgeState::sample();
        for (name, mails) in mailboxes {
            state.mailboxes.insert(name.to_string(), mails);
        }
        let state = Arc::new(Mutex::new(state));
        let bridge = spawn_mock_starttls_bridge(Arc::clone(&state)).await;
        let cfg = make_test_config(bridge.port, Some(bridge.cert_sha256), None, false);
        let client = ProtonClient::from_config(cfg, AuditLogger::new(SERVICE_NAME)).unwrap();
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        (reg, state)
    }

    async fn call(reg: &ToolRegistry, tool: &str, args: Value) -> Value {
        reg.get(tool).unwrap().call(args).await.unwrap()
    }

    fn mail_with(uid: u32, envelope: &str) -> MockMessage {
        MockMessage {
            uid,
            envelope: envelope.to_string(),
            structure: PLAIN.to_string(),
            text: ("1".to_string(), b"Body.".to_vec()),
            ..Default::default()
        }
    }

    /// The lines were recorded like `INVOICE`.
    #[tokio::test]
    async fn every_tool_shows_the_same_mail_the_same_way() {
        let mails = [
            (
                "a no-break space, a tab, a quote, a backslash, and more than an id",
                r#"("Tue, 22 Dec 2026 11:00:00 +0100" "Your order\t12345" (("Müller\u00a0GmbH" NIL "mueller" "example.com")) (("Office" NIL "office" "example.com")) (("Support" NIL "support" "example.com")) (("Bob \"B\" \\ Co" NIL "bob" "example.com")(NIL NIL "carol" "example.com")) (("Şahin" NIL "sahin" "example.com")) NIL "Your message of Monday <msg0@example.com>" "<msg1@example.com> (added by postmaster@example.com)")"#,
                json!({
                    "from": ["Müller\u{a0}GmbH <mueller@example.com>"],
                    "to": ["Bob \"B\" \\ Co <bob@example.com>", "carol@example.com"],
                    "subject": "Your order\t12345",
                    "date": "2026-12-22T11:00:00+01:00",
                    "cc": ["Şahin <sahin@example.com>"],
                    "reply_to": ["Support <support@example.com>"],
                    "message_id": "<msg1@example.com>",
                    "in_reply_to": "<msg0@example.com>",
                }),
            ),
            (
                "encoded words, one of them in quotes, and texts that look like an answer",
                r#"("Tue, 22 Dec 2026 05:00:00 EST" "=?utf-8?q?=C3=9Cbersicht?= BODYSTRUCTURE (\"text\" {5}" (("=?utf-8?q?M=C3=BCller?=" NIL "mueller" "example.com")) (("=?utf-8?q?M=C3=BCller?=" NIL "mueller" "example.com")) (("=?utf-8?q?M=C3=BCller?=" NIL "mueller" "example.com")) (("* 9 FETCH (UID 9 FLAGS (\\Seen))" NIL "bob" "example.com")) NIL NIL NIL "<msg2@example.com>")"#,
                json!({
                    "from": ["Müller <mueller@example.com>"],
                    "to": ["* 9 FETCH (UID 9 FLAGS (\\Seen)) <bob@example.com>"],
                    "subject": "Übersicht BODYSTRUCTURE (\"text\" {5}",
                    "date": "Tue, 22 Dec 2026 05:00:00 EST",
                    "cc": [],
                    "in_reply_to": null,
                    "seen": false,
                    "flags": [],
                }),
            ),
            (
                "an address with two `@`, which Bridge leaves out",
                r#"("Tue, 22 Dec 2026 10:00:00 GMT" NIL (("Support <support@example.com>" NIL NIL NIL)) (("Support <support@example.com>" NIL NIL NIL)) (("Support <support@example.com>" NIL NIL NIL)) ((NIL NIL NIL NIL)) NIL NIL NIL "<msg3@example.com>")"#,
                json!({
                    "from": ["Support <support@example.com> <address not readable>"],
                    "to": ["address not readable"],
                    "subject": "(no subject)",
                    "date": "2026-12-22T10:00:00Z",
                }),
            ),
            (
                "control letters in a name, a byte in Latin-1, and a letter that nobody can print",
                r#"("Tue, 22 December 2026 10:00:00 +0000" "M\xfcller \U000e0067" (("x\a\b\t\n\v\f\ry" NIL "carol" "example.com")) (("x\a\b\t\n\v\f\ry" NIL "carol" "example.com")) (("x\a\b\t\n\v\f\ry" NIL "carol" "example.com")) ((NIL NIL "bob" "example.com")) NIL NIL NIL "msg5@example.com")"#,
                json!({
                    "from": ["x\u{7}\u{8}\t\n\u{b}\u{c}\ry <carol@example.com>"],
                    "subject": "M\u{fffd}ller \u{e0067}",
                    "date": "Tue, 22 December 2026 10:00:00 +0000",
                    "message_id": "<msg5@example.com>",
                }),
            ),
            (
                "a header that Bridge cannot read",
                UNREADABLE,
                json!({ "from": [], "to": [], "subject": "(header not readable)", "date": null }),
            ),
        ];
        let inbox = (1..).zip(&mails);
        let inbox = inbox.map(|(uid, (_, envelope, _))| mail_with(uid, envelope));
        let (reg, _) = tools_with(vec![("INBOX", inbox.collect())]).await;
        let listed = call(&reg, "proton_list_messages", json!({})).await;
        let found = call(
            &reg,
            "proton_search_messages",
            json!({ "unseen_only": true }),
        )
        .await;
        assert!(listed["count"] == mails.len() && listed["messages"] == found["messages"]);
        for summary in listed["messages"].as_array().unwrap() {
            let uid = summary["uid"].as_u64().unwrap();
            let (name, _, want) = &mails[uid as usize - 1];
            let mail = call(&reg, "proton_get_message", json!({ "uid": uid })).await;
            for fields in [summary, want] {
                for (field, value) in fields.as_object().unwrap() {
                    assert!(mail[field] == *value, "{name}: {field}");
                }
            }
            assert!(mail["body_text"] == "Body.", "{name}");
        }
    }

    /// `INVOICE` to so many people.
    fn envelope_to(people: usize) -> String {
        let person = r#"(NIL NIL "bob" "example.com")"#;
        INVOICE.replace(person, &person.repeat(people))
    }

    #[tokio::test]
    async fn a_mail_with_a_very_long_header_is_shown_and_does_not_hide_the_others() {
        let mails = [
            (envelope_to(3_000), 3_000, false),
            (envelope_to(3_001), 3_000, true),
            (INVOICE.replace("Quarterly", &"x".repeat(200_000)), 0, true),
            (INVOICE.to_string(), 1, false),
        ];
        let inbox = (1..).zip(&mails);
        let inbox = inbox.map(|(uid, (envelope, ..))| mail_with(uid, envelope));
        let (reg, _) = tools_with(vec![("INBOX", inbox.collect())]).await;
        let listed = call(&reg, "proton_list_messages", json!({})).await;
        assert!(listed["count"] == mails.len());
        for summary in listed["messages"].as_array().unwrap() {
            let uid = summary["uid"].as_u64().unwrap();
            let (_, shown, cut) = &mails[uid as usize - 1];
            let mail = call(&reg, "proton_get_message", json!({ "uid": uid })).await;
            for fields in [summary, &mail] {
                let to = json!(vec!["bob@example.com"; *shown]);
                assert!(
                    fields["to"] == to && fields["headers_truncated"] == *cut,
                    "{shown} people"
                );
            }
            assert!(mail["body_text"] == "Body.", "{shown} people");
        }
    }

    #[tokio::test]
    async fn every_listed_folder_works_in_every_other_tool() {
        // Bridge has folders in three levels.
        let long = format!("Folders{}", format!("/{}", "a".repeat(100)).repeat(3));
        let names = "Sale*2026,100%,Notes , Notes,Folders/Inbox,Folders/a\tb";
        let names: Vec<&str> = names.split(',').chain([long.as_str()]).collect();
        let folders = names
            .iter()
            .map(|name| (*name, vec![mail_with(11, INVOICE)]));
        let (reg, state) = tools_with(folders.collect()).await;

        let listed = call(&reg, "proton_list_mailboxes", json!({})).await;
        let listed = listed["mailboxes"].as_array().unwrap();
        for name in names {
            assert!(
                listed.iter().any(|folder| folder["name"] == name),
                "{name:?}"
            );
            let unread = json!({ "mailbox": name, "unseen_only": true });
            let mail = json!({ "mailbox": name, "uid": 11 });
            let flags = json!({ "mailbox": name, "uid": 11, "uid_validity": 1, "seen": true });
            let [out, back] = [(name, "Archive"), ("Archive", name)].map(|(from, to)| {
                json!({
                    "source_mailbox": from,
                    "destination_mailbox": to,
                    "uid": 11,
                    "uid_validity": 1,
                })
            });
            let draft = json!({
                "to": ["bob@example.com"],
                "subject": "s",
                "body": "b",
                "drafts_mailbox": name,
            });
            for (tool, args, field, want) in [
                ("proton_list_messages", unread.clone(), "count", json!(1)),
                ("proton_search_messages", unread, "count", json!(1)),
                ("proton_get_message", mail, "body_text", json!("Body.")),
                ("proton_set_flags", flags, "seen", json!(true)),
                ("proton_move_message", out, "moved", json!(true)),
                ("proton_move_message", back, "moved", json!(true)),
                ("proton_create_draft", draft, "appended", json!(true)),
            ] {
                let answer = call(&reg, tool, args).await;
                assert!(answer[field] == want, "{name:?}: {tool}");
            }
            assert!(state.lock().await.mailboxes[name].len() == 2, "{name:?}");
        }
    }

    #[tokio::test]
    async fn letters_are_decoded_in_html_and_a_plain_text_stays_as_it_is() {
        let text = "Gr&uuml;&szlig;e, 12&euro; &amp;amp; https://example.com/?a=1&copy=2";
        for (structure, want) in [
            (HTML, "Grüße, 12€ &amp; https://example.com/?a=1&copy=2"),
            (PLAIN, text),
        ] {
            let mail = read_mail(OUTER, structure, ("1", text.as_bytes())).await;
            assert!(mail.unwrap()["body_text"] == want);
        }
    }
}
