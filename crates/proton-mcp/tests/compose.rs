//! The compose example starts proton-mcp against the fake Bridge of the tests.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use mcp_core::test_support::{empty_dir, test_certificate};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// IMAP of the fake Bridge: STARTTLS, login, then NOOP. Enough for `/healthz`.
async fn imap(tcp: TcpStream, tls: TlsAcceptor) {
    let mut plain = tcp;
    if plain
        .write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] fake Bridge\r\n")
        .await
        .is_err()
    {
        return;
    }
    let mut first = [0u8; 64];
    let _ = plain.read(&mut first).await;
    if plain
        .write_all(b"A0000 OK Begin TLS negotiation\r\n")
        .await
        .is_err()
    {
        return;
    }
    let Ok(tls) = tls.accept(plain).await else {
        return;
    };
    let mut reader = BufReader::new(tls);
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let tag = line.split_whitespace().next().unwrap_or("A");
        let upper = line.to_ascii_uppercase();
        let answer = if upper.contains("LOGIN ") {
            format!("{tag} OK LOGIN completed\r\n")
        } else if upper.contains("NOOP") {
            format!("{tag} OK NOOP completed\r\n")
        } else if upper.contains("LOGOUT") {
            format!("* BYE closing\r\n{tag} OK LOGOUT completed\r\n")
        } else {
            format!("{tag} OK completed\r\n")
        };
        if reader.get_mut().write_all(answer.as_bytes()).await.is_err() {
            return;
        }
        if upper.contains("LOGOUT") {
            return;
        }
    }
}

fn compose(args: &[&str], env: &[(&str, String)]) -> std::process::Output {
    let mut command = Command::new("docker");
    command
        .args([
            "compose",
            "-f",
            "docker-compose.example.yml",
            "-p",
            "r32-proton",
        ])
        .args(args)
        .current_dir(repo())
        .env(
            "PROTON_MCP_BEARER_TOKEN",
            "example-secret-token-value-123456",
        )
        .env("PROTON_BRIDGE_USERNAME", "bob@example.com")
        .env("PROTON_BRIDGE_PASSWORD", "example-bridge-password");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().expect("docker compose")
}

#[tokio::test]
async fn the_compose_example_starts_with_the_fake_bridge() {
    let certificate = test_certificate();
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = TlsAcceptor::from(Arc::clone(&certificate.server));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move { imap(tcp, tls).await });
        }
    });

    let dir = empty_dir("proton-compose");
    let cert = dir.join("cert.pem");
    std::fs::write(&cert, &certificate.pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let env = [
        ("PROTON_BRIDGE_CERT_FILE", cert.display().to_string()),
        ("PROTON_BRIDGE_IMAP_PORT", port.to_string()),
        ("PROTON_BRIDGE_SMTP_PORT", "1".to_string()),
    ];
    let down = || {
        let _ = compose(&["down", "-v", "--remove-orphans"], &env);
    };
    down();
    let started = compose(&["up", "-d", "--build", "proton-mcp"], &env);
    assert!(
        started.status.success(),
        "compose start:\n{}\n{}",
        String::from_utf8_lossy(&started.stdout),
        String::from_utf8_lossy(&started.stderr)
    );

    let mut health = None;
    for _ in 0..60 {
        if let Ok(answer) = reqwest_health().await {
            health = Some(answer);
            if health.as_ref().unwrap()["upstream_ok"] == true {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    down();
    let health = health.expect("healthz");
    assert_eq!(health["upstream_ok"], true, "{health}");
    assert_eq!(health["service"], "proton-mcp");
}

async fn reqwest_health() -> Result<Value, ()> {
    let mut stream = TcpStream::connect("127.0.0.1:8776").await.map_err(|_| ())?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8776\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|_| ())?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.map_err(|_| ())?;
    let body = answer.split("\r\n\r\n").nth(1).ok_or(())?;
    serde_json::from_str(body).map_err(|_| ())
}
