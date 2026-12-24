//! Send one stored mail through Proton Mail Bridge SMTP. This is the only call that reaches a person.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use mcp_core::approval::{SendOutcome, StoredMail};
use mcp_core::error::McpError;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::ProtonConfig;

/// The one place that sends. CI counts who calls this.
pub async fn send_stored_mail(
    config: &ProtonConfig,
    tls_config: Arc<ClientConfig>,
    mail: &StoredMail,
) -> SendOutcome {
    match send_inner(config, tls_config, mail).await {
        Ok(()) => SendOutcome::Sent,
        Err(SendFail::Nothing) => SendOutcome::NothingSent,
        Err(SendFail::Uncertain) => SendOutcome::NotCertain,
    }
}

enum SendFail {
    Nothing,
    Uncertain,
}

async fn send_inner(
    config: &ProtonConfig,
    tls_config: Arc<ClientConfig>,
    mail: &StoredMail,
) -> Result<(), SendFail> {
    let timeout = config.timeout;
    let addr = config.smtp_addr();
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| SendFail::Nothing)?
        .map_err(|_| SendFail::Nothing)?;
    let mut plain = BufReader::new(tcp);

    let greeting = read_reply(&mut plain, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;
    if !greeting.starts_with("220") {
        return Err(SendFail::Nothing);
    }
    write_all(&mut plain, timeout, b"EHLO proton-mcp.example.com\r\n")
        .await
        .map_err(|_| SendFail::Nothing)?;
    read_reply(&mut plain, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;
    write_all(&mut plain, timeout, b"STARTTLS\r\n")
        .await
        .map_err(|_| SendFail::Nothing)?;
    let ready = read_reply(&mut plain, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;
    if !ready.starts_with("220") {
        return Err(SendFail::Nothing);
    }
    if !plain.buffer().is_empty() {
        return Err(SendFail::Nothing);
    }

    let server_name = config.tls_server_name().map_err(|_| SendFail::Nothing)?;
    let connector = TlsConnector::from(tls_config);
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, plain.into_inner()))
        .await
        .map_err(|_| SendFail::Nothing)?
        .map_err(|_| SendFail::Nothing)?;
    let mut stream = BufReader::new(tls);

    write_all(&mut stream, timeout, b"EHLO proton-mcp.example.com\r\n")
        .await
        .map_err(|_| SendFail::Nothing)?;
    read_reply(&mut stream, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;

    let mut secret = Vec::new();
    secret.push(0);
    secret.extend(config.username.as_bytes());
    secret.push(0);
    secret.extend(config.password.as_bytes());
    let auth = format!(
        "AUTH PLAIN {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(secret)
    );
    write_all(&mut stream, timeout, auth.as_bytes())
        .await
        .map_err(|_| SendFail::Nothing)?;
    let auth_reply = read_reply(&mut stream, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;
    if !auth_reply.starts_with("235") {
        return Err(SendFail::Nothing);
    }

    let from = format!("MAIL FROM:<{}>\r\n", mail.from_address);
    write_all(&mut stream, timeout, from.as_bytes())
        .await
        .map_err(|_| SendFail::Nothing)?;
    let from_reply = read_reply(&mut stream, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;
    if !from_reply.starts_with("250") {
        return Err(SendFail::Nothing);
    }

    for person in mail.to.iter().chain(mail.cc.iter()).chain(mail.bcc.iter()) {
        let rcpt = format!("RCPT TO:<{}>\r\n", person.address);
        write_all(&mut stream, timeout, rcpt.as_bytes())
            .await
            .map_err(|_| SendFail::Nothing)?;
        let rcpt_reply = read_reply(&mut stream, timeout)
            .await
            .map_err(|_| SendFail::Nothing)?;
        if !rcpt_reply.starts_with("250") {
            return Err(SendFail::Nothing);
        }
    }

    write_all(&mut stream, timeout, b"DATA\r\n")
        .await
        .map_err(|_| SendFail::Nothing)?;
    let data_ready = read_reply(&mut stream, timeout)
        .await
        .map_err(|_| SendFail::Nothing)?;
    if !data_ready.starts_with("354") {
        return Err(SendFail::Nothing);
    }

    // From here a lost connection is not certain.
    let mut payload = Vec::new();
    for line in mail.rfc5322.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b".") {
            payload.push(b'.');
        }
        payload.extend(line);
        payload.extend(b"\r\n");
    }
    payload.extend(b".\r\n");
    write_all(&mut stream, timeout, &payload)
        .await
        .map_err(|_| SendFail::Uncertain)?;
    let done = read_reply(&mut stream, timeout)
        .await
        .map_err(|_| SendFail::Uncertain)?;
    if done.starts_with("250") {
        let _ = write_all(&mut stream, timeout, b"QUIT\r\n").await;
        Ok(())
    } else if done.starts_with('4') || done.starts_with('5') {
        Err(SendFail::Nothing)
    } else {
        Err(SendFail::Uncertain)
    }
}

async fn write_all<S>(
    stream: &mut BufReader<S>,
    timeout: Duration,
    bytes: &[u8],
) -> Result<(), McpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        stream.get_mut().write_all(bytes).await?;
        stream.get_mut().flush().await
    })
    .await
    .map_err(|_| McpError::NotSent("SMTP write timed out".to_string()))?
    .map_err(|e| McpError::NotSent(format!("SMTP write failed: {e}")))
}

async fn read_reply<S>(stream: &mut BufReader<S>, timeout: Duration) -> Result<String, McpError>
where
    S: AsyncRead + Unpin,
{
    let mut last = String::new();
    loop {
        last.clear();
        tokio::time::timeout(timeout, stream.read_line(&mut last))
            .await
            .map_err(|_| McpError::NotSent("SMTP read timed out".to_string()))?
            .map_err(|e| McpError::NotSent(format!("SMTP read failed: {e}")))?;
        if last.is_empty() {
            return Err(McpError::NotSent("SMTP closed".to_string()));
        }
        if last.len() >= 4 && last.as_bytes()[3] == b' ' {
            return Ok(last);
        }
        if last.len() < 4 {
            return Ok(last);
        }
    }
}
