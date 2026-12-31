//! The one way to a person. It takes only a mail with the owner's yes.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mcp_core::approval::Approved;
use mcp_core::error::McpError;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::ProtonConfig;
use crate::validate::build_mail;

/// For everything before the final dot, and then for the answer to it. Bridge answers only after it has talked to
/// Proton about every receiver and every file, and it takes one mail after the other.
const LIMIT: Duration = Duration::from_secs(120);
const GREETING: Duration = Duration::from_secs(5);

/// Until the final dot it is certain that nothing went out. After it only Bridge knows, and for Bridge a lost answer of
/// Proton is an error too. So an error is certain only if it comes from before the one step of Bridge that sends.
pub(crate) async fn send(
    config: &ProtonConfig,
    tls: Arc<ClientConfig>,
    mail: Approved,
) -> Result<(), McpError> {
    let slow = |_| Err("Bridge did not answer in time".to_string());
    let ready = timeout(LIMIT, prepare(config, tls, &mail)).await;
    let mut bridge = ready.unwrap_or_else(slow).map_err(McpError::NotSent)?;
    match timeout(LIMIT, say(&mut bridge, ".\r\n")).await {
        Ok(Ok(answer)) if answer.starts_with("250") => Ok(()),
        Ok(Ok(answer)) if refused(&answer) => Err(McpError::NotSent(said(&answer))),
        Ok(Ok(answer)) => Err(McpError::Internal(said(&answer))),
        Ok(Err(e)) => Err(McpError::Internal(broken(e))),
        Err(_) => Err(McpError::Internal(
            "Bridge did not answer at the end".to_string(),
        )),
    }
}

/// Whether Bridge 3.27.3 has stopped before `SendDraft`, its one step that sends. The first eight texts are from
/// `internal/services/smtp/errormapper.go`, the others are its steps before that one in `smtp.go`, read on 30 December
/// 2026. `failed to check send hash` is not here, because it speaks of an earlier try of the same mail without an end.
fn refused(answer: &str) -> bool {
    const CERTAIN: &[&str] = &[
        "No email was sent",
        "The sender address is not valid for this account",
        "You cannot send from this address",
        "The sender or recipient address is not valid",
        "This message couldn't be sent because the email client sent a malformed message",
        "This message uses an unsupported message format",
        "Too many failed send attempts",
        "The account is not available in Bridge",
        "failed to read message",
        "failed to create parser",
        "failed to get mail settings",
        "failed to unlock user keys",
        "failed to unlock address keys",
        "failed to get first key",
        "failed to get sending key",
        "failed to get public key",
        "failed to parse message",
        "smtp: send message: smtp: message too large draft",
        "smtp: send message: smtp: invalid list of recipients draft",
        "smtp: send message: failed to create draft",
        "smtp: send message: failed to create attachments",
        "smtp: send message: smtp: get recipients",
        "smtp: send message: failed to create packages",
    ];
    // Bridge's own words come first. Behind them Proton can say anything.
    let why = answer.strip_prefix("554 5.0.0 Error: ").unwrap_or_default();
    CERTAIN.iter().any(|text| why.starts_with(text))
}

/// Connects and waits for the greeting. An error is the reason in words.
pub(crate) async fn connect(config: &ProtonConfig) -> Result<BufReader<TcpStream>, String> {
    let greeted = async {
        let mut plain = BufReader::new(TcpStream::connect(config.smtp_addr()).await?);
        let hello = say(&mut plain, "").await?;
        Ok::<_, io::Error>((plain, hello))
    };
    match timeout(GREETING, greeted).await {
        Ok(Ok((plain, hello))) if hello.starts_with("220") => Ok(plain),
        Ok(Ok((_, hello))) => Err(said(&hello)),
        Ok(Err(e)) => Err(format!("Bridge cannot be reached on its SMTP port: {e}")),
        Err(_) => Err("Bridge does not greet on its SMTP port. Its connection mode for SMTP has to be STARTTLS".to_string()),
    }
}

/// Everything before the final dot.
async fn prepare(
    config: &ProtonConfig,
    tls: Arc<ClientConfig>,
    mail: &Approved,
) -> Result<BufReader<TlsStream<TcpStream>>, String> {
    let mut plain = connect(config).await?;
    expect(&mut plain, "EHLO localhost\r\n", "250").await?;
    expect(&mut plain, "STARTTLS\r\n", "220").await?;
    let name = config.tls_server_name().map_err(|e| e.to_string())?;
    // Anything that came before the encryption stays behind here, because it can be from anybody.
    let secure = TlsConnector::from(tls)
        .connect(name, plain.into_inner())
        .await;
    let secure = secure.map_err(|e| format!("there is no secure connection to Bridge: {e}"))?;
    let mut bridge = BufReader::new(secure);
    expect(&mut bridge, "EHLO localhost\r\n", "250").await?;
    let login = STANDARD.encode(format!("\0{}\0{}", config.username, config.password));
    let login = expect(&mut bridge, &format!("AUTH PLAIN {login}\r\n"), "235").await;
    login.map_err(|why| format!("the login to Bridge did not work: {why}"))?;
    expect(
        &mut bridge,
        &format!("MAIL FROM:<{}>\r\n", mail.from.address),
        "250",
    )
    .await?;
    for person in mail.receivers() {
        expect(
            &mut bridge,
            &format!("RCPT TO:<{}>\r\n", person.address),
            "250",
        )
        .await?;
    }
    expect(&mut bridge, "DATA\r\n", "354").await?;
    write(&mut bridge, &build_mail(mail, None))
        .await
        .map_err(broken)?;
    Ok(bridge)
}

async fn expect<S>(bridge: &mut BufReader<S>, line: &str, code: &str) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let answer = say(bridge, line).await.map_err(broken)?;
    if !answer.starts_with(code) {
        return Err(said(&answer));
    }
    Ok(())
}

fn said(answer: &str) -> String {
    format!("Bridge said: {answer}")
}

fn broken(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::InvalidData => format!("Bridge gave an answer that is not SMTP: {e}"),
        _ => "the connection to Bridge broke off".to_string(),
    }
}

async fn write<S>(bridge: &mut BufReader<S>, text: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    bridge.get_mut().write_all(text.as_bytes()).await?;
    bridge.get_mut().flush().await
}

/// Writes one line and returns the last line of the answer. Every line has to be SMTP, with the same code. Otherwise the
/// answer says nothing for certain, also if its last line looks good.
async fn say<S>(bridge: &mut BufReader<S>, line: &str) -> io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write(bridge, line).await?;
    let mut first = None;
    loop {
        let mut answer = String::new();
        bridge.take(2_000).read_line(&mut answer).await?;
        if !answer.ends_with('\n') {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let text = answer.trim_end();
        match reply(&answer) {
            Some((code, last)) if *first.get_or_insert(code) == code => {
                if last {
                    return Ok(text.to_string());
                }
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, text)),
        }
    }
}

/// The code of one line of an answer, and whether it is the last line. `None` if the line is not as in section 4.2 of
/// RFC 5321. Letters outside of ASCII are fine, as in RFC 6531.
fn reply(line: &str) -> Option<([u8; 3], bool)> {
    let line = line.strip_suffix("\r\n")?;
    let (&code, rest) = line.as_bytes().split_first_chunk()?;
    let number = matches!(code, [b'2'..=b'5', b'0'..=b'5', b'0'..=b'9']);
    if !number || line.contains(|c: char| c.is_control() && c != '\t') {
        return None;
    }
    match rest.first() {
        None | Some(b' ') => Some((code, true)),
        Some(b'-') => Some((code, false)),
        Some(_) => None,
    }
}
