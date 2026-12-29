//! A mail that reaches a person waits here until the owner says yes on a page of its own.

mod access;
mod page;
mod queue;
mod settings;
#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Form, Path, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_DISPOSITION, HOST, ORIGIN};
use axum::http::StatusCode;
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::{interval, timeout};

use crate::audit::{outcome, AuditLogger};
use crate::error::McpError;
use crate::security::host_name;
use access::{is_for, Access, Refused};
use queue::{now, Entry, Queue};

pub use queue::{Approved, Attachment, Mail, Person};
pub use settings::ApprovalSettings;

/// Cloudflare Access puts the login of the owner here.
const ACCESS_LOGIN: &str = "cf-access-jwt-assertion";

/// The server that sends.
#[async_trait]
pub trait Outbound: Send + Sync {
    /// Why nothing can be sent right now.
    async fn missing(&self) -> Option<String>;
    /// Sends exactly this mail. A final error means that it is certain that nothing went out.
    async fn send(&self, mail: Approved) -> Result<(), McpError>;
}

pub struct ApprovalHub {
    settings: ApprovalSettings,
    access: Access,
    queue: Mutex<Queue>,
    outbound: Arc<dyn Outbound>,
    audit: AuditLogger,
}

impl ApprovalHub {
    pub fn open(
        settings: ApprovalSettings,
        outbound: Arc<dyn Outbound>,
        audit: AuditLogger,
    ) -> Result<Arc<Self>, McpError> {
        let queue = Mutex::new(Queue::open(&settings.dir, audit.clone(), now())?);
        let access = Access::new(settings.clone());
        let hub = Arc::new(Self {
            settings,
            access,
            queue,
            outbound,
            audit,
        });
        let timer = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut minute = interval(Duration::from_secs(60));
            loop {
                minute.tick().await;
                timer.queue(|queue, now| queue.tidy(now)).await;
            }
        });
        Ok(hub)
    }

    /// Stores the mail for the owner. `tool` is the name for the log. Nothing is sent.
    pub async fn request(
        self: &Arc<Self>,
        tool: &'static str,
        mail: Mail,
    ) -> Result<Value, McpError> {
        let id = self
            .queue(move |queue, now| queue.add(tool, mail, now))
            .await?;
        Ok(json!({
            "id": id,
            "status": "waiting_for_owner",
            "approval_url": format!("https://{}/approve/{id}", self.settings.host),
            "valid_minutes": queue::MINUTES,
        }))
    }

    /// What became of the mail. The answer has the id and one of four words, without the text.
    pub async fn became(self: &Arc<Self>, id: String) -> Result<Value, McpError> {
        let Some(entry) = self.entry(id.clone()).await else {
            return Err(McpError::NotFound(
                "there is no mail with this id".to_string(),
            ));
        };
        let status = match entry.state {
            queue::State::Waiting | queue::State::Confirm => "waiting",
            queue::State::Sent => "sent",
            queue::State::Rejected | queue::State::Expired => "not sent",
            queue::State::Sending | queue::State::NotCertain => "not certain",
        };
        Ok(json!({ "id": id, "status": status }))
    }

    /// On a thread of its own, because a slow disk must not stop the other calls. It runs to its end, also if the
    /// browser has left.
    async fn queue<T: Send + 'static>(
        self: &Arc<Self>,
        act: impl FnOnce(&mut Queue, u64) -> T + Send + 'static,
    ) -> T {
        let hub = Arc::clone(self);
        let done = tokio::task::spawn_blocking(move || {
            let mut queue = hub.queue.lock().unwrap_or_else(PoisonError::into_inner);
            act(&mut queue, now())
        });
        done.await.expect("the queue does not panic")
    }

    async fn entry(self: &Arc<Self>, id: String) -> Option<Entry> {
        self.queue(move |queue, now| queue.get(&id, now)).await
    }

    /// What a button does. An error is for nobody, because the page says what became of the mail.
    async fn carry_out(
        self: Arc<Self>,
        id: String,
        button: String,
        value: String,
    ) -> Result<(), McpError> {
        match button.as_str() {
            "send" => {
                self.queue(move |queue, now| queue.first_yes(&id, &value, now))
                    .await
            }
            "reject" => {
                self.queue(move |queue, now| queue.no(&id, &value, now))
                    .await
            }
            "confirm" if self.outbound.missing().await.is_none() => self.last_yes(id, value).await,
            // What is missing stands on the page.
            _ => Ok(()),
        }
    }

    /// The press counts as soon as it is stored. Then the mail goes out once, whatever the browser does.
    async fn last_yes(self: Arc<Self>, id: String, value: String) -> Result<(), McpError> {
        let name = id.clone();
        let mail = self
            .queue(move |queue, now| queue.claim(&name, &value, now))
            .await?;
        tokio::spawn(async move {
            let res = self.send(&id, mail).await;
            self.queue(move |queue, now| queue.finish(&id, res, now))
                .await;
        });
        Ok(())
    }

    async fn send(&self, id: &str, mail: Approved) -> Result<(), McpError> {
        let intent = self.audit.intent("approval", id, "send", json!({}));
        let ticket = timeout(Duration::from_secs(30), intent).await;
        let slow = |_| {
            Err(McpError::NotSent(
                "the audit log does not answer".to_string(),
            ))
        };
        let ticket = ticket.unwrap_or_else(slow)?;
        let res = self.outbound.send(mail).await;
        // Without the reason, because it can name a receiver. The page shows it.
        ticket.result(outcome(&res), Value::Null).await;
        res
    }
}

/// Adds the page to the routes of a server. From then on `/mcp` refuses a login of the page.
pub fn with_page(app: Router, hub: Arc<ApprovalHub>) -> Router {
    let page = Router::new()
        .route("/approve/{id}", get(show))
        .route("/approve/{id}/", get(show))
        // After a new login the browser comes back to the address of a button, without the press.
        .route("/approve/{id}/{button}", get(show).post(on_press))
        .route("/approve/{id}/files/{number}", get(file))
        .layer(from_fn_with_state(Arc::clone(&hub), only_the_owner))
        .with_state(Arc::clone(&hub));
    app.layer(from_fn_with_state(hub, not_with_a_login_of_the_page))
        .merge(page)
}

async fn not_with_a_login_of_the_page(
    State(hub): State<Arc<ApprovalHub>>,
    req: Request,
    next: Next,
) -> Response {
    let login = req
        .headers()
        .get(ACCESS_LOGIN)
        .and_then(|value| value.to_str().ok());
    if login.is_some_and(|token| is_for(token, &hub.settings.audience)) {
        return (
            StatusCode::FORBIDDEN,
            "The page needs an Access application of its own.",
        )
            .into_response();
    }
    next.run(req).await
}

/// Stands before every route of the page. Only the owner with a login of their own gets through, also for a press.
async fn only_the_owner(State(hub): State<Arc<ApprovalHub>>, req: Request, next: Next) -> Response {
    let (headers, host) = (req.headers(), &hub.settings.host);
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    // The log gets the reason, because it can also be a wrong setting.
    let refuse = |status, sentence, why: &str| {
        tracing::warn!(why, "the approval page has refused a request");
        page::say(status, sentence)
    };
    if text(HOST.as_str()).and_then(host_name).as_ref() != Some(host) {
        let sentence = "The page has its own host name.";
        return refuse(StatusCode::MISDIRECTED_REQUEST, sentence, sentence);
    }
    let own = format!("https://{host}");
    if headers
        .get(ORIGIN)
        .is_some_and(|origin| origin != own.as_str())
    {
        let sentence = "This press came from another page.";
        return refuse(StatusCode::FORBIDDEN, sentence, sentence);
    }
    let login = match text(ACCESS_LOGIN) {
        Some(token) if !headers.contains_key(AUTHORIZATION) => hub.access.check(token).await,
        _ => Err(Refused::Stranger("no login, or an Authorization header")),
    };
    match login {
        // The time limit of the server is longer, and its answer is empty.
        Ok(()) => timeout(Duration::from_secs(20), next.run(req))
            .await
            .unwrap_or_else(|_| {
                let sentence =
                    "The server is too slow. Open the link again to see what became of the mail.";
                page::say(StatusCode::SERVICE_UNAVAILABLE, sentence)
            }),
        Err(Refused::Stranger(why)) => {
            let sentence = "Only the owner can open this page.";
            refuse(StatusCode::FORBIDDEN, sentence, why)
        }
        Err(Refused::NoKeys) => {
            let sentence = "Your login cannot be checked right now. Try again in a minute.";
            page::say(StatusCode::SERVICE_UNAVAILABLE, sentence)
        }
    }
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

async fn show(State(hub): State<Arc<ApprovalHub>>, Path(Id { id }): Path<Id>) -> Response {
    let Some(entry) = hub.entry(id).await else {
        return page::say(StatusCode::NOT_FOUND, "There is no mail behind this link.");
    };
    let missing = if entry.open() {
        hub.outbound.missing().await
    } else {
        None
    };
    page::show(&entry, missing, now())
}

/// An attachment as it goes out, as long as the owner can decide.
async fn file(
    State(hub): State<Arc<ApprovalHub>>,
    Path((id, number)): Path<(String, usize)>,
) -> Response {
    let mail = hub
        .entry(id)
        .await
        .filter(Entry::open)
        .and_then(|entry| entry.mail);
    let file = mail.and_then(|mail| STANDARD.decode(&mail.attachments.get(number)?.content).ok());
    match file {
        Some(bytes) => ([(CONTENT_DISPOSITION, "attachment")], bytes).into_response(),
        None => page::say(
            StatusCode::NOT_FOUND,
            "This file does not wait for you any more.",
        ),
    }
}

#[derive(Deserialize)]
struct OneTime {
    csrf: String,
}

async fn on_press(
    State(hub): State<Arc<ApprovalHub>>,
    Path((id, button)): Path<(String, String)>,
    Form(OneTime { csrf }): Form<OneTime>,
) -> Redirect {
    let page = Redirect::to(&format!("/approve/{id}"));
    // In a task of its own: the press goes on if the browser leaves.
    let _ = tokio::spawn(hub.carry_out(id, button, csrf)).await;
    // Whatever happened, the page says what became of the mail. So a second press and a reload say the same.
    page
}
