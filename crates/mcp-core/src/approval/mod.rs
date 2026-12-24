//! Queue and page for a message that reaches a person only after the owner says yes.

mod access;
mod page;
mod queue;
mod settings;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::json;
use tokio::sync::Mutex;

use crate::audit::AuditLogger;
use crate::error::McpError;
use crate::security::host_allowed;

pub use access::{has_audience, jwk_set, sign_test_token, AccessError, AccessVerifier};
pub use page::show_hidden;
pub use queue::{
    AttachmentMeta, PendingSend, Queue, Receiver, StoredMail, MAX_WAITING, PENDING_TTL_SECS,
    STATUS_NOTHING, STATUS_SENT, STATUS_UNCERTAIN,
};
pub use settings::ApprovalSettings;

/// What became of a send. `NothingSent` only if that is certain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Sent,
    NothingSent,
    NotCertain,
}

/// The one call that reaches a person. Tests replace it. Nothing else does.
#[async_trait]
pub trait Outbound: Send + Sync {
    /// Empty if a send can start. Otherwise the page says why, and the mail keeps waiting.
    fn missing(&self) -> Option<String>;
    /// Send exactly the stored bytes, once.
    async fn send_stored_mail(&self, mail: &StoredMail) -> SendOutcome;
}

/// Shared state of the queue, the page and the login check.
pub struct ApprovalHub {
    pub settings: ApprovalSettings,
    queue: Mutex<Queue>,
    access: AccessVerifier,
    outbound: Arc<dyn Outbound>,
    audit: AuditLogger,
    allowed_hosts: Vec<String>,
}

impl ApprovalHub {
    pub fn open(
        settings: ApprovalSettings,
        outbound: Arc<dyn Outbound>,
        audit: AuditLogger,
        mut allowed_hosts: Vec<String>,
    ) -> Result<Arc<Self>, McpError> {
        let queue = Queue::open(&settings.store_dir)?;
        allowed_hosts.push(settings.host.clone());
        allowed_hosts.push(format!("{}:*", settings.host));
        let hub = Arc::new(Self {
            access: AccessVerifier::new(settings.clone()),
            settings,
            queue: Mutex::new(queue),
            outbound,
            audit,
            allowed_hosts,
        });
        let tidy = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let _ = tidy.queue.lock().await.tidy_now();
            }
        });
        Ok(hub)
    }

    /// Checked before anything goes upstream.
    pub async fn room_for_send(&self) -> Result<(), McpError> {
        self.queue.lock().await.room_for_send()
    }

    /// Store a mail. Nothing is sent.
    pub async fn enqueue(&self, mail: StoredMail) -> Result<PendingSend, McpError> {
        self.room_for_send().await?;
        let item = self.queue.lock().await.create(mail)?;
        self.audit.record(
            &item.id,
            "approval",
            &item.id,
            "request",
            "waiting",
            &json!({ "id": item.id }),
        );
        Ok(item)
    }

    pub fn page_url(&self, id: &str) -> String {
        format!("{}/approve/{id}", self.settings.base_url)
    }

    pub fn approval_host(&self) -> &str {
        &self.settings.host
    }

    pub fn audience(&self) -> &str {
        &self.settings.audience
    }
}

#[derive(Clone)]
struct PageState {
    hub: Arc<ApprovalHub>,
}

/// Routes of the approval page. They answer only on the page host.
pub fn approval_router(hub: Arc<ApprovalHub>) -> Router {
    Router::new()
        .route("/approve/{id}", get(show_page))
        .route("/approve/{id}/send", post(press_send))
        .route("/approve/{id}/confirm", post(press_confirm))
        .route("/approve/{id}/reject", post(press_reject))
        .with_state(PageState { hub })
}

async fn show_page(
    State(state): State<PageState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard(&state.hub, &headers).await {
        return resp;
    }
    if !valid_id(&id) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    match state.hub.queue.lock().await.get(&id) {
        Ok(item) => html_page(&item),
        Err(_) => (StatusCode::NOT_FOUND, "unknown approval request").into_response(),
    }
}

async fn press_send(
    State(state): State<PageState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    press(state, id, headers, body, "send").await
}

async fn press_confirm(
    State(state): State<PageState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    press(state, id, headers, body, "confirm").await
}

async fn press_reject(
    State(state): State<PageState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    press(state, id, headers, body, "reject").await
}

async fn press(
    state: PageState,
    id: String,
    headers: HeaderMap,
    body: String,
    action: &str,
) -> Response {
    if let Err(resp) = guard(&state.hub, &headers).await {
        return resp;
    }
    if !valid_id(&id) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let token = form_value(&body, "csrf").unwrap_or_default();
    if token.is_empty() {
        state.hub.audit.record(
            &id,
            "approval",
            &id,
            "decision",
            "error",
            &json!({ "id": id, "reason": "missing one-time value" }),
        );
        return Redirect::to(&format!("/approve/{id}")).into_response();
    }
    match action {
        "send" => {
            let result = state.hub.queue.lock().await.begin_confirm(&id, &token);
            if result.is_err() {
                state.hub.audit.record(
                    &id,
                    "approval",
                    &id,
                    "decision",
                    "error",
                    &json!({ "id": id }),
                );
            }
        }
        "reject" => {
            let result = state.hub.queue.lock().await.reject(&id, &token);
            if result.is_ok() {
                state.hub.audit.record(
                    &id,
                    "approval",
                    &id,
                    "decision",
                    "rejected",
                    &json!({ "id": id }),
                );
            }
        }
        "confirm" => {
            confirm_send(Arc::clone(&state.hub), &id, &token).await;
        }
        _ => {}
    }
    Redirect::to(&format!("/approve/{id}")).into_response()
}

async fn confirm_send(hub: Arc<ApprovalHub>, id: &str, token: &str) {
    {
        let queue = hub.queue.lock().await;
        if queue.check_confirm(id, token).is_err() {
            return;
        }
    }
    if let Some(problem) = hub.outbound.missing() {
        let _ = hub.queue.lock().await.set_problem(id, &problem);
        hub.audit.record(
            id,
            "approval",
            id,
            "decision",
            "not sent yet",
            &json!({ "id": id }),
        );
        return;
    }
    let claimed = {
        let queue = hub.queue.lock().await;
        queue.claim(id, token)
    };
    let Ok(item) = claimed else {
        return;
    };
    hub.audit.record(
        id,
        "approval",
        id,
        "decision",
        "approved",
        &json!({ "id": id }),
    );
    let id = id.to_string();
    tokio::spawn(async move {
        run_send(hub, id, item.mail).await;
    });
}

async fn run_send(hub: Arc<ApprovalHub>, id: String, mail: Option<StoredMail>) {
    let outcome = match &mail {
        Some(mail) => {
            match tokio::time::timeout(Duration::from_secs(45), hub.outbound.send_stored_mail(mail))
                .await
            {
                Ok(SendOutcome::Sent) => STATUS_SENT,
                Ok(SendOutcome::NothingSent) => STATUS_NOTHING,
                Ok(SendOutcome::NotCertain) | Err(_) => STATUS_UNCERTAIN,
            }
        }
        None => STATUS_NOTHING,
    };
    hub.audit.record(
        &id,
        "approval",
        &id,
        "result",
        outcome,
        &json!({ "id": id }),
    );
    let _ = hub.queue.lock().await.finish(&id, outcome);
}

async fn guard(hub: &ApprovalHub, headers: &HeaderMap) -> Result<(), Response> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !host_allowed(host, &hub.allowed_hosts) || host_name(host) != hub.settings.host {
        return Err((
            StatusCode::MISDIRECTED_REQUEST,
            "the approval page answers only on its own host name",
        )
            .into_response());
    }
    if headers.get(header::AUTHORIZATION).is_some() {
        return Err((StatusCode::FORBIDDEN, "only the owner can open this page").into_response());
    }
    let token = headers
        .get("cf-access-jwt-assertion")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    if token.is_empty() {
        return Err((StatusCode::FORBIDDEN, "only the owner can open this page").into_response());
    }
    match hub.access.verify(token).await {
        Ok(_) => Ok(()),
        Err(AccessError::NoKeys) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Your login cannot be checked right now. Try again in a minute.",
        )
            .into_response()),
        Err(AccessError::Refused) => {
            Err((StatusCode::FORBIDDEN, "only the owner can open this page").into_response())
        }
    }
}

fn html_page(item: &PendingSend) -> Response {
    let html = page::render_page(item);
    let mut resp = Response::new(Body::from(html));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-transform"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if let Ok(csp) = HeaderValue::from_str(&page::approval_csp()) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit())
}

fn host_name(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    h.split(':')
        .next()
        .unwrap_or(&h)
        .trim_end_matches('.')
        .to_string()
}

fn form_value(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next()?;
        let v = parts.next().unwrap_or("");
        if k == key {
            return Some(urlencoding_decode(v));
        }
    }
    None
}

#[cfg(test)]
mod tests;

fn urlencoding_decode(raw: &str) -> String {
    let replaced = raw.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
