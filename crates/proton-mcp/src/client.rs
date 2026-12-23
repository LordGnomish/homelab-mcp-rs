use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use rustls::ClientConfig;
use serde_json::{json, Value};

use crate::config::{build_tls_client_config, ProtonConfig};
use crate::imap::{
    DraftResult, FlagsResult, FullMessage, ImapSession, ListedMessages, MailboxInfo,
    MoveManyResult, MoveResult, SearchCriteria,
};
use crate::validate::build_rfc5322_draft;

#[derive(Debug, Clone, Copy)]
pub struct DraftRequest<'a> {
    pub from: &'a str,
    pub to: &'a [String],
    pub cc: &'a [String],
    pub subject: &'a str,
    pub body: &'a str,
    pub in_reply_to: Option<&'a str>,
    pub drafts_mailbox: &'a str,
}

#[derive(Clone)]
pub struct ProtonClient {
    config: ProtonConfig,
    tls_config: Arc<ClientConfig>,
    audit: AuditLogger,
}

impl ProtonClient {
    pub fn from_env() -> Result<Self, McpError> {
        let config = ProtonConfig::from_env()?;
        Self::from_config(config, AuditLogger::new("proton-mcp"))
    }

    pub fn from_config(config: ProtonConfig, audit: AuditLogger) -> Result<Self, McpError> {
        let tls_config = build_tls_client_config(config.cert_path.as_deref(), config.cert_sha256)?;
        Ok(Self {
            config,
            tls_config,
            audit,
        })
    }

    pub fn default_from(&self) -> Option<&str> {
        self.config.default_from.as_deref()
    }

    pub fn drafts_mailbox(&self) -> &str {
        &self.config.drafts_mailbox
    }

    async fn connect(&self) -> Result<ImapSession, McpError> {
        ImapSession::connect_and_login(&self.config, Arc::clone(&self.tls_config)).await
    }

    pub async fn list_mailboxes(&self) -> Result<Vec<MailboxInfo>, McpError> {
        let mut session = self.connect().await?;
        let res = session.list_mailboxes().await;
        session.logout().await;
        res
    }

    pub async fn list_messages(
        &self,
        mailbox: &str,
        limit: usize,
        unseen_only: bool,
        offset: usize,
    ) -> Result<ListedMessages, McpError> {
        let mut session = self.connect().await?;
        let res = session
            .list_messages(mailbox, limit, unseen_only, offset)
            .await;
        session.logout().await;
        res
    }

    pub async fn search_messages(
        &self,
        mailbox: &str,
        criteria: &SearchCriteria,
        limit: usize,
    ) -> Result<ListedMessages, McpError> {
        let mut session = self.connect().await?;
        let res = session.search_messages(mailbox, criteria, limit).await;
        session.logout().await;
        res
    }

    pub async fn get_message(&self, mailbox: &str, uid: u32) -> Result<FullMessage, McpError> {
        let mut session = self.connect().await?;
        let res = session
            .get_message(mailbox, uid, self.config.max_body_bytes)
            .await;
        session.logout().await;
        res
    }

    pub async fn create_draft(&self, req: DraftRequest<'_>) -> Result<DraftResult, McpError> {
        let DraftRequest {
            from,
            to,
            cc,
            subject,
            body,
            in_reply_to,
            drafts_mailbox,
        } = req;
        if self.config.read_only {
            return Err(McpError::Forbidden(
                "Write tools are disabled while the server is read-only".to_string(),
            ));
        }

        let rfc5322 = build_rfc5322_draft(from, to, cc, subject, body, in_reply_to)?;
        let audit_details = json!({
            "object": drafts_mailbox,
            "old": Value::Null,
            "new": {
                "mailbox": drafts_mailbox,
                "from": from,
                "to": to,
                "cc": cc,
                "subject_len": subject.len(),
                "body_bytes": body.len(),
                "has_in_reply_to": in_reply_to.is_some(),
            },
            "mailbox": drafts_mailbox,
            "from": from,
            "to": to,
            "cc": cc,
            "subject_len": subject.len(),
            "body_bytes": body.len(),
            "has_in_reply_to": in_reply_to.is_some(),
        });
        let ticket = self.audit.intent(
            "proton_create_draft",
            drafts_mailbox,
            "append_draft",
            &audit_details,
        )?;

        let mut session = match self.connect().await {
            Ok(s) => s,
            Err(e) => {
                self.audit.result(
                    &ticket,
                    "error",
                    &json!({ "request": audit_details, "error": e.to_string() }),
                );
                return Err(e);
            }
        };

        let res = session.append_draft(drafts_mailbox, &rfc5322).await;
        session.logout().await;

        match &res {
            Ok(r) => self.audit.result(
                &ticket,
                "success",
                &json!({
                    "request": audit_details,
                    "uid": r.uid,
                    "uid_validity": r.uid_validity,
                }),
            ),
            Err(e) => self.audit.result(
                &ticket,
                "error",
                &json!({ "request": audit_details, "error": e.to_string() }),
            ),
        }

        res
    }

    pub async fn move_message(
        &self,
        source_mailbox: &str,
        uid: u32,
        uid_validity: u32,
        destination_mailbox: &str,
    ) -> Result<MoveResult, McpError> {
        if self.config.read_only {
            return Err(McpError::Forbidden(
                "Write tools are disabled while the server is read-only".to_string(),
            ));
        }

        let target = format!("{source_mailbox}:{uid}");
        let audit_details = json!({
            "object": target,
            "old": { "mailbox": source_mailbox, "uid": uid },
            "new": { "mailbox": destination_mailbox, "uid": uid },
            "source_mailbox": source_mailbox,
            "destination_mailbox": destination_mailbox,
            "uid": uid,
            "uid_validity": uid_validity,
        });
        let ticket =
            self.audit
                .intent("proton_move_message", &target, "uid_move", &audit_details)?;

        let mut session = match self.connect().await {
            Ok(s) => s,
            Err(e) => {
                self.audit.result(
                    &ticket,
                    "error",
                    &json!({ "request": audit_details, "error": e.to_string() }),
                );
                return Err(e);
            }
        };

        let res = session
            .move_message(source_mailbox, uid, uid_validity, destination_mailbox)
            .await;
        session.logout().await;

        match &res {
            Ok(r) if r.moved => self.audit.result(&ticket, "success", &audit_details),
            Ok(r) => self.audit.result(
                &ticket,
                "error",
                &json!({
                    "request": audit_details,
                    "error": r.error.as_deref().unwrap_or("the message is still in the source mailbox"),
                }),
            ),
            Err(e) => self.audit.result(
                &ticket,
                "error",
                &json!({ "request": audit_details, "error": e.to_string() }),
            ),
        }

        res
    }

    pub async fn move_messages(
        &self,
        source_mailbox: &str,
        uids: &[u32],
        uid_validity: u32,
        destination_mailbox: &str,
    ) -> Result<MoveManyResult, McpError> {
        if self.config.read_only {
            return Err(McpError::Forbidden(
                "Write tools are disabled while the server is read-only".to_string(),
            ));
        }

        let target = format!("{source_mailbox}:{}uids", uids.len());
        let audit_details = json!({
            "object": target,
            "old": { "mailbox": source_mailbox, "uids": uids },
            "new": { "mailbox": destination_mailbox, "uids": uids },
            "source_mailbox": source_mailbox,
            "destination_mailbox": destination_mailbox,
            "count": uids.len(),
            "uids": uids,
            "uid_validity": uid_validity,
        });
        let ticket = self.audit.intent(
            "proton_move_messages",
            &target,
            "uid_move_batch",
            &audit_details,
        )?;

        let mut session = match self.connect().await {
            Ok(s) => s,
            Err(e) => {
                self.audit.result(
                    &ticket,
                    "error",
                    &json!({ "request": audit_details, "error": e.to_string() }),
                );
                return Err(e);
            }
        };

        let res = session
            .move_messages(source_mailbox, uids, uid_validity, destination_mailbox)
            .await;
        session.logout().await;

        match &res {
            Ok(r) if r.moved => self.audit.result(
                &ticket,
                "success",
                &json!({
                    "source_mailbox": source_mailbox,
                    "destination_mailbox": destination_mailbox,
                    "uid_validity": uid_validity,
                    "count": r.moved_count,
                    "moved_uids": r.moved_uids,
                    "unmoved_uids": r.unmoved_uids,
                }),
            ),
            Ok(r) => self.audit.result(
                &ticket,
                "error",
                &json!({
                    "source_mailbox": source_mailbox,
                    "destination_mailbox": destination_mailbox,
                    "uid_validity": uid_validity,
                    "count": r.moved_count,
                    "moved_uids": r.moved_uids,
                    "unmoved_uids": r.unmoved_uids,
                    "unknown_uids": r.unknown_uids,
                    "error": r.error,
                }),
            ),
            Err(e) => self.audit.result(
                &ticket,
                "error",
                &json!({ "request": audit_details, "error": e.to_string() }),
            ),
        }

        res
    }

    pub async fn set_flags(
        &self,
        mailbox: &str,
        uid: u32,
        uid_validity: u32,
        seen: Option<bool>,
        flagged: Option<bool>,
    ) -> Result<FlagsResult, McpError> {
        if self.config.read_only {
            return Err(McpError::Forbidden(
                "Write tools are disabled while the server is read-only".to_string(),
            ));
        }

        let target = format!("{mailbox}:{uid}");
        let audit_details = json!({
            "object": target,
            "old": Value::Null,
            "new": { "seen": seen, "flagged": flagged },
            "mailbox": mailbox,
            "uid": uid,
            "uid_validity": uid_validity,
            "seen": seen,
            "flagged": flagged,
        });
        let ticket = self
            .audit
            .intent("proton_set_flags", &target, "uid_store", &audit_details)?;

        let mut session = match self.connect().await {
            Ok(s) => s,
            Err(e) => {
                self.audit.result(
                    &ticket,
                    "error",
                    &json!({ "request": audit_details, "error": e.to_string() }),
                );
                return Err(e);
            }
        };

        let res = session
            .set_flags(mailbox, uid, uid_validity, seen, flagged)
            .await;
        session.logout().await;

        match &res {
            Ok(r) => self.audit.result(
                &ticket,
                "success",
                &json!({
                    "object": target,
                    "old": Value::Null,
                    "new": { "seen": r.seen, "flagged": r.flagged },
                    "request": audit_details,
                    "resulting_seen": r.seen,
                    "resulting_flagged": r.flagged,
                }),
            ),
            Err(e) => self.audit.result(
                &ticket,
                "error",
                &json!({ "request": audit_details, "error": e.to_string() }),
            ),
        }

        res
    }
}

#[async_trait]
impl HealthProbe for ProtonClient {
    async fn check(&self) -> (bool, bool) {
        match self.connect().await {
            Ok(mut session) => {
                let ok = session.noop().await.is_ok();
                session.logout().await;
                (ok, ok)
            }
            Err(_) => (false, false),
        }
    }
}

/// Convert a serializable result into a JSON `Value` for MCP tool responses.
pub fn to_json_value<T: serde::Serialize>(val: T) -> Result<Value, McpError> {
    serde_json::to_value(val).map_err(|e| McpError::Internal(format!("Serialization error: {e}")))
}
