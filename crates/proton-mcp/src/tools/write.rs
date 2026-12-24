use std::sync::Arc;

use base64::Engine;
use mcp_core::approval::{AttachmentMeta, Receiver, StoredMail};
use mcp_core::args::{opt_bool, opt_str, opt_str_list, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use serde_json::json;
use serde_json::Value;

use crate::client::{to_json_value, DraftRequest, ProtonClient};
use crate::imap::MoveResult;
use crate::validate::{
    build_rfc5322_mail, validate_email_address, validate_email_list, validate_header_value,
    validate_mailbox, validate_message_id, validate_named_list, validate_uid, validate_uid_batch,
    validate_uid_validity, NamedAddress, MAX_MOVE_UIDS, MAX_SUBJECT_LEN,
};

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<ProtonClient>) {
    if client.hub().is_some() {
        register_request_send(reg, client);
    }

    // 5. proton_create_draft (audited safe write — NEVER sends emails!)
    register_tool(
        reg,
        client,
        "proton_create_draft",
        "Create a validated RFC 5322 draft message and APPEND it to the Drafts mailbox. Never sends emails automatically.",
        json!({
            "type": "object",
            "properties": {
                "to": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": 50,
                    "description": "Recipient email addresses"
                },
                "cc": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 50,
                    "description": "Optional CC email addresses"
                },
                "from": {
                    "type": "string",
                    "description": "Optional From email address (defaults to PROTON_BRIDGE_FROM_ADDRESS / username)"
                },
                "subject": {
                    "type": "string",
                    "description": "Email subject line (single line, no CR/LF)"
                },
                "body": {
                    "type": "string",
                    "description": "Plain-text email body"
                },
                "in_reply_to": {
                    "type": "string",
                    "description": "Optional RFC 5322 Message-ID (<id@domain>) when drafting a reply"
                },
                "drafts_mailbox": {
                    "type": "string",
                    "description": "Optional Drafts mailbox override (default: Drafts)"
                }
            },
            "required": ["to", "subject", "body"]
        }),
        ToolAnnotations::control(),
        |c, args| {
            Box::pin(async move {
                let raw_to = opt_str_list(&args, "to")?.unwrap_or_default();
                let to = validate_email_list("to", &raw_to, true)?;
                let raw_cc = opt_str_list(&args, "cc")?.unwrap_or_default();
                let cc = validate_email_list("cc", &raw_cc, false)?;

                let from = match opt_str(&args, "from")? {
                    Some(v) => validate_email_address("from", v)?,
                    None => c
                        .default_from()
                        .ok_or_else(|| {
                            McpError::Validation(
                                "'from' is required when PROTON_BRIDGE_FROM_ADDRESS is not configured"
                                    .to_string(),
                            )
                        })?
                        .to_string(),
                };

                let subject = validate_header_value("subject", req_str(&args, "subject")?, MAX_SUBJECT_LEN)?;
                let body = req_str(&args, "body")?;
                let in_reply_to = match opt_str(&args, "in_reply_to")? {
                    Some(v) => Some(validate_message_id("in_reply_to", v)?),
                    None => None,
                };
                let drafts_mailbox = match opt_str(&args, "drafts_mailbox")? {
                    Some(v) => validate_mailbox(v)?,
                    None => c.drafts_mailbox().to_string(),
                };

                let result = c
                    .create_draft(DraftRequest {
                        from: &from,
                        to: &to,
                        cc: &cc,
                        subject: &subject,
                        body,
                        in_reply_to: in_reply_to.as_deref(),
                        drafts_mailbox: &drafts_mailbox,
                    })
                    .await?;
                to_json_value(result)
            })
        },
    );

    // 6. proton_move_message (audited safe write — uses UID MOVE, never permanent EXPUNGE)
    register_tool(
        reg,
        client,
        "proton_move_message",
        "Move a message by UID from source_mailbox to an existing destination_mailbox (e.g. Archive, Trash, or a folder). Uses RFC 6851 UID MOVE and never performs permanent EXPUNGE.",
        json!({
            "type": "object",
            "properties": {
                "source_mailbox": {
                    "type": "string",
                    "description": "Current mailbox containing the message (default: INBOX)"
                },
                "uid": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "IMAP UID of the message to move"
                },
                "uid_validity": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "UIDVALIDITY returned with the message; the move is refused if the mailbox value differs"
                },
                "destination_mailbox": {
                    "type": "string",
                    "description": "Target existing mailbox name (e.g. Archive, Trash, Folders/Work)"
                }
            },
            "required": ["uid", "uid_validity", "destination_mailbox"]
        }),
        ToolAnnotations::control(),
        |c, args| {
            Box::pin(async move {
                let source = validate_mailbox(opt_str(&args, "source_mailbox")?.unwrap_or("INBOX"))?;
                let uid = validate_uid(req_i64(&args, "uid")?)?;
                let uid_validity = validate_uid_validity(req_i64(&args, "uid_validity")?)?;
                let dest = validate_mailbox(req_str(&args, "destination_mailbox")?)?;
                let result = c
                    .move_messages("proton_move_message", &source, &[uid], uid_validity, &dest)
                    .await?;
                to_json_value(MoveResult {
                    source_mailbox: result.source_mailbox,
                    destination_mailbox: result.destination_mailbox,
                    uid,
                    uid_validity,
                    moved: result.moved,
                    error: result.error,
                })
            })
        },
    );

    // 7. proton_move_messages (audited batch write — uses UID MOVE, never permanent EXPUNGE)
    register_tool(
        reg,
        client,
        "proton_move_messages",
        "Move up to 500 messages by UID from source_mailbox to an existing destination_mailbox. Requires uid_validity from the listing that produced the UIDs. If a part fails, unknown_uids names the messages whose outcome is not certain: list the source again after a minute before you repeat or report anything about them. Uses RFC 6851 UID MOVE and never performs permanent EXPUNGE.",
        json!({
            "type": "object",
            "properties": {
                "source_mailbox": {
                    "type": "string",
                    "description": "Current mailbox containing the messages (default: INBOX)"
                },
                "uids": {
                    "type": "array",
                    "items": { "type": "integer", "minimum": 1 },
                    "minItems": 1,
                    "maxItems": 500,
                    "description": "IMAP UIDs of the messages to move (1..500, duplicates ignored)"
                },
                "uid_validity": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "UIDVALIDITY returned with the listed messages; the move is refused if the mailbox value differs"
                },
                "destination_mailbox": {
                    "type": "string",
                    "description": "Target existing mailbox name (e.g. Archive, Trash, Folders/Work)"
                }
            },
            "required": ["uids", "uid_validity", "destination_mailbox"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let source = validate_mailbox(opt_str(&args, "source_mailbox")?.unwrap_or("INBOX"))?;
                let uids = validate_uid_batch(&req_uid_list(&args, "uids")?)?;
                let uid_validity = validate_uid_validity(req_i64(&args, "uid_validity")?)?;
                let dest = validate_mailbox(req_str(&args, "destination_mailbox")?)?;
                let result = c
                    .move_messages("proton_move_messages", &source, &uids, uid_validity, &dest)
                    .await?;
                to_json_value(result)
            })
        },
    );

    // 8. proton_set_flags (audited idempotent write)
    register_tool(
        reg,
        client,
        "proton_set_flags",
        "Update read (\\Seen) and/or starred (\\Flagged) flags on a message by mailbox and UID.",
        json!({
            "type": "object",
            "properties": {
                "mailbox": {
                    "type": "string",
                    "description": "Mailbox containing the message (default: INBOX)"
                },
                "uid": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "IMAP UID of the message"
                },
                "uid_validity": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "UIDVALIDITY returned with the message; the flag change is refused if the mailbox value differs"
                },
                "seen": {
                    "type": "boolean",
                    "description": "Set true to mark read (\\Seen), false to mark unread"
                },
                "flagged": {
                    "type": "boolean",
                    "description": "Set true to star (\\Flagged), false to unstar"
                }
            },
            "required": ["uid", "uid_validity"]
        }),
        ToolAnnotations::write_idempotent(),
        |c, args| {
            Box::pin(async move {
                let mailbox = validate_mailbox(opt_str(&args, "mailbox")?.unwrap_or("INBOX"))?;
                let uid = validate_uid(req_i64(&args, "uid")?)?;
                let uid_validity = validate_uid_validity(req_i64(&args, "uid_validity")?)?;
                let seen = opt_bool(&args, "seen")?;
                let flagged = opt_bool(&args, "flagged")?;
                if seen.is_none() && flagged.is_none() {
                    return Err(McpError::Validation(
                        "At least one of 'seen' or 'flagged' must be provided".to_string(),
                    ));
                }
                let result = c
                    .set_flags(&mailbox, uid, uid_validity, seen, flagged)
                    .await?;
                to_json_value(result)
            })
        },
    );
}

fn register_request_send(reg: &mut ToolRegistry, client: &Arc<ProtonClient>) {
    register_tool(
        reg,
        client,
        "proton_request_send",
        "Store a mail and return the address of the owner's approval page. Nothing is sent. The owner opens the page, sees who gets what, and presses send. A field that says the owner agreed is not an approval.",
        json!({
            "type": "object",
            "properties": {
                "to": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 50,
                    "description": "Receivers, each an address or {name, address}"
                },
                "cc": { "type": "array", "maxItems": 50 },
                "bcc": { "type": "array", "maxItems": 50 },
                "from": { "type": "string" },
                "from_name": { "type": "string" },
                "subject": { "type": "string" },
                "body": { "type": "string" },
                "attachments": {
                    "type": "array",
                    "maxItems": 5,
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": { "type": "string" },
                            "content_base64": { "type": "string" }
                        },
                        "required": ["filename", "content_base64"]
                    }
                }
            },
            "required": ["to", "subject", "body"]
        }),
        ToolAnnotations::destructive(),
        |c, args| {
            Box::pin(async move {
                let hub = c.hub().ok_or_else(|| {
                    McpError::Forbidden("nothing can be approved without the page settings".to_string())
                })?;
                hub.room_for_send().await?;

                let to = validate_named_list("to", &args, true)?;
                let cc = validate_named_list("cc", &args, false)?;
                let bcc = validate_named_list("bcc", &args, false)?;
                let from_address = match opt_str(&args, "from")? {
                    Some(v) => validate_email_address("from", v)?,
                    None => c
                        .default_from()
                        .ok_or_else(|| {
                            McpError::Validation(
                                "'from' is required when PROTON_BRIDGE_FROM_ADDRESS is not configured"
                                    .to_string(),
                            )
                        })?
                        .to_string(),
                };
                let from_name = opt_str(&args, "from_name")?.unwrap_or("").to_string();
                if from_name.chars().any(|ch| ch.is_control()) {
                    return Err(McpError::Validation(
                        "'from_name' must not contain control characters".to_string(),
                    ));
                }
                let subject = req_str(&args, "subject")?;
                let body = req_str(&args, "body")?;
                let attachments = read_attachments(&args)?;
                let from = NamedAddress {
                    name: from_name.clone(),
                    address: from_address.clone(),
                };
                let rfc5322 = build_rfc5322_mail(&from, &to, &cc, &bcc, subject, body, &attachments)?;
                let mail = StoredMail {
                    from_name,
                    from_address,
                    to: to.iter().map(as_receiver).collect(),
                    cc: cc.iter().map(as_receiver).collect(),
                    bcc: bcc.iter().map(as_receiver).collect(),
                    subject: subject.to_string(),
                    body: body.to_string(),
                    attachments: attachments
                        .iter()
                        .map(|(filename, bytes)| AttachmentMeta {
                            filename: filename.clone(),
                            size_bytes: bytes.len() as u64,
                        })
                        .collect(),
                    rfc5322,
                };
                let item = hub.enqueue(mail).await?;
                Ok(json!({
                    "id": item.id,
                    "status": "waiting_for_owner",
                    "approval_url": hub.page_url(&item.id),
                    "expires_at": item.expires_at,
                }))
            })
        },
    );
}

fn as_receiver(person: &NamedAddress) -> Receiver {
    Receiver {
        name: person.name.clone(),
        address: person.address.clone(),
    }
}

fn read_attachments(args: &Value) -> Result<Vec<(String, Vec<u8>)>, McpError> {
    let Some(value) = args.get("attachments") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = value.as_array() else {
        return Err(McpError::Validation(
            "'attachments' must be a list".to_string(),
        ));
    };
    let mut out = Vec::new();
    for item in items {
        let filename = item
            .get("filename")
            .and_then(|v| v.as_str())
            .ok_or_else(|| McpError::Validation("attachment needs a filename".to_string()))?;
        if filename.is_empty()
            || filename
                .chars()
                .any(|c| c.is_control() || c == '/' || c == '\\')
        {
            return Err(McpError::Validation(
                "attachment filename is not usable".to_string(),
            ));
        }
        let raw = item
            .get("content_base64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| McpError::Validation("attachment needs content_base64".to_string()))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|_| {
                McpError::Validation("attachment content_base64 is not valid".to_string())
            })?;
        out.push((filename.to_string(), bytes));
    }
    Ok(out)
}

fn req_uid_list(args: &Value, key: &str) -> Result<Vec<i64>, McpError> {
    let Some(Value::Array(items)) = args.get(key) else {
        return Err(McpError::Validation(format!(
            "Missing required integer array '{key}'"
        )));
    };
    if items.len() > MAX_MOVE_UIDS {
        return Err(McpError::Validation(format!(
            "'{key}' cannot exceed {MAX_MOVE_UIDS} messages per call"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(n) = item.as_i64() else {
            return Err(McpError::Validation(format!(
                "'{key}' items must be integers"
            )));
        };
        out.push(n);
    }
    Ok(out)
}
