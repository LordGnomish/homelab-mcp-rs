use std::sync::Arc;

use mcp_core::args::{opt_bool, opt_str, opt_str_list, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use serde_json::json;
use serde_json::Value;

use crate::client::{to_json_value, DraftRequest, ProtonClient};
use crate::imap::MoveResult;
use crate::validate::{
    validate_email_address, validate_email_list, validate_header_value, validate_mailbox,
    validate_message_id, validate_uid, validate_uid_batch, validate_uid_validity, MAX_MOVE_UIDS,
    MAX_SUBJECT_LEN,
};

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<ProtonClient>) {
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
