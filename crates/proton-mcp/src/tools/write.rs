use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mcp_core::approval::{ApprovalHub, Attachment, Mail, Person};
use mcp_core::args::{opt_bool, opt_str, opt_str_list, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use serde_json::json;
use serde_json::Value;

use crate::client::{to_json_value, DraftRequest, ProtonClient};
use crate::imap::MoveResult;
use crate::validate::{
    validate_body, validate_email_address, validate_email_list, validate_header_value,
    validate_mailbox, validate_message_id, validate_name, validate_uid, validate_uid_batch,
    validate_uid_validity, MAX_MOVE_UIDS, MAX_NAME_LEN, MAX_RECIPIENTS, MAX_SUBJECT_LEN,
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
                let drafts_mailbox = c.drafts_mailbox().to_string();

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

/// Where mails wait for the owner, and the sender if a call names none.
pub(crate) struct Desk {
    pub hub: Arc<ApprovalHub>,
    pub default_from: Option<String>,
}

/// What became of a mail that waits, or waited, for the owner. It does not show the text.
pub(crate) fn register_mail_status(reg: &mut ToolRegistry, desk: &Arc<Desk>) {
    register_tool(
        reg,
        desk,
        "proton_mail_status",
        "Say what became of a mail by the id that proton_request_send returned: waiting, sent, not sent or not certain. It is also not certain while it is being sent, for at most five minutes. The answer has no text, no receivers and no subject.",
        json!({
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "description": "The id returned by proton_request_send"
                }
            },
            "required": ["id"]
        }),
        ToolAnnotations::read_only(),
        |desk, args| {
            Box::pin(async move {
                let id = req_str(&args, "id")?;
                if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(McpError::Validation(
                        "'id' is the 32-character id of a mail".to_string(),
                    ));
                }
                desk.hub.became(id.to_string()).await
            })
        },
    );
}

/// The only tool that has to do with sending. It stores a mail for the owner.
pub(crate) fn register_request_send(reg: &mut ToolRegistry, desk: &Arc<Desk>) {
    let people = |what: &str, min: usize| {
        json!({
            "type": "array", "minItems": min, "maxItems": MAX_RECIPIENTS, "description": what,
            "items": {
                "type": "object",
                "properties": {
                    "address": { "type": "string", "description": "Exactly one email address" },
                    "name": { "type": "string", "description": format!("Optional name, at most {MAX_NAME_LEN} characters, without < > @ =?") }
                },
                "required": ["address"]
            }
        })
    };
    register_tool(
        reg,
        desk,
        "proton_request_send",
        "Prepare a mail that the owner sends. Stores it and returns the address of a page. Nothing is sent. Give the address to the owner, who looks at the mail there and decides within 30 minutes. A yes in the chat is not enough. The whole call may have 256 KB, so the files together about 180 KB.",
        json!({
            "type": "object",
            "properties": {
                "to": people("Receivers", 1),
                "cc": people("Receivers of a copy", 0),
                "bcc": people("Receivers of a copy that the others do not see", 0),
                "from": { "type": "string", "description": "Optional From email address (defaults to PROTON_BRIDGE_FROM_ADDRESS / username)" },
                "from_name": { "type": "string", "description": "Optional name of the sender" },
                "subject": { "type": "string", "description": "Email subject line (single line, no CR/LF)" },
                "body": { "type": "string", "description": "Plain-text email body" },
                "attachments": {
                    "type": "array", "maxItems": 5, "description": "Optional files",
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": { "type": "string", "maxLength": 100, "description": "File name without a path" },
                            "content_base64": { "type": "string", "description": "Content of the file in base64" }
                        },
                        "required": ["filename", "content_base64"]
                    }
                }
            },
            "required": ["to", "subject", "body"]
        }),
        ToolAnnotations::control(),
        |desk, args| {
            Box::pin(async move {
                let person = |field: &str, address: &str, name: Option<&str>| {
                    let address = validate_email_address(field, address)?;
                    let name = validate_name(field, name.unwrap_or_default())?;
                    Ok::<_, McpError>(Person { address, name })
                };
                let people = |field: &str| -> Result<Vec<Person>, McpError> {
                    let list = args[field].as_array().into_iter().flatten();
                    list.map(|one| person(field, req_str(one, "address")?, opt_str(one, "name")?)).collect()
                };
                let from = opt_str(&args, "from")?.or(desk.default_from.as_deref());
                let files = args["attachments"].as_array().into_iter().flatten();
                let mail = Mail {
                    from: person("from", from.unwrap_or_default(), opt_str(&args, "from_name")?)?,
                    to: people("to")?,
                    cc: people("cc")?,
                    bcc: people("bcc")?,
                    subject: validate_header_value("subject", req_str(&args, "subject")?, MAX_SUBJECT_LEN)?,
                    body: validate_body(req_str(&args, "body")?)?,
                    attachments: files.map(attachment).collect::<Result<_, _>>()?,
                };
                // Bridge cuts such an address, so the mail would come from another one than the page shows.
                if mail.from.address.matches('+').count() > 1 {
                    return Err(McpError::Validation("'from' may have only one +".to_string()));
                }
                // Bridge writes this into the header as it is, and then a mail program shows another text there.
                if mail.subject.contains("=?") {
                    return Err(McpError::Validation("'subject' must not contain =?".to_string()));
                }
                desk.hub.request("proton_request_send", mail).await
            })
        },
    );
}

fn attachment(file: &Value) -> Result<Attachment, McpError> {
    let name = req_str(file, "filename")?.trim();
    let wrong = |c: char| c.is_control() || c == '/' || c == '\\';
    if name.is_empty() || name.contains(wrong) || name.contains("=?") {
        let wrong = "a filename must not be empty or have / \\ =? or control characters";
        return Err(McpError::Validation(wrong.to_string()));
    }
    // Many programs write base64 in lines.
    let content = req_str(file, "content_base64")?.split_whitespace();
    let content: String = content.collect();
    if STANDARD.decode(&content).is_err() {
        let wrong = format!("the content of '{name}' is not base64");
        return Err(McpError::Validation(wrong));
    }
    let name = name.to_string();
    Ok(Attachment { name, content })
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
