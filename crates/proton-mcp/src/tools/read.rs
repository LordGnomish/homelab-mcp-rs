use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_i64};
use mcp_core::error::McpError;
use mcp_core::project::drop_secret_keys;
use mcp_core::protocol::{register_tool, ToolAnnotations, ToolRegistry};
use serde_json::json;

use crate::client::{to_json_value, ProtonClient};
use crate::imap::SearchCriteria;
use crate::validate::{
    validate_iso_date_to_imap, validate_limit, validate_mailbox, validate_offset,
    validate_search_term, validate_uid, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT,
};

pub(super) fn register(reg: &mut ToolRegistry, client: &Arc<ProtonClient>) {
    // 1. proton_list_mailboxes
    register_tool(
        reg,
        client,
        "proton_list_mailboxes",
        "List Proton Mail folders and labels with message and unseen counts.",
        json!({
            "type": "object",
            "properties": {}
        }),
        ToolAnnotations::read_only(),
        |c, _args| {
            Box::pin(async move {
                let mailboxes = c.list_mailboxes().await?;
                Ok(drop_secret_keys(&json!({
                    "count": mailboxes.len(),
                    "mailboxes": to_json_value(mailboxes)?
                })))
            })
        },
    );

    // 2. proton_list_messages
    register_tool(
        reg,
        client,
        "proton_list_messages",
        "List recent messages in a Proton Mail mailbox (newest first by arrival date, bounded limit 1..50).",
        json!({
            "type": "object",
            "properties": {
                "mailbox": {
                    "type": "string",
                    "description": "Mailbox name (default: INBOX)"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum number of messages to return (1..50, default: 20)"
                },
                "unseen_only": {
                    "type": "boolean",
                    "description": "If true, return only unread messages (default: false)"
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Skip this many newest matching messages before applying limit (default: 0)"
                }
            }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let mailbox = validate_mailbox(opt_str(&args, "mailbox")?.unwrap_or("INBOX"))?;
                let limit =
                    validate_limit(opt_i64(&args, "limit")?, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT)?;
                let unseen_only = opt_bool_or(&args, "unseen_only", false)?;
                let offset = validate_offset(opt_i64(&args, "offset")?)?;
                let listed = c
                    .list_messages(&mailbox, limit, unseen_only, offset)
                    .await?;
                Ok(drop_secret_keys(&json!({
                    "mailbox": mailbox,
                    "uid_validity": listed.uid_validity,
                    "unseen_only": unseen_only,
                    "offset": offset,
                    "count": listed.messages.len(),
                    "messages": to_json_value(listed.messages)?
                })))
            })
        },
    );

    // 3. proton_search_messages
    register_tool(
        reg,
        client,
        "proton_search_messages",
        "Search messages in a Proton Mail mailbox by sender, subject, text, and/or ISO date range (YYYY-MM-DD). Returns the newest matches by arrival date.",
        json!({
            "type": "object",
            "properties": {
                "mailbox": {
                    "type": "string",
                    "description": "Mailbox name to search (default: INBOX)"
                },
                "from": {
                    "type": "string",
                    "description": "Filter by sender address or name"
                },
                "subject": {
                    "type": "string",
                    "description": "Filter by subject substring"
                },
                "text": {
                    "type": "string",
                    "description": "Filter by message header or body text"
                },
                "since": {
                    "type": "string",
                    "description": "Inclusive start date in YYYY-MM-DD format"
                },
                "before": {
                    "type": "string",
                    "description": "Exclusive end date in YYYY-MM-DD format"
                },
                "unseen_only": {
                    "type": "boolean",
                    "description": "If true, match only unread messages (default: false)"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum number of matches to return (1..50, default: 20)"
                }
            }
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let mailbox = validate_mailbox(opt_str(&args, "mailbox")?.unwrap_or("INBOX"))?;
                let limit = validate_limit(opt_i64(&args, "limit")?, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT)?;
                let unseen_only = opt_bool_or(&args, "unseen_only", false)?;

                let from = match opt_str(&args, "from")? {
                    Some(v) => Some(validate_search_term("from", v)?),
                    None => None,
                };
                let subject = match opt_str(&args, "subject")? {
                    Some(v) => Some(validate_search_term("subject", v)?),
                    None => None,
                };
                let text = match opt_str(&args, "text")? {
                    Some(v) => Some(validate_search_term("text", v)?),
                    None => None,
                };
                let since_imap = match opt_str(&args, "since")? {
                    Some(v) => Some(validate_iso_date_to_imap("since", v)?),
                    None => None,
                };
                let before_imap = match opt_str(&args, "before")? {
                    Some(v) => Some(validate_iso_date_to_imap("before", v)?),
                    None => None,
                };

                if from.is_none()
                    && subject.is_none()
                    && text.is_none()
                    && since_imap.is_none()
                    && before_imap.is_none()
                    && !unseen_only
                {
                    return Err(McpError::Validation(
                        "At least one search filter (from, subject, text, since, before, unseen_only) is required"
                            .to_string(),
                    ));
                }

                let criteria = SearchCriteria {
                    from,
                    subject,
                    text,
                    since_imap,
                    before_imap,
                    unseen_only,
                };
                let listed = c.search_messages(&mailbox, &criteria, limit).await?;
                Ok(drop_secret_keys(&json!({
                    "mailbox": mailbox,
                    "uid_validity": listed.uid_validity,
                    "count": listed.messages.len(),
                    "messages": to_json_value(listed.messages)?
                })))
            })
        },
    );

    // 4. proton_get_message
    register_tool(
        reg,
        client,
        "proton_get_message",
        "Fetch a full message by mailbox and UID: headers, bounded plain-text body (or stripped HTML fallback), and attachment metadata. Uses BODY.PEEK[] so unread messages stay unread.",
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
                }
            },
            "required": ["uid"]
        }),
        ToolAnnotations::read_only(),
        |c, args| {
            Box::pin(async move {
                let mailbox = validate_mailbox(opt_str(&args, "mailbox")?.unwrap_or("INBOX"))?;
                let uid = validate_uid(req_i64(&args, "uid")?)?;
                let msg = c.get_message(&mailbox, uid).await?;
                Ok(drop_secret_keys(&to_json_value(msg)?))
            })
        },
    );
}
