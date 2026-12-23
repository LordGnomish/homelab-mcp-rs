//! What a tool answer shows: a fixed list of fields, no secrets, and the names of what is missing.
//!
//! A list names the fields that pass. A plain name passes a single value or a list of single
//! values. What is inside an object has its own entry:
//!
//! - `uplink.deviceId`: a field of an object, or of each object in a list
//! - `ipv4.{id,ip}`: several fields of one object
//! - `scsi[n]`: a name with a number at its end
//! - `labels.*`: any name, for maps whose names come from the home
//! - `source.**`: everything below, for a part that is only right as a whole

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::{json, Map, Value};

use crate::error::McpError;

/// Stands where a secret was.
pub const REDACTED: &str = "[REDACTED]";
/// Here an object carries the names of its missing fields until [`finish`] collects them.
const LEFT_OUT: &str = "left_out";
const MAX_NAMES: usize = 40;

const SECRET_WORDS: &str =
    "passwords?|passwd|passphrases?|psk|secrets?|token|credentials?|cookies?";
/// `key` with a word before it, also in one word such as `sshkey`. Not `monkey`.
const SECRET_KEYS: &str = "(?:[_-]|access|api|app|auth|encryption|host|license|master|private|public|secret|session|shared|ssh|wg)key";

fn static_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

/// True when a field name names a secret. Whole words count, so `total_tokens` and `keyboard` pass.
/// `key` alone is the name of an entry or a label. `api_key` and `wgKey` name a key.
pub fn key_is_secret(name: &str) -> bool {
    static SECRET: LazyLock<Regex> = LazyLock::new(|| {
        static_regex(&format!(
            r"({SECRET_WORDS}|{SECRET_KEYS}|(^|_)(pwd|pin|pincode|otp|session_?id|webhook_(id|url)))\d*(_|$)"
        ))
    });
    let mut words = String::with_capacity(name.len() + 4);
    let mut last = '_';
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        let next_is_lower = chars.peek().is_some_and(|next| next.is_lowercase());
        if c.is_uppercase() && (last.is_lowercase() || last.is_uppercase() && next_is_lower) {
            words.push('_');
        }
        words.extend(if c.is_alphanumeric() { c } else { '_' }.to_lowercase());
        last = c;
    }
    name.starts_with("x_") || name.starts_with("X_") || SECRET.is_match(&words)
}

/// Hides the password and the secret parameters of every URL in a text.
fn hide_in_urls(text: &str) -> String {
    static LOGIN: LazyLock<Regex> = LazyLock::new(|| static_regex(r"(://[^/\s:@]*:)[^/\s]+@"));
    static PARAMETER: LazyLock<Regex> =
        LazyLock::new(|| static_regex(r#"([?&#;])([^=&#;?\s]+)=([^&#\s"'<>]+)"#));
    let text = LOGIN.replace_all(text, format!("${{1}}{REDACTED}@"));
    PARAMETER
        .replace_all(&text, |found: &Captures| {
            let name = found[2].to_ascii_lowercase();
            let signs = ["key", "sig", "signature"]
                .iter()
                .any(|end| name.ends_with(end));
            if signs || key_is_secret(&found[2]) {
                format!("{}{}={REDACTED}", &found[1], &found[2])
            } else {
                found[0].to_string()
            }
        })
        .into_owned()
}

/// Hides secrets in a log line or an error text: `password=...`, `'api_key': '...'`,
/// `Authorization: ...` and what is secret in a URL.
pub fn hide_secrets_in_text(text: &str) -> String {
    static PAIR: LazyLock<Regex> = LazyLock::new(|| {
        static_regex(&format!(
            r#"(?i)((?:(?:{SECRET_WORDS}|{SECRET_KEYS}|pwd|authorization)\w*|\bpin(?:_?code)?)\\?["']?\s*[:=]\s*)(?:\\?"[^"]*"?|\\?'[^']*'?|(?:(?:bearer|basic)\s+)?[^\s,;&"'}})\]]+)"#
        ))
    });
    static BEARER: LazyLock<Regex> =
        LazyLock::new(|| static_regex(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"));
    let hidden = format!("${{1}}{REDACTED}");
    let text = PAIR.replace_all(text, hidden.as_str());
    let text = BEARER.replace_all(&text, hidden.as_str());
    hide_in_urls(&text)
}

/// Every text that stands under a secret name.
pub fn secret_values(value: &Value) -> Vec<&str> {
    match value {
        Value::Object(map) => map
            .iter()
            .flat_map(|(name, child)| match child.as_str() {
                Some(text) if key_is_secret(name) => vec![text],
                _ => secret_values(child),
            })
            .collect(),
        Value::Array(items) => items.iter().flat_map(secret_values).collect(),
        _ => Vec::new(),
    }
}

fn fits(part: &str, name: &str) -> bool {
    if let Some(names) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
        return names.split(',').any(|part| fits(part, name));
    }
    match part.strip_suffix("[n]") {
        Some(start) => name
            .strip_prefix(start)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
        None => part == "*" || part == name,
    }
}

/// Keeps what `fields` names. `None` if nothing of the value may pass.
fn pick(value: Value, fields: &[&str]) -> Option<Value> {
    match value {
        value if fields.contains(&"**") => Some(value),
        _ if fields.is_empty() => None,
        Value::Array(items) => {
            let items = items.into_iter().map(|item| pick(item, fields));
            items.collect::<Option<Vec<Value>>>().map(Value::Array)
        }
        Value::Object(map) if !map.is_empty() && fields.iter().all(|f| f.is_empty()) => None,
        Value::Object(map) => {
            let mut out = Map::new();
            let mut left_out = Vec::new();
            for (name, child) in map {
                let below: Vec<&str> = fields
                    .iter()
                    .map(|field| field.split_once('.').unwrap_or((field, "")))
                    .filter(|(part, _)| fits(part, &name))
                    .map(|(_, rest)| rest)
                    .collect();
                match pick(child, &below) {
                    Some(child) => drop(out.insert(name, child)),
                    None => left_out.push(Value::String(name)),
                }
            }
            if !left_out.is_empty() {
                out.insert(LEFT_OUT.to_string(), Value::Array(left_out));
            }
            Some(Value::Object(out))
        }
        value => (value.is_null() || fields.contains(&"")).then_some(value),
    }
}

/// Shows only `fields` of an upstream answer. The top of this file says what a list can name.
pub fn project(value: Value, fields: &[&str]) -> Value {
    pick(value, fields).unwrap_or_else(|| json!({ LEFT_OUT: ["a value without a name"] }))
}

/// Shows `{ "<list>": [...] }`: `items` of each entry, and `extra` next to the list. A bare list
/// is shown as it is.
pub fn project_named_list(value: Value, list: &str, items: &[&str], extra: &[&str]) -> Value {
    if value.is_array() {
        return project(value, items);
    }
    let items = items.iter().map(|field| format!("{list}.{field}"));
    let fields: Vec<String> = items.chain(extra.iter().map(|f| f.to_string())).collect();
    let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
    project(value, &fields)
}

const PAGE_FIELDS: &[&str] = &[
    "offset",
    "limit",
    "count",
    "totalCount",
    "total",
    "page",
    "pageSize",
    "page_size",
    "next",
    "previous",
];

/// Shows a `{ "data": [...] }` page, a bare list, or a single object.
pub fn project_page(value: Value, items: &[&str]) -> Value {
    if value.get("data").is_none() {
        return project(value, items);
    }
    project_named_list(value, "data", items, PAGE_FIELDS)
}

/// Shows the `{ count, next, previous, results }` pages of Paperless-ngx.
pub fn project_results_page(value: Value, items: &[&str]) -> Value {
    project_named_list(value, "results", items, PAGE_FIELDS)
}

/// The second net, for every answer: takes out each field that names a secret and hides secrets in
/// URLs. `missing` gets the names of these fields and of those that a list left out.
fn drop_secrets(value: &mut Value, at: &str, missing: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            let path = |name: &str| match at {
                "" => name.to_string(),
                _ => format!("{at}.{name}"),
            };
            if let Some(Value::Array(names)) = map.remove(LEFT_OUT) {
                missing.extend(names.iter().filter_map(Value::as_str).map(path));
            }
            map.retain(|name, child| {
                let at = path(name);
                // As a text this is a header. UniFi has an object with this name for its guests.
                let header = child.is_string() && name.eq_ignore_ascii_case("authorization");
                if header || key_is_secret(name) {
                    missing.insert(at);
                    return false;
                }
                drop_secrets(child, &at, missing);
                true
            });
        }
        Value::Array(items) => {
            let at = format!("{at}[]");
            for item in items {
                drop_secrets(item, &at, missing);
            }
        }
        Value::String(text) if text.contains(['?', '#', '@']) => *text = hide_in_urls(text),
        _ => {}
    }
}

fn has_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(map) => map.values().all(has_nothing),
        Value::Array(items) => !items.is_empty() && items.iter().all(has_nothing),
        _ => false,
    }
}

/// The texts that go out for an answer: the answer itself, and the names of what is missing in it.
/// If a read has none of the listed fields, the upstream sent something else. That is an error.
pub fn finish(mut answer: Value, is_read: bool) -> Result<Vec<String>, McpError> {
    let mut missing = BTreeSet::new();
    drop_secrets(&mut answer, "", &mut missing);
    let first: Vec<&str> = missing.iter().map(String::as_str).take(MAX_NAMES).collect();
    let mut names = first.join(", ");
    if missing.len() > MAX_NAMES {
        names += &format!(" and {} more", missing.len() - MAX_NAMES);
    }
    if is_read && !missing.is_empty() && has_nothing(&answer) {
        return Err(McpError::Upstream {
            status: 502,
            message: format!("the answer has none of the expected fields, only: {names}"),
        });
    }
    let mut texts = vec![match answer {
        Value::String(text) => text,
        other => other.to_string(),
    }];
    if !missing.is_empty() {
        texts.push(format!(
            "Not shown, because secret or not on the list of this tool: {names}"
        ));
    }
    Ok(texts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer as it goes out, and the names of what is missing.
    fn shown(answer: Value) -> (Value, String) {
        let texts = finish(answer, true).unwrap();
        let note = texts.get(1).and_then(|note| note.split_once(": "));
        let note = note.map_or(String::new(), |(_, names)| names.to_string());
        (serde_json::from_str(&texts[0]).unwrap(), note)
    }

    #[test]
    fn a_name_is_a_secret_by_whole_words() {
        for name in [
            "x_aes_gcm",
            "X_Fingerprint",
            "password",
            "wifiPassword",
            "cipassword",
            "passwd",
            "passphrase",
            "wpaPsk",
            "x-api-key",
            "API_KEY",
            "apiKey",
            "public_key",
            "wgPrivateKey",
            "preSharedKey",
            "syslog_key",
            "authkey",
            "sshkey",
            "access_token",
            "guestToken",
            "X-Plex-Token",
            "client_secret",
            "SecretValue",
            "credentials",
            "session_cookie",
            "sessionId",
            "webhook_url",
            "pin_code",
        ] {
            assert!(key_is_secret(name), "{name}");
        }
        for name in [
            "key",
            "key_id",
            "keys",
            "send_keys",
            "ssh_keys",
            "keyspace",
            "keyboard",
            "keypad_lockout",
            "monkey",
            "hockey-tablet",
            "keyvalueservice.icloud.com",
            "total_tokens",
            "tokenized",
            "secretary",
            "spinning",
            "passwordless",
            "xPosition",
            "sessionEnergy",
        ] {
            assert!(!key_is_secret(name), "{name}");
        }
    }

    #[test]
    fn an_authorization_is_a_secret_when_it_is_a_text() {
        let guest = json!({ "access": { "authorization": { "expiresAt": "2026-12-22" } } });
        assert_eq!(shown(guest.clone()), (guest, String::new()));
        let (answer, note) = shown(json!({ "ok": true, "Authorization": "Basic abc=" }));
        assert_eq!(
            (answer, note.as_str()),
            (json!({ "ok": true }), "Authorization")
        );
    }

    #[test]
    fn urls_and_log_lines_lose_their_secrets_and_keep_the_rest() {
        let url =
            "rtsp://admin:pa:s@s@192.0.2.30:554/s?channel=1&X-Plex-Token=abc&key=def#authSig=g";
        let clean = "rtsp://admin:[REDACTED]@192.0.2.30:554/s?channel=1&X-Plex-Token=[REDACTED]&key=[REDACTED]#authSig=[REDACTED]";
        assert_eq!(
            shown(json!({ "text": format!("open {url} now") })).0["text"],
            format!("open {clean} now")
        );
        for plain in [
            "https://192.0.2.9:8080/a?page=2&sort=name",
            "mail me@example.com? a=b",
        ] {
            assert_eq!(hide_secrets_in_text(plain), plain);
        }
        for (line, clean) in [
            (
                "login {'user': 'me', 'password': 'a b, c'}",
                "login {'user': 'me', 'password': [REDACTED]}",
            ),
            (
                r#"{"api_key": "abc", "psk":"def", "ok": 1}"#,
                r#"{"api_key": [REDACTED], "psk":[REDACTED], "ok": 1}"#,
            ),
            (
                r#"cut off {"client_secret": "abc de"#,
                r#"cut off {"client_secret": [REDACTED]"#,
            ),
            ("passphrase=abc; retry=3", "passphrase=[REDACTED]; retry=3"),
            (
                "Authorization: Basic abc= sent",
                "Authorization: [REDACTED] sent",
            ),
            (
                "got Bearer a.b-c, status 401",
                "got Bearer [REDACTED], status 401",
            ),
            ("ping: 5 ms, pin: 1234", "ping: 5 ms, pin: [REDACTED]"),
            ("X-Api-Key: abc", "X-Api-Key: [REDACTED]"),
            (
                "GET /v1?access_token=abc&x=1 failed",
                "GET /v1?access_token=[REDACTED]&x=1 failed",
            ),
        ] {
            assert_eq!(hide_secrets_in_text(line), clean);
        }
    }

    #[test]
    fn a_list_decides_at_every_depth() {
        let input = json!({
            "id": 1,
            "tags": ["a", "b"],
            "note": null,
            "scsi0": "disk", "scsi12": "disk", "scsihw": "virtio",
            "ports": [{ "idx": 1, "poe": { "state": "UP", "extra": 1 }, "extra": 1 }],
            "labels": { "room": "attic", "nested": { "a": 1 } },
            "source": { "filter": { "ports": [{ "from": 1 }] } },
            "uplink": { "deviceId": "gw" },
            "extra": 1
        });
        let fields = [
            "id",
            "tags",
            "note",
            "scsi[n]",
            "ports.{idx,name}",
            "ports.poe.state",
            "labels.*",
            "source.**",
            "uplink",
        ];
        let (answer, note) = shown(project(input, &fields));
        assert_eq!(
            answer,
            json!({
                "id": 1,
                "tags": ["a", "b"],
                "note": null,
                "scsi0": "disk", "scsi12": "disk",
                "ports": [{ "idx": 1, "poe": { "state": "UP" } }],
                "labels": { "room": "attic" },
                "source": { "filter": { "ports": [{ "from": 1 }] } }
            })
        );
        assert_eq!(
            note,
            "extra, labels.nested, ports[].extra, ports[].poe.extra, scsihw, uplink"
        );
    }

    #[test]
    fn pages_keep_their_numbers() {
        let page = json!({ "offset": 0, "totalCount": 9, "traceId": "t", "data": [{ "id": "a", "noise": 1 }] });
        let (answer, note) = shown(project_page(page, &["id"]));
        assert_eq!(
            answer,
            json!({ "offset": 0, "totalCount": 9, "data": [{ "id": "a" }] })
        );
        assert_eq!(note, "data[].noise, traceId");
        assert_eq!(
            project_page(json!([{ "id": "a" }]), &["id"]),
            json!([{ "id": "a" }])
        );
        assert_eq!(
            project_page(json!({ "id": "a" }), &["id"]),
            json!({ "id": "a" })
        );
        let page = json!({ "count": 1, "next": null, "results": [{ "id": 4 }] });
        assert_eq!(project_results_page(page.clone(), &["id"]), page);
    }

    #[test]
    fn an_answer_without_a_listed_field_is_an_error() {
        for other in [
            json!({ "error": { "code": "maintenance" } }),
            json!([{ "message": "busy" }]),
            json!("<!doctype html>"),
        ] {
            assert!(
                finish(project(other.clone(), &["id", "name"]), true).is_err(),
                "{other}"
            );
        }
        let assembled =
            json!({ "version": null, "sites": project(json!({ "message": "busy" }), &["id"]) });
        let error = finish(assembled, true).unwrap_err().to_string();
        assert!(error.contains("sites.message"), "{error}");
        // Nothing there is a result, and a write has happened whatever it answers.
        for empty in [json!([]), json!({}), json!(null), json!({ "ids": [] })] {
            assert_eq!(
                finish(project(empty.clone(), &["ids"]), true).unwrap(),
                [empty.to_string()]
            );
        }
        assert!(finish(json!({ "token": "abc" }), false).is_ok());
    }

    #[test]
    fn the_note_has_a_limit() {
        let many: Map<String, Value> = (0..60).map(|i| (format!("f{i:02}"), json!(1))).collect();
        let mut many = Value::Object(many);
        many["id"] = json!(1);
        let (_, note) = shown(project(many, &["id"]));
        assert!(note.ends_with("f39 and 20 more"), "{note}");
    }
}
