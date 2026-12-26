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
//! - `description.~`: a text that a person or a program wrote, without the secrets in it

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::{json, Map, Value};

use crate::error::McpError;

/// Stands where a secret was.
pub const REDACTED: &str = "[REDACTED]";
/// Here an object carries the names of its missing fields until [`finish`] collects them. It starts
/// with a zero character, so it is not a name that an upstream uses.
const LEFT_OUT: &str = "\0left_out";
/// The upstream chooses the names of missing fields, so they have a limit: one of them, and all.
const MAX_NAME: usize = 100;
const MAX_NAMES: usize = 3000;

const SECRET_WORDS: &str = "passwords?|passwd|passphrases?|psk|secrets?|token|credentials?|cookies?\
    |passwort|kennwort|geheimzahl|(api|netzwerk|wlan)_?schl(ü|ue?)ssel|[sş]ifre(si)?|parola(s[iı])?|kodu";
/// A `key` after one of these words is a secret, also in one word such as `sshkey`. Not `monkey`.
const SECRET_KEYS: &str = "access|api|app|auth|encryption|host|license|master|private|public|secret|session|shared|ssh|wg";
/// Only as whole words. Not `mapping`, `spin` or `status_code`.
const SECRET_SHORT_WORDS: &str = "pwd|passcode|pin_?code|([^_]*[^s_])?pin|t?otp|session_?id|webhook_?(id|url)|(access|alarm|door|lock|security|unlock|user)_?code";
/// A name that ends in `code` is a secret, but not after one of these words.
const EVERYDAY_CODES: &str = "status|state|error|err|fault|warning|exit|ret|return|response|result|reason|event|type|country|currency|language|region|area|postal|post|zip|bar|qr|source|colou?r|weather|condition|icon|product|trans|uni|en|de";

fn static_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

/// The one list of names for the answers, the audit log and the texts. Whole words count, so
/// `total_tokens` and `keyboard` pass. `more` is what counts only in one of these places.
fn secret_names(more: &str) -> Regex {
    static_regex(&format!(
        r"({SECRET_WORDS}|({SECRET_KEYS})_?key|(^|_)({SECRET_SHORT_WORDS}))\d*(_|$)|(^|_)(pass|authorization)$|codes?_?\d*$|{more}"
    ))
}

/// `code` alone is the number of an error. A low pass is a filter.
static EVERYDAY: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(&format!(
        r"^_*code_*$|(^|_)(({EVERYDAY_CODES})_?codes?_?\d*|(low|high|by)_pass)$"
    ))
});

/// `wifiPassword`, `wifi-password` and `WIFI password` are all `wifi_password`.
fn words_of(name: &str) -> String {
    let mut words = String::with_capacity(name.len() + 4);
    let mut last = '_';
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        let next_is_lower = chars.peek().is_some_and(|next| next.is_lowercase());
        if c.is_uppercase() && (last.is_lowercase() || last.is_uppercase() && next_is_lower) {
            words.push('_');
        }
        // The small letter of `İ` is an `i` with a mark of its own.
        let small = if c.is_alphanumeric() { c } else { '_' }.to_lowercase();
        words.extend(small.filter(|c| *c != '\u{307}'));
        last = c;
    }
    // The number of links without a password is no password.
    words.replace("_no_password", "")
}

/// `key` alone is the name of an entry or a label. `api_key` and `wgKey` name a key.
static FIELD: LazyLock<Regex> = LazyLock::new(|| secret_names(r"_key\d*(_|$)"));

/// True when a name names a secret.
pub fn names_a_secret(name: &str) -> bool {
    let words = words_of(name);
    FIELD.is_match(&words) && !EVERYDAY.is_match(&words)
}

/// True when a field must not be shown. UniFi starts the names of its secrets with `x_`. That there
/// is no password is not a secret.
pub fn field_is_secret(name: &str, value: &Value) -> bool {
    let has_none = value.is_null() || value.is_boolean() || value == "";
    !has_none && (name.starts_with("x_") || name.starts_with("X_") || names_a_secret(name))
}

/// In a call, and as the name of a helper, `code` alone opens a lock. So it counts as a PIN there.
pub fn in_a_call(name: &str) -> &str {
    match words_of(name).trim_matches('_') {
        "code" => "pin",
        _ => name,
    }
}

/// Hides the password and the secret parameters of every URL in a text.
fn hide_in_urls(text: &str) -> String {
    // An address with its port stays. After any other `:` stands a port, if the URL ends with it, or
    // a password. The password goes to the last `@`, or to the end of a text that was cut off.
    static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
        static_regex(
            r#"://(?:\d+\.){3}\d+:\d+|://[^/\s:\[]*:\d{1,5}(?:["<>|\\]|(?:[^\w/\s@][^/\s@]*)?$)|(://[^/\s:\[]*:)(?:[^/\s]+(@)|[^/\s]+$)"#,
        )
    });
    static PARAMETER: LazyLock<Regex> =
        LazyLock::new(|| static_regex(r#"([?&#;])([^=&#;?\s]+)=([^&#\s"'<>]+)"#));
    // Other keys, such as `trackingKey`, belong to the link and not to a login.
    static SECRET: LazyLock<Regex> = LazyLock::new(|| secret_names(r"^key$|(^|_)(sig|signature)$"));
    let text = LOGIN.replace_all(text, |found: &Captures| match found.get(1) {
        None => found[0].to_string(),
        Some(user) => {
            let at = found.get(2).map_or("", |at| at.as_str());
            format!("{}{REDACTED}{at}", user.as_str())
        }
    });
    PARAMETER
        .replace_all(&text, |found: &Captures| {
            let words = words_of(&found[2]);
            if SECRET.is_match(&words) && !EVERYDAY.is_match(&words) {
                format!("{}{}={REDACTED}", &found[1], &found[2])
            } else {
                found[0].to_string()
            }
        })
        .into_owned()
}

/// Hides secrets in a log line, a note or an error text: `password=...`, `'api_key': '...'`,
/// `Authorization: Bearer ...` and what is secret in a URL. The names are those of the fields.
pub fn hide_secrets_in_text(text: &str) -> String {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        static_regex(&format!(
            r#"(?i)((?:\b(?:{SECRET_KEYS})\s)?[\w-]+)\\?["']?\s*(?:=>|[:=])\s*"#
        ))
    });
    static VALUE: LazyLock<Regex> = LazyLock::new(|| {
        static_regex(
            r#"(?is)^(?:b?"(?:[^"\\]|\\.)*"?|b?'(?:[^'\\]|\\.)*'?|\\"[^"]*"?|\\'[^']*'?|[\[{][^\]}]*[\]}]?|(?:(?:apikey|basic|bearer|digest|token)\s+)?[^\s,;&"'})\]]+)"#,
        )
    });
    static BEARER: LazyLock<Regex> =
        LazyLock::new(|| static_regex(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"));
    const NO_SECRET: [&str; 7] = ["", "\"\"", "''", "null", "none", "true", "false"];
    let mut hidden = String::with_capacity(text.len());
    let mut done = 0;
    for found in NAME.captures_iter(text) {
        let start = found.get(0).map_or(0, |pair| pair.end());
        if start < done || !names_a_secret(&found[1]) {
            continue;
        }
        let rest = &text[start..];
        let value = VALUE.find(rest).map_or("", |value| value.as_str());
        if !NO_SECRET.contains(&value.to_ascii_lowercase().as_str()) {
            hidden += &text[done..start];
            hidden += REDACTED;
            done = start + value.len();
        }
    }
    hidden += &text[done..];
    let hidden = BEARER.replace_all(&hidden, format!("${{1}}{REDACTED}"));
    hide_in_urls(&hidden)
}

/// Every text whose name ends as the name of a secret. Under `token_type` stands an everyday word.
pub fn secret_values(value: &Value) -> Vec<&str> {
    let names_the_secret = |name: &str| {
        let words = words_of(name);
        let last = FIELD.find_iter(&words).last();
        last.is_some_and(|found| found.end() == words.len()) && !EVERYDAY.is_match(&words)
    };
    match value {
        Value::Object(map) => map
            .iter()
            .flat_map(|(name, child)| match child.as_str() {
                Some(text) if names_the_secret(name) => vec![text],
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
        Value::String(text) if fields.contains(&"~") => Some(hide_secrets_in_text(&text).into()),
        value => {
            (value.is_null() || fields.contains(&"") || fields.contains(&"~")).then_some(value)
        }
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

/// Shows the `{ count, next, previous, results }` pages of Paperless-ngx, or a bare list.
/// Missing or differently shaped results, and non-object entries, are errors, not empty pages.
pub fn project_results_page(value: Value, items: &[&str]) -> Result<Value, McpError> {
    let entries = match &value {
        Value::Array(entries) => entries,
        _ => match value.get("results") {
            Some(Value::Array(entries)) => entries,
            _ => return Err(not_there("list of results")),
        },
    };
    if entries.iter().any(|entry| !entry.is_object()) {
        return Err(not_there("list of result objects"));
    }
    Ok(project_named_list(value, "results", items, PAGE_FIELDS))
}

/// The names of the missing fields, by the place where they are missing.
type Missing = BTreeMap<String, BTreeSet<String>>;

/// A name as it stands in our own text. A name that could be more than a name is quoted.
fn shown_name(name: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.[]".contains(c);
    if !name.is_empty() && name.len() <= MAX_NAME && name.chars().all(plain) {
        return name.to_string();
    }
    let name: String = hide_in_urls(name).chars().take(MAX_NAME).collect();
    json!(name).to_string()
}

/// The second net, for every answer: takes out each field that holds a secret and hides secrets in
/// URLs. `missing` gets the names of these fields and of those that a list left out.
fn drop_secrets(value: &mut Value, at: &str, missing: &mut Missing) {
    match value {
        Value::Object(map) => {
            let mut names = BTreeSet::new();
            if let Some(Value::Array(left_out)) = map.remove(LEFT_OUT) {
                names.extend(left_out.iter().filter_map(Value::as_str).map(shown_name));
            }
            map.retain(|name, child| {
                // UniFi has an object with this name for its guests. As a text it is a header.
                let guest = name == "authorization" && child.is_object();
                if field_is_secret(name, child) && !guest {
                    names.insert(shown_name(name));
                    return false;
                }
                let dot = if at.is_empty() { "" } else { "." };
                drop_secrets(child, &format!("{at}{dot}{}", shown_name(name)), missing);
                true
            });
            if !names.is_empty() {
                missing.entry(at.to_string()).or_default().extend(names);
            }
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

/// `a, b, c.{d,e} and 5 more`: the names at the top come first.
fn list_names(missing: &Missing) -> String {
    let (mut groups, mut room, mut more) = (Vec::new(), MAX_NAMES, 0);
    for (at, names) in missing {
        let mut fit = Vec::new();
        room = room.saturating_sub(at.len() + 4);
        for name in names {
            if name.len() + 2 > room {
                more += 1;
                continue;
            }
            room -= name.len() + 2;
            fit.push(name.as_str());
        }
        groups.push(match (at.as_str(), fit.as_slice()) {
            (_, []) => continue,
            ("", _) => fit.join(", "),
            (at, [name]) => format!("{at}.{name}"),
            (at, _) => format!("{at}.{{{}}}", fit.join(",")),
        });
    }
    let names = groups.join(", ");
    if more == 0 {
        return names;
    }
    format!("{names} and {more} more")
}

/// The error for an answer without the part that a tool is about.
pub fn not_there(what: &str) -> McpError {
    McpError::Upstream {
        status: 502,
        message: format!("the answer has no {what}"),
    }
}

/// Takes the list at `place`, a JSON pointer, out of an answer. Without it the upstream sent
/// something else, and that is not an empty list.
pub fn take_list(mut answer: Value, place: &str, what: &str) -> Result<Vec<Value>, McpError> {
    match answer.pointer_mut(place).map(Value::take) {
        Some(Value::Array(list)) => Ok(list),
        _ => Err(not_there(&format!("list of {what}"))),
    }
}

/// Takes the part `name` out of an answer, or the whole answer if it is not packed.
pub fn unpack(mut answer: Value, name: &str) -> Value {
    match answer.get_mut(name) {
        Some(part) => part.take(),
        None => answer,
    }
}

/// One part of an answer. If nothing in it is known, the upstream sent something else.
pub fn known(part: Value) -> Result<Value, McpError> {
    if has_nothing(&part) {
        return Err(not_there("field that this tool knows"));
    }
    Ok(part)
}

fn has_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(map) => map
            .iter()
            .all(|(name, child)| name == LEFT_OUT || has_nothing(child)),
        Value::Array(items) => !items.is_empty() && items.iter().all(has_nothing),
        _ => false,
    }
}

/// The texts that go out for an answer: the answer itself, the names of what is missing in it, and
/// what the marker means. If a read has none of the listed fields, the upstream sent something else.
/// That is an error.
pub fn finish(mut answer: Value, is_read: bool) -> Result<Vec<String>, McpError> {
    let mut missing = Missing::new();
    drop_secrets(&mut answer, "", &mut missing);
    let names = list_names(&missing);
    if is_read && has_nothing(&answer) {
        let mut message = "the answer has none of the expected fields".to_string();
        if !names.is_empty() {
            message += &format!(", only: {names}");
        }
        return Err(McpError::Upstream {
            status: 502,
            message,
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
    if texts[0].contains(REDACTED) {
        texts.push(format!("{REDACTED} stands where a secret was taken out."));
    }
    Ok(texts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLogger;

    /// The answer as it goes out, and the names of what is missing.
    fn shown(answer: Value) -> (Value, String) {
        let texts = finish(answer, true).unwrap();
        let note = texts.get(1).and_then(|note| note.split_once(": "));
        let note = note.map_or(String::new(), |(_, names)| names.to_string());
        (serde_json::from_str(&texts[0]).unwrap(), note)
    }

    /// The answers, the audit log and the texts take their names from the same list.
    #[test]
    fn one_table_of_names_for_answers_log_and_texts() {
        let hidden = "password wifiPassword cipassword passwd passphrase psk wpaPsk password2 \
            x-api-key API_KEY apiKey public_key wgPrivateKey preSharedKey syslog_key ssh_key \
            authkey sshkey access_token guestToken X-Plex-Token client_secret SecretValue \
            credentials session_cookie sessionId webhook_id webhook_url pin wifi_pin pin_code \
            PINCode pincode doorpin pwd mqtt_pass passcode otp totp unlock_code gate_code code_1 \
            codes Zugangscode Haustür-Code Authorization proxy-authorization WLAN-Passwort \
            Kennwort Geheimzahl Netzwerkschlüssel wlan_schlussel Kapı-şifresi KAPI-ŞİFRESİ \
            wifi_sifre Parola alarm_kodu";
        let kept = "key key_id keys send_keys ssh_keys keyspace keyboard keypad_lockout monkey \
            hockey-tablet keyvalueservice.icloud.com total_tokens tokenized secretary spinning \
            spin mapping bypass low_pass pass_count passwordless num_shares_link_no_password \
            xPosition sessionEnergy status_code country_code errorCode2 zipcode barcode qr_codes \
            code_format decode authorizationMethod";
        let is_hidden = |name: &str| {
            let field = json!({ name: "abc" });
            let log = AuditLogger::redact_value(&field);
            let (answer, _) = shown(json!({ "ok": 1, "map": field }));
            let text = hide_secrets_in_text(&format!("{name}=abc"));
            [
                answer["map"].get(name).is_none(),
                log[name] == REDACTED,
                !text.contains("abc"),
            ]
        };
        for name in hidden.split_whitespace() {
            assert_eq!(is_hidden(name), [true; 3], "answer, log, text: {name}");
        }
        for name in kept.split_whitespace() {
            assert_eq!(is_hidden(name), [false; 3], "answer, log, text: {name}");
        }
        // Only a field is a secret because of `x_`. In a text this can be a coordinate.
        for name in ["x_aes_gcm", "X_Fingerprint"] {
            assert_eq!(is_hidden(name), [true, true, false], "{name}");
        }
        // In a call it opens a lock, in an answer it is the number of an error.
        assert_eq!(is_hidden("code"), [false, true, false]);
    }

    #[test]
    fn that_there_is_no_secret_is_not_a_secret() {
        for none in [json!(null), json!(false), json!(true), json!("")] {
            let fields = json!({ "ok": 1, "password": none, "code": none });
            assert_eq!(shown(fields.clone()), (fields.clone(), String::new()));
            assert_eq!(AuditLogger::redact_value(&fields), fields);
        }
        for some in [json!("a"), json!(0), json!(["a"]), json!({ "a": 1 })] {
            let (answer, note) = shown(json!({ "ok": 1, "password": some }));
            assert_eq!((answer, note.as_str()), (json!({ "ok": 1 }), "password"));
        }
    }

    #[test]
    fn the_audit_log_hides_secrets_inside_of_texts() {
        let error =
            r#"upstream HTTP 500: {"password": "abc", "url": "https://me:abc@example.com"}"#;
        let line = AuditLogger::redact_value(&json!({ "args": { "vmid": 100 }, "error": error }));
        assert_eq!(line["args"]["vmid"], 100);
        assert_eq!(
            line["error"],
            r#"upstream HTTP 500: {"password": [REDACTED], "url": "https://me:[REDACTED]@example.com"}"#
        );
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
        // In a link only the key of a login is a secret.
        let link = json!({ "text": "https://example.com/t?trackingKey=1&projectKey=a&sort_key=b&turkey=c" });
        assert_eq!(shown(link.clone()).0, link);
        for plain in [
            "https://192.0.2.9:8080/a?page=2&sort=name&country_code=a&code=b",
            "mail me@example.com? a=b",
            r#"{"url":"http://nas.example.com:5000","mail":"me@example.com"}"#,
            "cannot connect to http://192.0.2.9:8006",
            "(see http://nas:8006).",
            "http://192.0.2.9:8080,me@example.com",
            "http://[2001:db8::1]:8006",
            r#"password=[REDACTED], token: null, 'pin': None, "psk": "", otp=true, pwd=false, pass=''"#,
            "total_tokens: 5, key: a, required key 'password' not provided, secrets.yaml:5: bad",
            "/[?&]code=[0-9]+/$important",
            "zip_code=12345 barcode=4006381333931 status code: 404",
            "mapping=old->new opinion: good spinning=true",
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
                "GET /v1?access_token=abc&gate_code=abc&x=1 failed",
                "GET /v1?access_token=[REDACTED]&gate_code=[REDACTED]&x=1 failed",
            ),
            (
                "-H 'Authorization: Token abc' /cgi?user=me&pass=abc&x=1",
                "-H 'Authorization: [REDACTED]' /cgi?user=me&pass=[REDACTED]&x=1",
            ),
            (
                "session_id=abc, webhook_id: abc, wifiPin: 12, API key: abc",
                "session_id=[REDACTED], webhook_id: [REDACTED], wifiPin: [REDACTED], API key: [REDACTED]",
            ),
            (
                r#"password: "a\" pin=bc" ok, 'password' => 'a\'bc' ok, pin=b"abc" ok, pin=b'abc' ok"#,
                "password: [REDACTED] ok, 'password' => [REDACTED] ok, pin=[REDACTED] ok, pin=[REDACTED] ok",
            ),
            (
                r#"{"token": ["a", "b"], "psk": {"a": "b"}, "ok": 1}"#,
                r#"{"token": [REDACTED], "psk": [REDACTED], "ok": 1}"#,
            ),
            (
                r#"{\"password\":\"abc\",\"ok\":1} {\'password\': \'abc\', \'ok\': 1}"#,
                r#"{\"password\":[REDACTED],\"ok\":1} {\'password\': [REDACTED], \'ok\': 1}"#,
            ),
            ("cut off https://me:abc", "cut off https://me:[REDACTED]"),
        ] {
            assert_eq!(hide_secrets_in_text(line), clean);
        }
        for scheme in ["ApiKey", "Basic", "Bearer", "Digest", "Token"] {
            let line = hide_secrets_in_text(&format!("Authorization: {scheme} abc, ok"));
            assert_eq!(line, "Authorization: [REDACTED], ok");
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
            "description": "Login: me, password: abc", "lines": ["pin=12", "ok", 5],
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
            "{description,lines}.~",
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
                "source": { "filter": { "ports": [{ "from": 1 }] } },
                "description": "Login: me, password: [REDACTED]", "lines": ["pin=[REDACTED]", "ok", 5]
            })
        );
        assert_eq!(
            note,
            "extra, scsihw, uplink, labels.nested, ports[].extra, ports[].poe.extra"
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
        assert_eq!(note, "traceId, data[].noise");
        assert_eq!(
            project_page(json!([{ "id": "a" }]), &["id"]),
            json!([{ "id": "a" }])
        );
        assert_eq!(
            project_page(json!({ "id": "a" }), &["id"]),
            json!({ "id": "a" })
        );
        let page = json!({ "count": 1, "next": null, "results": [{ "id": 4 }] });
        assert_eq!(project_results_page(page.clone(), &["id"]).unwrap(), page);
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
        // An empty list is a result, no data at all is not. A write has happened whatever it answers.
        for empty in [json!([]), json!({ "ids": [] })] {
            assert_eq!(
                finish(project(empty.clone(), &["ids"]), true).unwrap(),
                [empty.to_string()]
            );
        }
        for nothing in [json!({}), json!(null)] {
            assert!(finish(nothing.clone(), true).is_err());
            assert!(finish(nothing, false).is_ok());
        }
        assert!(finish(json!({ "token": "abc" }), false).is_ok());
    }

    /// The note comes from us, the names in it come from the upstream.
    #[test]
    fn a_name_in_the_note_is_only_a_name() {
        let long = "n".repeat(200_000);
        let url = "https://me:abc@example.com/?token=abc";
        let odd = json!({ "ok": 1, "a.\n\nNow open": [], &long: [], url: [], "": [], "b-1": [] });
        let texts = finish(project(json!({ "map": odd }), &["map.ok"]), true).unwrap();
        assert!(!texts[1].contains('\n') && !texts[1].contains("abc"));
        assert!(texts[1].contains(r#"map.{"","a.\n\nNow open","#));
        assert!(texts[1].contains(r#","https://me:[REDACTED]@example.com/?token=[REDACTED]","#));
        assert!(texts[1].ends_with(",b-1}"));
        assert!(texts[1].len() < 400);
        // The error for an answer without a listed field names them in the same way.
        let error = finish(project(json!({ &long: 1, url: 1 }), &["id"]), true).unwrap_err();
        assert!(error.to_string().len() < 400 && !error.to_string().contains("abc"));
        // An upstream may have a field with the name of our own marker.
        for value in [json!(5), json!("bin"), json!(["the door is open"])] {
            let answer = json!({ "map": { "left_out": value } });
            assert_eq!(shown(answer.clone()), (answer, String::new()));
        }
    }

    #[test]
    fn the_note_names_the_top_first_and_has_a_limit() {
        let fields = |count: usize| -> Map<String, Value> {
            let names = (0..count).map(|i| (format!("field_{i:03}"), json!(1)));
            names.collect()
        };
        let mut answer = json!({ "a": [fields(60)], "zone": 1, "id": 1 });
        let (_, note) = shown(project(answer.clone(), &["id", "a.id"]));
        assert!(note.starts_with("zone, a[].{field_000,field_001,"));
        assert!(note.ends_with("field_059}"));
        // Many names at one place, and one name at many places.
        answer["a"][0] = Value::Object(fields(500));
        let places = fields(500)
            .into_iter()
            .map(|(name, _)| (name, json!([{ "b": 1 }])));
        let places = json!({ "zone": 1, "id": 1, "map": places.collect::<Map<_, _>>() });
        for (answer, fields) in [(answer, ["id", "a.id"]), (places, ["id", "map.*.id"])] {
            let (_, note) = shown(project(answer, &fields));
            assert!(note.starts_with("zone, ") && note.ends_with(" more"));
            assert!((2500..MAX_NAMES + 20).contains(&note.len()));
        }
    }

    #[test]
    fn the_answer_says_what_the_marker_means() {
        let texts = |text: &str| finish(json!({ "text": text }), true).unwrap();
        assert_eq!(texts("https://example.com/?page=2").len(), 1);
        let link = texts("https://example.com/?token=abc");
        assert_eq!(link[1], "[REDACTED] stands where a secret was taken out.");
    }
}
