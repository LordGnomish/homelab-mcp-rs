//! Test-only: checks what a fake upstream gets and answers against extracts of the API files that its
//! vendor publishes. `scripts/extract.py` makes the extracts.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use axum::http::header::CONTENT_TYPE;
use axum::http::request::Parts;
use regex::Regex;
use serde_json::Value;

use crate::test_support::{leaves, R5_SECRET_MARKER};
use crate::validate::rfc3339_to_utc;

/// A schema that uses anything else is an error, so that no rule is skipped without a word.
const KNOWN: [&str; 18] = [
    "allOf",
    "discriminator",
    "enum",
    "format",
    "items",
    "maxItems",
    "maxLength",
    "maximum",
    "minItems",
    "minLength",
    "minimum",
    "nullable",
    "oneOf",
    "pattern",
    "properties",
    "required",
    "type",
    "uniqueItems",
];

/// The extracts in the folder `at`, or the one in the file `at`, each with its version. What the
/// vendor serves but does not publish comes from `unpublished.json` next to them.
fn extracts(at: &str) -> &'static [(String, Value)] {
    static READ: Mutex<BTreeMap<String, &[(String, Value)]>> = Mutex::new(BTreeMap::new());
    let mut all = READ.lock().unwrap_or_else(|e| e.into_inner());
    all.entry(at.to_string())
        .or_insert_with(|| Vec::leak(read(Path::new(at))))
}

fn read(at: &Path) -> Vec<(String, Value)> {
    let json = |file: &Path| -> Value {
        let text = std::fs::read(file).expect("an extract");
        serde_json::from_slice(&text).expect("an extract")
    };
    let mut files = vec![at.to_path_buf()];
    if at.is_dir() {
        let entries = std::fs::read_dir(at).expect("the extracts");
        files = entries.map(|entry| entry.unwrap().path()).collect();
    }
    files.sort();
    let more = files[0].with_file_name("unpublished.json");
    files.retain(|file| *file != more);
    assert!(!files.is_empty(), "no extract in {}", at.display());
    let versions = files.iter().map(|file| {
        let mut extract = json(file);
        if more.exists() {
            add(&mut extract["paths"], &json(&more));
        }
        let version = file.file_stem().unwrap().to_string_lossy();
        (version.into_owned(), extract)
    });
    versions.collect()
}

fn add(to: &mut Value, more: &Value) {
    match (to, more) {
        (Value::Object(to), Value::Object(more)) => {
            for (name, value) in more {
                add(to.entry(name).or_insert(Value::Null), value);
            }
        }
        (Value::Array(to), Value::Array(more)) => to.extend(more.iter().cloned()),
        (to, more) => *to = more.clone(),
    }
}

/// Checks a request against all versions in the folder `at`, or against the one in the file `at`.
pub fn check_request(at: &str, parts: &Parts, body: &[u8]) -> Result<(), String> {
    let mut all = extracts(at).iter();
    all.try_for_each(|(version, extract)| {
        check_version(extract, parts, body).map_err(|why| format!("{version}: {why}"))
    })
}

fn check_version(extract: &Value, parts: &Parts, body: &[u8]) -> Result<(), String> {
    let called = format!("{} {}", parts.method, parts.uri.path());
    let (template, call) = published_call(extract, &called)?;
    if call["unchecked"].is_string() {
        return Ok(()); // the text is the reason
    }
    let variants = &extract["schemas"];
    let text = Check {
        variants,
        is_text: true,
    };
    for (name, value) in template.split('/').zip(called.split('/')) {
        if let Some(name) = name.strip_prefix('{').and_then(|n| n.strip_suffix('}')) {
            let value = Value::from(decoded(value));
            text.check(&call["path"][name], &value, &format!("path.{name}"))?;
        }
    }
    for (name, schema) in call["header"].as_object().into_iter().flatten() {
        let value = parts
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok());
        let value = value.ok_or_else(|| format!("header.{name} is missing"))?;
        text.check(schema, &value.into(), &format!("header.{name}"))?;
    }
    let query = parse_query(parts.uri.query());
    let required = call["required"].as_array().into_iter().flatten();
    for name in required.filter_map(Value::as_str) {
        if !query.iter().any(|(sent, _)| name == sent) {
            return Err(format!("query.{name} is missing"));
        }
    }
    for (name, value) in query {
        let at = format!("query.{name}");
        let schema = call["query"].get(name);
        let schema = schema.ok_or_else(|| format!("{at} is not published"))?;
        text.check(schema, &value.into(), &at)?;
    }

    let kind = parts.headers.get(CONTENT_TYPE);
    let is_text = kind.is_some_and(|kind| kind == "application/x-www-form-urlencoded");
    let is_json = kind.is_some_and(|kind| kind == "application/json");
    let text = String::from_utf8_lossy(body);
    let sent = match &*text {
        "" => None,
        form if is_text => Some(Value::from_iter(parse_query(Some(form)))),
        json if is_json => Some(
            serde_json::from_str(json)
                .map_err(|error| format!("{called} has malformed JSON: {error}"))?,
        ),
        // Such as the XML of WebDAV.
        other => Some(other.into()),
    };
    match (call.get("body"), sent) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(format!("{called} takes no body")),
        (Some(_), Some(_)) if is_text != (call["form"] == true) => {
            let other = if is_text { "JSON" } else { "a form" };
            Err(format!("{called} takes {other}"))
        }
        // A body has to be there. Only Proxmox has calls without one, its extract says `nullable`.
        (Some(schema), sent) => {
            Check { variants, is_text }.check(schema, &sent.unwrap_or_default(), "body")
        }
    }
}

fn published_call<'a>(extract: &'a Value, called: &str) -> Result<(&'a String, &'a Value), String> {
    let calls = extract["paths"].as_object().into_iter().flatten();
    calls
        .filter(|(template, _)| fits(template, called))
        .min_by_key(|(template, _)| template.matches('{').count())
        .ok_or_else(|| format!("{called} is not in the extract"))
}

/// `**` at the end of a template stands for any rest.
fn fits(template: &str, called: &str) -> bool {
    if let Some(start) = template.strip_suffix("**") {
        return called.starts_with(start);
    }
    let (t, c) = (template.split('/'), called.split('/'));
    t.clone().count() == c.clone().count()
        && t.zip(c)
            .all(|(t, c)| t == c || (t.starts_with('{') && !c.is_empty()))
}

/// An answer with every published field. A value is the name of its field, a list has one entry.
pub fn example_answer(at: &str, path: &str) -> Value {
    let (_, extract) = &extracts(at)[0];
    let (_, call) = published_call(extract, &format!("GET {path}")).unwrap();
    let mut answer = Value::Null;
    for name in call["answer"].as_array().into_iter().flatten() {
        let mut place = &mut answer;
        for part in name.as_str().unwrap().split('.') {
            let field = part.trim_end_matches("[]");
            place = &mut place[field];
            if field != part {
                if place.is_null() {
                    *place = Value::from(vec![Value::Null]);
                }
                place = &mut place[0];
            }
        }
        *place = name.clone();
    }
    answer
}

/// Every name in the answer of a fake has to be published in at least one version, if the extracts have
/// names for this call. A field with the marker of a secret may have any name.
pub fn check_answer(at: &str, path: &str, answer: &Value) -> Result<(), String> {
    let called = format!("GET {path}");
    let versions = extracts(at).iter();
    let calls = versions.filter_map(|(_, extract)| published_call(extract, &called).ok());
    let names = calls.flat_map(|(_, call)| call["answer"].as_array().into_iter().flatten());
    let names = names.filter_map(Value::as_str);
    let known = names.map(|name| format!(".{}.", name.replace("[]", "").trim_start_matches('.')));
    let known: Vec<String> = known.collect();
    let mut sent = Vec::new();
    leaves(answer, "", &mut sent);
    sent.retain(|leaf| !known.is_empty() && !leaf.contains(R5_SECRET_MARKER));
    for name in sent.iter().filter_map(|leaf| leaf.split(" = ").next()) {
        let name = format!("{name}.");
        if !known
            .iter()
            .any(|k| k.starts_with(&name) || name.starts_with(k))
        {
            return Err(format!("no version of {called} answers with {name}"));
        }
    }
    Ok(())
}

struct Check<'a> {
    /// The variants that a discriminator names.
    variants: &'a Value,
    /// In a path, a header, a query and a form a number is a text. In JSON it is not.
    is_text: bool,
}

impl<'a> Check<'a> {
    fn check(&self, schema: &'a Value, value: &Value, at: &str) -> Result<(), String> {
        let kinds = schema["type"].as_array().into_iter().flatten();
        let can_be_null = schema["nullable"] == true || kinds.into_iter().any(|k| k == "null");
        if value.is_null() && can_be_null {
            return Ok(());
        }
        let mut parts = Vec::new();
        self.collect(schema, value, at, &mut parts)?;
        for part in &parts {
            self.check_limits(part, value, at)?;
        }
        let Some(fields) = value.as_object() else {
            return Ok(());
        };
        for name in parts
            .iter()
            .filter_map(|p| p["required"].as_array())
            .flatten()
        {
            let name = name.as_str().unwrap_or("");
            if !fields.contains_key(name) {
                return Err(format!("{at}.{name} is missing"));
            }
        }
        for (name, child) in fields {
            // The discriminator has checked its own field. For protocol names its keys are in upper case,
            // the enum next to them is in lower case. Gateways use the keys.
            if parts
                .iter()
                .any(|p| p["discriminator"]["propertyName"] == name.as_str())
            {
                continue;
            }
            let at = format!("{at}.{name}");
            let mut schemas = parts
                .iter()
                .filter_map(|p| p["properties"].get(name))
                .peekable();
            if schemas.peek().is_none() {
                return Err(format!("{at} is not published"));
            }
            for schema in schemas {
                self.check(schema, child, &at)?;
            }
        }
        Ok(())
    }

    /// Everything that applies to `value`: the schema, its `allOf` parts, the one of its `oneOf` parts
    /// that fits, and the variant that its discriminator names.
    fn collect(
        &self,
        schema: &'a Value,
        value: &Value,
        at: &str,
        parts: &mut Vec<&'a Value>,
    ) -> Result<(), String> {
        if parts.iter().any(|p| std::ptr::eq(*p, schema)) {
            return Ok(()); // a variant refers back to its base
        }
        for keyword in schema.as_object().into_iter().flatten().map(|(k, _)| k) {
            if !KNOWN.contains(&keyword.as_str()) {
                return Err(format!("{at}: this checker does not know {keyword}"));
            }
        }
        parts.push(schema);
        if let Some(discriminator) = schema.get("discriminator") {
            let field = discriminator["propertyName"].as_str().unwrap_or("");
            let tag = value.get(field).and_then(Value::as_str);
            let tag = tag.ok_or_else(|| format!("{at}.{field} is missing"))?;
            let variant = discriminator["mapping"].get(tag).and_then(Value::as_str);
            let variant = variant.ok_or_else(|| format!("{at}.{field}: {tag} is not published"))?;
            let schema = self.variants.get(variant);
            let schema = schema.ok_or_else(|| format!("{at}: {variant} is not in the extract"))?;
            self.collect(schema, value, at, parts)?;
        }
        if let Some(variants) = schema["oneOf"].as_array() {
            let fits = |variant: &&Value| self.check(variant, value, at).is_ok();
            let variant = variants.iter().find(fits);
            let none = || format!("{at} matches none of the published variants");
            self.collect(variant.ok_or_else(none)?, value, at, parts)?;
        }
        for part in schema["allOf"].as_array().into_iter().flatten() {
            self.collect(part, value, at, parts)?;
        }
        Ok(())
    }

    /// The value, if it is of this type. A text is read first.
    fn read(&self, kind: &str, value: &Value) -> Option<Value> {
        let value = match value.as_str().filter(|_| self.is_text) {
            Some(text) if kind == "array" => text.split(',').map(Value::from).collect(),
            Some(text) if kind != "string" => serde_json::from_str(text).ok()?,
            _ => value.clone(),
        };
        let fits = match kind {
            "array" => value.is_array(),
            "boolean" => value.is_boolean(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            "object" => value.is_object(),
            "string" => value.is_string(),
            _ => false,
        };
        fits.then_some(value)
    }

    fn check_limits(&self, part: &'a Value, value: &Value, at: &str) -> Result<(), String> {
        let kinds = match &part["type"] {
            Value::Null => &[],
            Value::Array(kinds) => kinds.as_slice(),
            kind => std::slice::from_ref(kind),
        };
        let mut kinds = kinds.iter().filter_map(Value::as_str).peekable();
        let value = &match kinds.peek() {
            None => value.clone(),
            Some(kind) => {
                let other = format!("{at} is not of type {kind}");
                kinds.find_map(|k| self.read(k, value)).ok_or(other)?
            }
        };
        if let Some(allowed) = part["enum"].as_array() {
            if !allowed.contains(value) {
                return Err(format!("{at}: {value} is not published"));
            }
        }
        let size = match value {
            Value::Array(items) => Some((items.len() as f64, "minItems", "maxItems")),
            Value::String(text) => Some((text.chars().count() as f64, "minLength", "maxLength")),
            Value::Number(number) => number.as_f64().map(|n| (n, "minimum", "maximum")),
            _ => None,
        };
        if let Some((size, min, max)) = size {
            if part[min].as_f64().is_some_and(|min| size < min)
                || part[max].as_f64().is_some_and(|max| size > max)
            {
                return Err(format!("{at} is outside {min} and {max}"));
            }
        }
        let text = value.as_str().unwrap_or("");
        let matches = |pattern: &str| {
            let pattern = Regex::new(pattern).map_err(|e| format!("{at}: {e}"))?;
            Ok::<_, String>(pattern.is_match(text))
        };
        let (is_one, what) = match part["format"].as_str() {
            None | Some("int64" | "uint64" | "float" | "double" | "unixtime") => (true, ""),
            Some("int32") => (
                value.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
                "a 32-bit number",
            ),
            Some("uuid") => (text.split('-').map(str::len).eq([8, 4, 4, 4, 12]), "a UUID"),
            Some("date") => (
                rfc3339_to_utc(&format!("{text}T00:00:00Z")).is_some(),
                "a date",
            ),
            Some("date-time") => (rfc3339_to_utc(text).is_some(), "a date with a time"),
            // As Prometheus writes it, `5m` or `1h30m`.
            Some("duration") => (matches(r"^(\d+(ms|[smhdwy]))+$")?, "a duration"),
            Some(other) => {
                return Err(format!(
                    "{at}: this checker does not know the format {other}"
                ))
            }
        };
        if !is_one {
            return Err(format!("{at} is not {what}"));
        }
        if let Some(pattern) = part["pattern"].as_str() {
            if !matches(pattern)? {
                return Err(format!("{at} does not match {pattern}"));
            }
        }
        for (i, item) in value.as_array().into_iter().flatten().enumerate() {
            if part["uniqueItems"] == true
                && value.as_array().is_some_and(|a| a[..i].contains(item))
            {
                return Err(format!("{at} has {item} twice"));
            }
            if let Some(items) = part.get("items") {
                self.check(items, item, &format!("{at}[{i}]"))?;
            }
        }
        Ok(())
    }
}

fn decoded(text: &str) -> String {
    urlencoding::decode(text).map_or_else(|_| text.to_string(), |decoded| decoded.into_owned())
}

pub fn parse_query(query: Option<&str>) -> Vec<(String, String)> {
    query
        .unwrap_or("")
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| part.split_once('=').unwrap_or((part, "")))
        .map(|(name, value)| (decoded(name), decoded(value)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::error::McpError;
    use crate::protocol::{register_tool, ToolAnnotations, ToolRegistry};
    use crate::test_support::{assert_answers, MarkedUpstream};
    use crate::tls::build_http_client;
    use crate::upstream::{send_json, CallKind, Good};
    use axum::http::Request;
    use serde_json::json;

    const UNIFI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../unifi-mcp/openapi");
    const ID: &str = "11111111-1111-4111-8111-111111111111";

    fn body() -> Value {
        json!({
            "name": "Rule", "enabled": false, "loggingEnabled": true,
            "action": { "type": "ALLOW", "allowReturnTraffic": true },
            "source": { "zoneId": ID, "trafficFilter": {
                "type": "IP_ADDRESS",
                "ipAddressFilter": { "type": "IP_ADDRESSES", "matchOpposite": false,
                    "items": [{ "type": "SUBNET", "value": "192.0.2.0/24" }] },
                "portFilter": { "type": "PORTS", "matchOpposite": false,
                    "items": [{ "type": "PORT_NUMBER_RANGE", "start": 80, "stop": 81 }] }
            } },
            "destination": { "zoneId": ID, "trafficFilter": {
                "type": "NETWORK",
                "networkFilter": { "matchOpposite": false, "networkIds": [ID] }
            } },
            "ipProtocolScope": { "ipVersion": "IPV4", "protocolFilter": {
                "type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": { "name": "TCP" }
            } }
        })
    }

    fn post(version: &str, body: Value) -> Result<(), String> {
        let path = format!("/proxy/network/integration/v1/sites/{ID}/firewall/policies");
        let request = Request::post(path).header(CONTENT_TYPE, "application/json");
        let (parts, ()) = request.body(()).unwrap().into_parts();
        let extract = format!("{UNIFI}/network-{version}.json");
        check_request(&extract, &parts, body.to_string().as_bytes())
    }

    /// One broken body per level of the format. Each must be refused at the place that is broken.
    #[test]
    fn broken_bodies_are_refused_on_every_level() {
        let items = "/source/trafficFilter/ipAddressFilter/items";
        let ports = "/source/trafficFilter/portFilter/items";
        let protocol = "/ipProtocolScope/protocolFilter";
        let cases = [
            ("/name", json!(""), "body.name"),
            ("/enabled", json!("yes"), "body.enabled"),
            (
                "/action",
                json!({ "type": "ALLOW" }),
                "allowReturnTraffic is missing",
            ),
            ("/action/type", json!("DROP"), "body.action.type: DROP"),
            (
                "/action",
                json!({ "type": "BLOCK", "allowReturnTraffic": true }),
                "allowReturnTraffic is not published",
            ),
            (
                "/source/zoneId",
                json!("zone-a"),
                "body.source.zoneId is not a UUID",
            ),
            (
                "/destination",
                json!({ "zoneId": ID, "portFilter": {} }),
                "body.destination.portFilter",
            ),
            (
                "/source/trafficFilter",
                json!({ "type": "PORT" }),
                "portFilter is missing",
            ),
            (
                "/source/trafficFilter",
                json!({ "type": "IP_ADDRESS" }),
                "ipAddressFilter is missing",
            ),
            (
                "/source/trafficFilter/ipAddressFilter/type",
                json!("SPECIFIC"),
                "SPECIFIC",
            ),
            (items, json!([]), "outside minItems"),
            (
                items,
                json!([{ "type": "SUBNET", "value": "a" }, { "type": "SUBNET", "value": "a" }]),
                "twice",
            ),
            (
                items,
                json!([{ "type": "SUBNET" }]),
                "items[0].value is missing",
            ),
            (items, json!(["192.0.2.1"]), "items[0].type is missing"),
            (
                ports,
                json!([{ "type": "PORT_NUMBER", "value": 65536 }]),
                "outside minimum",
            ),
            (
                ports,
                json!([{ "type": "PORT_NUMBER", "value": "443" }]),
                "not of type integer",
            ),
            (
                "/destination/trafficFilter/networkFilter/networkIds",
                json!(["any"]),
                "networkIds[0] is not a UUID",
            ),
            (
                protocol,
                json!({ "type": "TCP" }),
                "protocolFilter.type: TCP",
            ),
            (
                "/ipProtocolScope/protocolFilter/protocol/name",
                json!("tcp"),
                "protocol.name: tcp",
            ),
            ("/ipProtocolScope/ipVersion", json!("IPV5"), "IPV5"),
        ];
        for version in ["10.2.105", "11.1.65"] {
            assert_eq!(post(version, body()), Ok(()));
            for (place, broken, expected) in &cases {
                let mut body = body();
                *body.pointer_mut(place).unwrap() = broken.clone();
                let error = post(version, body).expect_err(place);
                assert!(error.contains(expected), "{place}: {error}");
            }
        }
        let mut icmp6 = body();
        icmp6["ipProtocolScope"]["protocolFilter"]["protocol"]["name"] = json!("ICMPV6");
        assert!(post("10.2.105", icmp6).unwrap_err().contains("ICMPV6"));
    }

    #[test]
    fn the_two_versions_differ_where_they_were_published_differently() {
        let mut body = body();
        body["reportFlowEnabled"] = json!(false);
        assert!(post("10.2.105", body.clone()).is_err());
        assert_eq!(post("11.1.65", body), Ok(()));
    }

    #[test]
    fn a_request_has_to_fit_every_version() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let folder = target.join(format!("openapi-check-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        for (version, calls) in [
            ("1", r#"{ "GET /both": {}, "GET /old": {} }"#),
            ("2", r#"{ "GET /both": {}, "GET /new": {} }"#),
        ] {
            let extract = format!(r#"{{ "paths": {calls} }}"#);
            std::fs::write(folder.join(format!("{version}.json")), extract).unwrap();
        }
        let refused = ["/both", "/old", "/new"].map(|path| {
            let (parts, ()) = Request::get(path).body(()).unwrap().into_parts();
            check_request(folder.to_str().unwrap(), &parts, b"").is_err()
        });
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(refused, [false, true, true]);
    }

    #[test]
    fn json_body_must_be_valid_and_published() {
        let check = |body: &[u8]| {
            let path = "/proxy/network/integration/v1/sites";
            let request = Request::get(path).header(CONTENT_TYPE, "application/json");
            let (parts, ()) = request.body(()).unwrap().into_parts();
            check_request(UNIFI, &parts, body)
        };
        assert_eq!(check(b""), Ok(()));
        assert!(check(b"null").unwrap_err().contains("takes no body"));
        assert!(check(b"{").unwrap_err().contains("malformed JSON"));
    }

    /// A small tool that asks for `url`, but never with the limit 0.
    async fn ask(url: Arc<String>, args: Value) -> Result<Value, McpError> {
        let limit = args["limit"].as_i64().unwrap_or(1);
        if limit == 0 {
            return Err(McpError::Validation("no".to_string()));
        }
        let request = build_http_client(None, 5)?.get(format!("{url}?limit={limit}"));
        send_json("demo", request, CallKind::Read, Good::default()).await?;
        Ok(json!({ "ok": true }))
    }

    /// The check only helps if a mistake in a tool or in a fake ends the test of the server.
    #[tokio::test]
    async fn a_mistake_is_not_only_found_but_also_heard() {
        let right: fn(&str) -> Value = |_| json!({ "data": [{ "id": "a" }] });
        let wrong: fn(&str) -> Value = |_| json!({ "data": [{ "color": "a" }] });
        for (path, limit, answer, said) in [
            ("sites", 200, right, ""),
            ("sites", 201, right, "HTTP 400"),
            ("cities", 200, right, "HTTP 400"),
            ("sites", 0, right, "never came through"),
            ("sites", 200, wrong, "answers with .data.color"),
        ] {
            let upstream = MarkedUpstream::spawn_checked(answer, &[], UNIFI, json!({})).await;
            let url = format!("{}/proxy/network/integration/v1/{path}", upstream.base);
            let (url, mut reg) = (Arc::new(url), ToolRegistry::new());
            let schema = json!({ "properties": { "limit": { "maximum": limit } } });
            let kind = ToolAnnotations::read_only();
            let tool = |url, args| Box::pin(ask(url, args)) as _;
            register_tool(&mut reg, &url, "demo", "", schema, kind, tool);
            let calls = [("demo", json!({}), None)];
            let test = async move { assert_answers(&reg, &upstream, &calls).await };
            let end = tokio::spawn(test).await.err().map(|end| end.into_panic());
            let end = end.map_or(String::new(), |end| *end.downcast::<String>().unwrap());
            assert_eq!(end.is_empty(), said.is_empty(), "{path} {limit}: {end}");
            assert!(end.contains(said), "{path} {limit}: {end}");
        }
    }

    #[test]
    fn a_rule_that_the_checker_does_not_know_is_an_error() {
        let check = Check {
            variants: &Value::Null,
            is_text: false,
        };
        for (schema, word) in [
            (json!({ "multipleOf": 5 }), "multipleOf"),
            (json!({ "format": "ipv4" }), "ipv4"),
        ] {
            let error = check.check(&schema, &json!("a"), "body").unwrap_err();
            assert!(error.contains(word), "{error}");
        }
    }
}
