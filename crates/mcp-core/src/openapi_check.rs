//! Test-only: checks requests against extracts of the published vendor API files.
//! The extracts come from `scripts/extract.py`.

use std::sync::OnceLock;

use serde_json::Value;

/// A schema that uses anything else is an error, so that no rule is skipped without a word.
const KNOWN: [&str; 32] = [
    "$ref",
    "additionalProperties",
    "allOf",
    "anyOf",
    "default",
    "discriminator",
    "enum",
    "exclusiveMaximum",
    "exclusiveMinimum",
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
    "readOnly",
    "required",
    "title",
    "type",
    "uniqueItems",
    "writeOnly",
    "const",
    "prefixItems",
    "unevaluatedProperties",
    "dependentRequired",
    "propertyNames",
];

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

/// The published format for the version that the fake gateway plays.
fn published(version: &str) -> &'static Value {
    static FORMATS: OnceLock<[Value; 2]> = OnceLock::new();
    let [v10, v11] = FORMATS.get_or_init(|| {
        [
            include_str!("../../unifi-mcp/openapi/network-10.2.105.json"),
            include_str!("../../unifi-mcp/openapi/network-11.1.65.json"),
        ]
        .map(|text| serde_json::from_str(text).expect("extract of the published file"))
    });
    if version.starts_with("10.") {
        v10
    } else {
        v11
    }
}

pub fn check_request(version: &str, req: &RecordedRequest) -> Result<(), String> {
    let format = published(version);
    let called = format!(
        "{} {}",
        req.method,
        req.path
            .strip_prefix("/proxy/network/integration")
            .ok_or_else(|| format!("{} is not a path of the Integration API", req.path))?
    );
    let call = published_call(format, &called)?;
    for name in call["required"].as_array().into_iter().flatten() {
        if !req.query.iter().any(|(sent, _)| name == sent.as_str()) {
            return Err(format!("query.{name} is missing"));
        }
    }
    for (name, text) in &req.query {
        let schema = call["query"]
            .get(name)
            .ok_or_else(|| format!("query.{name} is not published"))?;
        let value = query_value(schema, text);
        check(format, schema, &value, &format!("query.{name}"))?;
    }
    match (&call["body"], &req.body) {
        (Value::Null, None) => Ok(()),
        (Value::Null, Some(_)) => Err(format!("{called} takes no body")),
        (_, None) => Err(format!("{called} needs a body")),
        (schema, Some(body)) => check(format, schema, body, "body"),
    }
}

fn published_call<'a>(format: &'a Value, called: &str) -> Result<&'a Value, String> {
    format["paths"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(template, _)| fits(template, called))
        .min_by_key(|(template, _)| template.matches('{').count())
        .map(|(_, call)| call)
        .ok_or_else(|| format!("{called} is not a published call"))
}

/// An answer with every published field. A value is the name of its field, a list has one entry.
pub fn example_answer(version: &str, path: &str) -> Value {
    let call = published_call(published(version), &format!("GET {path}")).unwrap();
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

fn fits(template: &str, called: &str) -> bool {
    let (t, c) = (template.split('/'), called.split('/'));
    t.clone().count() == c.clone().count()
        && t.zip(c)
            .all(|(t, c)| t == c || (t.starts_with('{') && !c.is_empty()))
}

fn schema_type(part: &Value) -> &str {
    match &part["type"] {
        Value::String(kind) => kind,
        Value::Array(kinds) => kinds
            .iter()
            .filter_map(Value::as_str)
            .find(|kind| *kind != "null")
            .unwrap_or(""),
        _ => "",
    }
}

fn type_allows(part: &Value, name: &str) -> bool {
    match &part["type"] {
        Value::String(kind) => kind == name,
        Value::Array(kinds) => kinds.iter().any(|kind| kind == name),
        _ => false,
    }
}

fn query_value(schema: &Value, text: &str) -> Value {
    match schema_type(schema) {
        "integer" | "number" => serde_json::from_str(text).unwrap_or(Value::from(text)),
        "boolean" => match text {
            "true" | "1" => Value::Bool(true),
            "false" | "0" => Value::Bool(false),
            _ => Value::from(text),
        },
        "array" => {
            let items: Vec<Value> = text
                .split(',')
                .filter(|part| !part.is_empty())
                .map(|part| query_value(&schema["items"], part))
                .collect();
            Value::Array(items)
        }
        _ => Value::from(text),
    }
}

fn check(format: &Value, schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    if let Some(variants) = schema["oneOf"]
        .as_array()
        .or_else(|| schema["anyOf"].as_array())
    {
        if variants
            .iter()
            .any(|variant| check(format, variant, value, at).is_ok())
        {
            return Ok(());
        }
        return Err(format!("{at} matches none of the published variants"));
    }
    let mut parts = Vec::new();
    collect(format, schema, value, at, &mut parts)?;
    for part in &parts {
        check_limits(format, part, value, at)?;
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
            check(format, schema, child, &at)?;
        }
    }
    Ok(())
}

/// Everything that applies to `value`: the schema, what it refers to, its `allOf` parts, and the
/// variant that its discriminator names.
fn collect<'a>(
    format: &'a Value,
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
    let mut named = |reference: &str| {
        let name = reference.rsplit('/').next().unwrap_or("");
        let schema = format["schemas"]
            .get(name)
            .ok_or_else(|| format!("{at}: {reference} is not in the extract"))?;
        collect(format, schema, value, at, parts)
    };
    if let Some(reference) = schema["$ref"].as_str() {
        named(reference)?;
    }
    if let Some(discriminator) = schema.get("discriminator") {
        let field = discriminator["propertyName"].as_str().unwrap_or("");
        let tag = value.get(field).and_then(Value::as_str);
        let tag = tag.ok_or_else(|| format!("{at}.{field} is missing"))?;
        let variant = discriminator["mapping"].get(tag).and_then(Value::as_str);
        named(variant.ok_or_else(|| format!("{at}.{field}: {tag} is not published"))?)?;
    }
    for part in schema["allOf"].as_array().into_iter().flatten() {
        collect(format, part, value, at, parts)?;
    }
    Ok(())
}

fn check_limits(format: &Value, part: &Value, value: &Value, at: &str) -> Result<(), String> {
    if value.is_null() && (part["nullable"] == true || type_allows(part, "null")) {
        return Ok(());
    }
    let kind = schema_type(part);
    let fits = match kind {
        "" => true,
        "array" => value.is_array(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "object" => value.is_object(),
        "string" => value.is_string(),
        "null" => value.is_null(),
        _ => false,
    };
    if !fits {
        return Err(format!("{at} is not of type {kind}"));
    }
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
    let parts_of_text = |mark: char| -> Vec<usize> {
        let text = value.as_str().unwrap_or("");
        text.split(mark).map(str::len).collect()
    };
    match part["format"].as_str() {
        None
        | Some(
            "int32" | "int64" | "uint64" | "double" | "float" | "date-time" | "duration" | "uri"
            | "email" | "byte" | "binary" | "password" | "hostname" | "ipv4" | "ipv6" | "unixtime",
        ) => {}
        Some(other) if other.starts_with("pve-") || other == "CIDR" || other == "mac-address" => {}
        Some("uuid") if parts_of_text('-') == [8, 4, 4, 4, 12] => {}
        Some("date") if parts_of_text('-') == [4, 2, 2] => {}
        Some("uuid") => return Err(format!("{at} is not a UUID")),
        Some("date") => return Err(format!("{at} is not a date")),
        Some(other) => {
            return Err(format!(
                "{at}: this checker does not know the format {other}"
            ))
        }
    }
    for (i, item) in value.as_array().into_iter().flatten().enumerate() {
        if part["uniqueItems"] == true && value.as_array().is_some_and(|a| a[..i].contains(item)) {
            return Err(format!("{at} has {item} twice"));
        }
        if let Some(items) = part.get("items") {
            check(format, items, item, &format!("{at}[{i}]"))?;
        }
    }
    Ok(())
}

/// The extract of one vendor, loaded once.
pub fn extract(name: &str) -> &'static Value {
    static HETZNER: OnceLock<Value> = OnceLock::new();
    static ADGUARD: OnceLock<Value> = OnceLock::new();
    static EVCC: OnceLock<Value> = OnceLock::new();
    static IMMICH: OnceLock<Value> = OnceLock::new();
    static NEXTCLOUD: OnceLock<Value> = OnceLock::new();
    static PROMETHEUS: OnceLock<Value> = OnceLock::new();
    static PROXMOX: OnceLock<Value> = OnceLock::new();
    static PAPERLESS: OnceLock<Value> = OnceLock::new();
    let load =
        |text: &'static str| serde_json::from_str(text).expect("extract of the published file");
    match name {
        "hetzner" => {
            HETZNER.get_or_init(|| load(include_str!("../../hetzner-mcp/openapi/cloud.json")))
        }
        "adguard" => ADGUARD
            .get_or_init(|| load(include_str!("../../adguard-mcp/openapi/adguard-1.0.3.json"))),
        "evcc" => {
            EVCC.get_or_init(|| load(include_str!("../../evcc-mcp/openapi/evcc-0.321.1.json")))
        }
        "immich" => IMMICH
            .get_or_init(|| load(include_str!("../../immich-mcp/openapi/immich-1.132.3.json"))),
        "nextcloud" => NEXTCLOUD.get_or_init(|| {
            load(include_str!(
                "../../nextcloud-mcp/openapi/nextcloud-35.0.4.json"
            ))
        }),
        "prometheus" => PROMETHEUS.get_or_init(|| {
            load(include_str!(
                "../../metrics-mcp/openapi/prometheus-3.17.0.json"
            ))
        }),
        "proxmox" => {
            PROXMOX.get_or_init(|| load(include_str!("../../proxmox-mcp/openapi/pve-9.3.1.json")))
        }
        "paperless" => PAPERLESS.get_or_init(|| {
            load(include_str!(
                "../../paperless-mcp/openapi/paperless-3.6.3.json"
            ))
        }),
        other => panic!("no extract named {other}"),
    }
}

/// Check path, query and body against one extract. `prefix` is stripped from the request path.
pub fn check_against(name: &str, prefix: &str, req: &RecordedRequest) -> Result<(), String> {
    let format = extract(name);
    let mut path = req
        .path
        .strip_prefix(prefix)
        .unwrap_or(req.path.as_str())
        .to_string();
    if name == "nextcloud" {
        path = path.replacen("/ocs/v1.php/", "/ocs/v2.php/", 1);
    }
    let called = format!("{} {path}", req.method);
    let call = published_call(format, &called)?;
    for required in call["required"].as_array().into_iter().flatten() {
        if !req.query.iter().any(|(sent, _)| required == sent.as_str()) {
            return Err(format!("query.{required} is missing"));
        }
    }
    for (param, text) in &req.query {
        if name == "nextcloud" && param == "format" {
            continue; // OCS asks for JSON with this standard parameter; the OpenAPI file leaves it out.
        }
        let schema = call["query"]
            .get(param)
            .ok_or_else(|| format!("query.{param} is not published"))?;
        check(
            format,
            schema,
            &query_value(schema, text),
            &format!("query.{param}"),
        )?;
    }
    match (&call["body"], &req.body) {
        (Value::Null, None) => Ok(()),
        (Value::Null, Some(body)) if body.as_object().is_some_and(|o| o.is_empty()) => Ok(()),
        (Value::Null, Some(_)) => Err(format!("{called} takes no body")),
        (schema, None)
            if schema["required"]
                .as_array()
                .is_none_or(|required| required.is_empty()) =>
        {
            Ok(())
        }
        (_, None) => Err(format!("{called} needs a body")),
        (schema, Some(body)) => check(format, schema, &coerce_body(schema, body), "body"),
    }
}

/// JSON body, or a form body as an object of strings.
fn coerce_body(schema: &Value, body: &Value) -> Value {
    let Some(fields) = body.as_object() else {
        return body.clone();
    };
    let props = schema["properties"].as_object();
    let mut out = serde_json::Map::new();
    for (name, value) in fields {
        let coerced = match (props.and_then(|p| p.get(name)), value.as_str()) {
            (Some(field), Some(text)) => query_value(field, text),
            _ => value.clone(),
        };
        out.insert(name.clone(), coerced);
    }
    Value::Object(out)
}

pub fn parse_body(bytes: &[u8]) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
        return Some(value);
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.contains('=') {
        return None;
    }
    let mut map = serde_json::Map::new();
    for (name, value) in parse_query(Some(text)) {
        map.insert(name, Value::from(value));
    }
    Some(Value::Object(map))
}

pub fn parse_query(query: Option<&str>) -> Vec<(String, String)> {
    let decode = |text: &str| {
        urlencoding::decode(text).map_or_else(|_| text.to_string(), |decoded| decoded.into_owned())
    };
    query
        .unwrap_or("")
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| part.split_once('=').unwrap_or((part, "")))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
        check_request(
            version,
            &RecordedRequest {
                method: "POST".to_string(),
                path: format!("/proxy/network/integration/v1/sites/{ID}/firewall/policies"),
                query: Vec::new(),
                body: Some(body),
            },
        )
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
}
