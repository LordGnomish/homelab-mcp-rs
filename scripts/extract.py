#!/usr/bin/env python3
"""Makes the extracts that the tests check requests against.

Each vendor file is pinned by SHA-256. The repository keeps only what a client has to know:
paths, field names, types and limits. Descriptions and examples are left out. A vendor file
or its texts is stored only when its licence allows it; today none of these files is stored.

  extract.py           write the extracts
  extract.py --check   exit 1 if a stored extract no longer matches the published file
"""

import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
METHODS = ("get", "post", "put", "patch", "delete", "propfind", "mkcol", "move")
TEXT = ("description", "example")
OTHER_TEXT = TEXT + (
    "examples",
    "summary",
    "externalDocs",
    "xml",
    "deprecated",
    "verbose_description",
    "typetext",
)
# UniFi stays first and unchanged: same URLs, same hashes, same extract shape.
# developer.ui.com Network OpenAPI, versions 10.2.105 and 11.1.65, files kept as in R2.
UNIFI = {
    "10.2.105": "ab692ddf7b0e3a1fc7b3a2155c68c607d73189f862ef64a35e9433899433ae29",
    "11.1.65": "3fd67953a10915da26e6d6b9f2ce82a719fe6a00cff95e9d121478b378054b84",
}


def facts(node, names=False, skip=TEXT):
    """The node without its texts. Inside `properties` every key is the name of a field."""
    if isinstance(node, dict):
        return {
            k: facts(v, k == "properties", skip) for k, v in node.items() if names or k not in skip
        }
    return [facts(v, skip=skip) for v in node] if isinstance(node, list) else node


def references(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref":
                yield value
            elif key == "mapping":
                yield from value.values()
            else:
                yield from references(value)
    elif isinstance(node, list):
        for value in node:
            yield from references(value)


def answer_fields(schemas, node, path="", seen=()):
    """The names of all single values in an answer. A list has `[]` behind its name."""
    if not isinstance(node, dict):
        return {path} if path else set()
    ref = node.get("$ref", "").rsplit("/", 1)[-1]
    if ref and ref in seen:
        return set()  # a variant refers back to its base
    parts = [schemas[ref]] if ref and ref in schemas else node.get("allOf", [])
    parts = parts + [
        {"$ref": variant} for variant in node.get("discriminator", {}).get("mapping", {}).values()
    ]
    names = set().union(*(answer_fields(schemas, part, path, (*seen, ref)) for part in parts))
    if "items" in node:
        names |= answer_fields(schemas, node["items"], path + "[]", seen)
    for name, child in node.get("properties", {}).items():
        names |= answer_fields(schemas, child, f"{path}.{name}".lstrip("."), seen)
    return {n for n in names if not any(o.startswith((n + ".", n + "[")) for o in names)} or {path}


def extract_unifi(version, published):
    paths, schemas, todo = {}, {}, []
    for path, item in published["paths"].items():
        for method in METHODS:
            if method not in item:
                continue
            call = item[method]
            body = call.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
            asked = [p for p in call.get("parameters", []) if p["in"] == "query"]
            query = {p["name"]: facts(p["schema"]) for p in asked}
            required = sorted(p["name"] for p in asked if p.get("required"))
            paths[f"{method.upper()} {path}"] = {"body": facts(body), "query": query, "required": required}
            todo += references([facts(body), query])
            if method == "get":
                answer = call["responses"]["200"]["content"]["application/json"]["schema"]
                names = answer_fields(published["components"]["schemas"], answer)
                paths[f"GET {path}"]["answer"] = sorted(names)
    while todo:
        name = todo.pop().rsplit("/", 1)[-1]
        if name not in schemas:
            schemas[name] = facts(published["components"]["schemas"][name])
            todo += references(schemas[name])
    return dump(version, paths, schemas)


def dump(version, paths, schemas, extra=None):
    parts = [f'"version": {json.dumps(version)}']
    if extra:
        for key, value in extra.items():
            parts.append(f"{json.dumps(key)}: {json.dumps(value)}")
    for title, group in (("paths", paths), ("schemas", schemas)):
        lines = [f"  {json.dumps(k)}: {json.dumps(v, sort_keys=True)}" for k, v in sorted(group.items())]
        parts.append(f'"{title}": {{\n' + ",\n".join(lines) + "\n }")
    return "{\n " + ",\n ".join(parts) + "\n}\n"


def fetch(url):
    with urllib.request.urlopen(url, timeout=90) as answer:
        return answer.read()


def load_doc(raw, url):
    text = raw.decode("utf-8")
    if url.endswith((".yaml", ".yml")):
        return yaml.safe_load(text)
    return json.loads(text)


def resolve_ref(doc, ref, extra_docs):
    if ref.startswith("#/"):
        node = doc
        for part in ref[2:].split("/"):
            node = node[part]
        return node
    if "#/" in ref:
        file, pointer = ref.split("#/", 1)
        other = extra_docs.get(file) or extra_docs.get(file.lstrip("./"))
        if other is None:
            raise SystemExit(f"cannot resolve {ref}")
        node = other
        for part in pointer.split("/"):
            node = node[part]
        return node
    raise SystemExit(f"cannot resolve {ref}")


def deref(doc, node, extra_docs, seen=()):
    if isinstance(node, list):
        return [deref(doc, item, extra_docs, seen) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node and len(node) == 1:
        ref = node["$ref"]
        if ref in seen:
            return node
        try:
            target = resolve_ref(doc, ref, extra_docs)
        except (KeyError, SystemExit):
            return node
        return deref(doc, target, extra_docs, (*seen, ref))
    return {k: deref(doc, v, extra_docs, seen) for k, v in node.items()}


def body_schema(call, doc, extra_docs):
    body = call.get("requestBody")
    if not body:
        return None
    body = deref(doc, body, extra_docs)
    content = body.get("content") or {}
    for kind in (
        "application/json",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
    ):
        if kind in content and "schema" in content[kind]:
            return facts(deref(doc, content[kind]["schema"], extra_docs), skip=OTHER_TEXT)
    return None


def collect_schemas(doc, extra_docs, seeds):
    schemas, todo = {}, list(seeds)
    components = (doc.get("components") or {}).get("schemas") or {}
    while todo:
        ref = todo.pop()
        name = ref.rsplit("/", 1)[-1]
        if name in schemas:
            continue
        if "#/" in ref and not ref.startswith("#/"):
            node = resolve_ref(doc, ref, extra_docs)
        elif name in components:
            node = components[name]
        else:
            found = None
            for other in extra_docs.values():
                found = ((other.get("components") or {}).get("schemas") or {}).get(name)
                if found is not None:
                    break
            if found is None:
                continue
            node = found
        schemas[name] = facts(node, skip=OTHER_TEXT)
        todo += list(references(schemas[name]))
    return schemas


def extract_openapi(version, doc, extra_docs, answers=True):
    paths, todo = {}, []
    path_params = {}
    for path, item in (doc.get("paths") or {}).items():
        shared = [deref(doc, p, extra_docs) for p in item.get("parameters", [])]
        for method in METHODS:
            if method not in item:
                continue
            call = deref(doc, item[method], extra_docs)
            asked = shared + [deref(doc, p, extra_docs) for p in call.get("parameters", [])]
            query = {}
            required = []
            for param in asked:
                if param.get("in") != "query":
                    continue
                schema = facts(deref(doc, param.get("schema") or {}, extra_docs), skip=OTHER_TEXT)
                query[param["name"]] = schema
                if param.get("required"):
                    required.append(param["name"])
            body = body_schema(call, doc, extra_docs)
            entry = {"body": body, "query": query, "required": sorted(set(required))}
            if answers and method == "get":
                responses = call.get("responses") or {}
                ok = responses.get("200") or responses.get("201") or {}
                content = (ok.get("content") or {}) if isinstance(ok, dict) else {}
                schema = None
                for kind in ("application/json", "application/json; charset=UTF-8"):
                    if kind in content:
                        schema = content[kind].get("schema")
                        break
                if schema is not None:
                    names = answer_fields(
                        (doc.get("components") or {}).get("schemas") or {},
                        deref(doc, schema, extra_docs),
                    )
                    entry["answer"] = sorted(n for n in names if n)
            paths[f"{method.upper()} {path}"] = entry
            todo += list(references([body, query]))
        path_params[path] = shared
    schemas = collect_schemas(doc, extra_docs, todo)
    return dump(version, paths, schemas)


def proxmox_type(node):
    kind = node.get("type", "string")
    mapping = {
        "boolean": "boolean",
        "integer": "integer",
        "number": "number",
        "string": "string",
        "array": "array",
        "object": "object",
    }
    schema = {"type": mapping.get(kind, "string")}
    for key in ("minimum", "maximum", "minLength", "maxLength", "enum", "default", "format"):
        if key in node and key != "format":
            schema[key] = node[key]
        elif key == "format" and isinstance(node.get("format"), str):
            schema["format"] = node["format"]
    if "items" in node:
        schema["items"] = proxmox_type(node["items"]) if isinstance(node["items"], dict) else {"type": "string"}
    if node.get("enum"):
        schema["enum"] = node["enum"]
    return schema


def extract_proxmox(version, raw):
    text = raw.decode("utf-8")
    roots, _ = json.JSONDecoder().raw_decode(text[text.index("[") :])
    paths = {}

    def walk(nodes):
        for node in nodes:
            path = node.get("path")
            info = node.get("info") or {}
            for method, call in info.items():
                params = (call.get("parameters") or {}).get("properties") or {}
                query, body, required = {}, {}, []
                path_names = {part[1:-1] for part in path.split("/") if part.startswith("{")}
                for name, spec in params.items():
                    if name in path_names:
                        continue
                    schema = proxmox_type(spec)
                    optional = spec.get("optional") in (1, "1", True)
                    if method.upper() in ("GET", "DELETE"):
                        query[name] = schema
                        if not optional:
                            required.append(name)
                    else:
                        body[name] = schema
                        if not optional:
                            required.append(name)
                entry = {
                    "body": {"type": "object", "properties": body, "required": sorted(required)}
                    if method.upper() not in ("GET", "DELETE") and body
                    else None,
                    "query": query if method.upper() in ("GET", "DELETE") else {},
                    "required": sorted(required) if method.upper() in ("GET", "DELETE") else [],
                }
                paths[f"{method.upper()} {path}"] = entry
            walk(node.get("children") or [])

    walk(roots)
    return dump(version, paths, {})


def write_or_check(stored, text, stale, check):
    stored.parent.mkdir(parents=True, exist_ok=True)
    if not check:
        stored.write_text(text, encoding="utf-8")
    elif not stored.exists() or stored.read_text(encoding="utf-8") != text:
        stale.append(str(stored.relative_to(ROOT)))


def pinned(url, sha256):
    raw = fetch(url)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != sha256:
        sys.exit(f"{url} is not the file that was reviewed ({digest})")
    return raw


def main():
    check = "--check" in sys.argv
    stale = []

    for version, sha256 in UNIFI.items():
        url = f"https://developer.ui.com/network/v{version}/openapi.json"
        raw = pinned(url, sha256)
        text = extract_unifi(version, json.loads(raw))
        stored = ROOT / "crates" / "unifi-mcp" / "openapi" / f"network-{version}.json"
        write_or_check(stored, text, stale, check)

    vendors = [
        {
            # Hetzner Cloud OpenAPI, file date 2026-12-18, fetched 2026-12-24.
            "name": "hetzner",
            "version": "2026-12-18",
            "url": "https://docs.hetzner.cloud/cloud.spec.json",
            "sha256": "e0d3fd939e2594d3f68a599f9f8776eea873a9b16e591e19e58ed07c132a83e4",
            "out": ROOT / "crates" / "hetzner-mcp" / "openapi" / "cloud.json",
        },
        {
            # AdGuard Home v1.0.3 openapi/openapi.yaml, fetched 2026-12-24.
            "name": "adguard",
            "version": "1.0.3",
            "url": "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/v1.0.3/openapi/openapi.yaml",
            "sha256": "26d66deefe2947875e62a701d61c8272c262f660e243b1a713fa627db0c83af0",
            "out": ROOT / "crates" / "adguard-mcp" / "openapi" / "adguard-1.0.3.json",
        },
        {
            # evcc 0.321.1 server/openapi.yaml and openapi.state.yaml, fetched 2026-12-24.
            "name": "evcc",
            "version": "0.321.1",
            "url": "https://raw.githubusercontent.com/evcc-io/evcc/0.321.1/server/openapi.yaml",
            "sha256": "89bdd830926b3454f9152d1bf9128d67df47a31fe4eee16c5061ea1068442727",
            "extra": {
                "./openapi.state.yaml": (
                    "https://raw.githubusercontent.com/evcc-io/evcc/0.321.1/server/openapi.state.yaml",
                    "9800b1296b8d519e5cb20fce5f357a372fdae955f756b24a9449c7904cd85443",
                )
            },
            "out": ROOT / "crates" / "evcc-mcp" / "openapi" / "evcc-0.321.1.json",
        },
        {
            # Immich v1.132.3 open-api/immich-openapi-specs.json, fetched 2026-12-24.
            "name": "immich",
            "version": "1.132.3",
            "url": "https://raw.githubusercontent.com/immich-app/immich/v1.132.3/open-api/immich-openapi-specs.json",
            "sha256": "1765e2f416db74adebe952bb6f09f416e379143419c4ebb3d1d34262d743d40f",
            "out": ROOT / "crates" / "immich-mcp" / "openapi" / "immich-1.132.3.json",
        },
        {
            # Nextcloud Server v35.0.4 openapi.json, fetched 2026-12-24.
            "name": "nextcloud",
            "version": "35.0.4",
            "url": "https://raw.githubusercontent.com/nextcloud/server/v35.0.4/openapi.json",
            "sha256": "1559ab5b713c907bbea564743e09f322d5658f38e5d3bf68ec0e2ea49fd808c6",
            "out": ROOT / "crates" / "nextcloud-mcp" / "openapi" / "nextcloud-35.0.4.json",
        },
        {
            # Prometheus v3.17.0 web/api/v1 OpenAPI golden file, fetched 2026-12-24.
            "name": "prometheus",
            "version": "3.17.0",
            "url": "https://raw.githubusercontent.com/prometheus/prometheus/v3.17.0/web/api/v1/testdata/openapi_3.1_golden.yaml",
            "sha256": "d1dd085c365db9b550a0fc9b9fcac8cd6eadaf58df655c1d72b52ac5c60610e4",
            "out": ROOT / "crates" / "metrics-mcp" / "openapi" / "prometheus-3.17.0.json",
        },
    ]

    # Paperless-ngx 3.6.3 serves its OpenAPI at /api/schema/?format=json and publishes no file
    # in git. Dump that answer from the official image, then point PAPERLESS_SCHEMA at it.
    # SHA-256 of the dump taken on 2026-12-24.
    paperless = Path(os.environ.get("PAPERLESS_SCHEMA", "/tmp/paperless-schema.json"))
    paperless_sha = "8356dc1589833f9bc2fc5491e5c9490e06fb2dcda7239417108b223e486da8d2"
    if paperless.exists():
        vendors.append(
            {
                "name": "paperless",
                "version": "3.6.3",
                "local": paperless,
                "sha256": paperless_sha,
                "out": ROOT / "crates" / "paperless-mcp" / "openapi" / "paperless-3.6.3.json",
            }
        )
    elif check:
        stored = ROOT / "crates" / "paperless-mcp" / "openapi" / "paperless-3.6.3.json"
        if not stored.exists():
            stale.append(str(stored.relative_to(ROOT)))

    for vendor in vendors:
        extra_docs = {}
        if "local" in vendor:
            raw = vendor["local"].read_bytes()
            if hashlib.sha256(raw).hexdigest() != vendor["sha256"]:
                sys.exit(f"{vendor['local']} is not the file that was reviewed")
            doc = load_doc(raw, str(vendor["local"]))
        else:
            raw = pinned(vendor["url"], vendor["sha256"])
            doc = load_doc(raw, vendor["url"])
        for key, (url, sha256) in vendor.get("extra", {}).items():
            extra_docs[key] = load_doc(pinned(url, sha256), url)
        text = extract_openapi(vendor["version"], doc, extra_docs)
        write_or_check(vendor["out"], text, stale, check)

    # Proxmox VE 9.3.1 api-viewer/apidoc.js, fetched 2026-12-24.
    proxmox_url = "https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js"
    proxmox_sha = "172b34839ab65da9e57df6f7738f6cb0aae44f4ebaff683cd987348708304ea2"
    raw = pinned(proxmox_url, proxmox_sha)
    text = extract_proxmox("9.3.1", raw)
    write_or_check(
        ROOT / "crates" / "proxmox-mcp" / "openapi" / "pve-9.3.1.json",
        text,
        stale,
        check,
    )

    if stale:
        sys.exit("run extract.py again: " + ", ".join(stale))


if __name__ == "__main__":
    main()
