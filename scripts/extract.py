#!/usr/bin/env python3
"""Makes the extracts that the tests check requests against: crates/<server>/openapi/<name>.json.

A vendor publishes its API file under a licence of its own or under none. So this repository keeps only
what a client has to know about the calls that a server makes: names, types and limits, and the names of
the fields in an answer. No text of a vendor is stored. This project is not affiliated with any of them.

  scripts/extract.py [--check] [NAME ...]        needs PyYAML

NAME is a part of a name in SOURCES, for example `evcc`. Without one the script makes all extracts. With
--check it writes nothing and only compares.

An extract is its own list of calls. For one more call add the line `"GET /path": {},` to it and run the
script. For a new version of a vendor copy its extract and add it to SOURCES. What a vendor serves but does
not publish stands in `unpublished.json` next to the extracts. That file is written by hand.
"""

import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urldefrag, urljoin

import yaml

CRATES = Path(__file__).resolve().parents[1] / "crates"
GITHUB = "https://raw.githubusercontent.com"
SITE_MANAGER = {
    "https://developer.ui.com/site-manager/v1.0.0/openapi.json":
        "bd780d49e00ddd114871e69ec1cabdd31c2fd2963a37386be0a1f9809d25ac7a",
}
# What stands before the paths of an API, and its file with the SHA-256. A second file is one that the
# first refers to. The addresses of Hetzner and Proxmox have no version. When their file changes, look at
# what is new before you change the hash.
SOURCES = {
    "adguard-mcp/openapi/adguard-1.0.3": {"/control": {
        f"{GITHUB}/AdguardTeam/AdGuardHome/v1.0.3/openapi/openapi.yaml":
            "26d66deefe2947875e62a701d61c8272c262f660e243b1a713fa627db0c83af0",
    }},
    "evcc-mcp/openapi/evcc-0.320.0": {"/api": {
        f"{GITHUB}/evcc-io/evcc/0.320.0/server/openapi.yaml":
            "8fcc7dbf60fdcef2686033ec24592944b78ba7c8f5fd09b357c86ee52ecde4d1",
        f"{GITHUB}/evcc-io/evcc/0.320.0/server/openapi.state.yaml":
            "2def49d6ec787f307d6045f32160c37eca31f64e4c32a75ce11e89ceba0dabd9",
    }},
    "evcc-mcp/openapi/evcc-0.321.1": {"/api": {
        f"{GITHUB}/evcc-io/evcc/0.321.1/server/openapi.yaml":
            "89bdd830926b3454f9152d1bf9128d67df47a31fe4eee16c5061ea1068442727",
        f"{GITHUB}/evcc-io/evcc/0.321.1/server/openapi.state.yaml":
            "9800b1296b8d519e5cb20fce5f357a372fdae955f756b24a9449c7904cd85443",
    }},
    # The setting HETZNER_API_BASE has the `/v1`.
    "hetzner-mcp/openapi/cloud-2026-12-18": {"": {
        "https://docs.hetzner.cloud/cloud.spec.json":
            "e0d3fd939e2594d3f68a599f9f8776eea873a9b16e591e19e58ed07c132a83e4",
    }},
    "immich-mcp/openapi/immich-3.0.0": {"/api": {
        f"{GITHUB}/immich-app/immich/v3.0.0/open-api/immich-openapi-specs.json":
            "e25aac88a66b29d1210c54d0f91d5df824f09a02cf46ff875b70afd6d1b9db7b",
    }},
    "immich-mcp/openapi/immich-4.0.1": {"/api": {
        f"{GITHUB}/immich-app/immich/v4.0.1/open-api/immich-openapi-specs.json":
            "0ad178d842822139454cb090306adf03581d6fb9b7673744ec6aa78131a7eec2",
    }},
    "metrics-mcp/openapi/prometheus-3.17.0": {"/api/v1": {
        f"{GITHUB}/prometheus/prometheus/v3.17.0/web/api/v1/testdata/openapi_3.1_golden.yaml":
            "d1dd085c365db9b550a0fc9b9fcac8cd6eadaf58df655c1d72b52ac5c60610e4",
    }},
    "nextcloud-mcp/openapi/nextcloud-35.0.4": {"": {
        f"{GITHUB}/nextcloud/server/v35.0.4/openapi.json":
            "1559ab5b713c907bbea564743e09f322d5658f38e5d3bf68ec0e2ea49fd808c6",
    }},
    # Paperless-ngx publishes no file, but version 3.6.3 answers /api/schema/?format=json with it. Save
    # that answer as paperless-schema.json in the folder where you run this script.
    "paperless-mcp/openapi/paperless-3.6.3": {"": {
        Path("paperless-schema.json").absolute().as_uri():
            "8356dc1589833f9bc2fc5491e5c9490e06fb2dcda7239417108b223e486da8d2",
    }},
    "proxmox-mcp/openapi/pve-9.3.1": {"/api2/json": {
        "https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js":
            "172b34839ab65da9e57df6f7738f6cb0aae44f4ebaff683cd987348708304ea2",
    }},
    "unifi-mcp/openapi/network-10.2.105": {"": SITE_MANAGER, "/proxy/network/integration": {
        "https://developer.ui.com/network/v10.2.105/openapi.json":
            "ab692ddf7b0e3a1fc7b3a2155c68c607d73189f862ef64a35e9433899433ae29",
    }},
    "unifi-mcp/openapi/network-11.1.65": {"": SITE_MANAGER, "/proxy/network/integration": {
        "https://developer.ui.com/network/v11.1.65/openapi.json":
            "3fd67953a10915da26e6d6b9f2ce82a719fe6a00cff95e9d121478b378054b84",
    }},
}
# Texts, and words that are no rule for a request. Every other word stays, and the checker refuses one
# that it does not know. `additionalProperties` allows free names. No tool sends one, so the checker
# takes only the published names.
DROPPED = (
    "additionalProperties", "default", "deprecated", "description", "example", "examples",
    "externalDocs", "format_description", "readOnly", "title", "typetext", "verbose_description",
    "writeOnly", "xml",
)


class Yaml(yaml.SafeLoader):
    """In YAML 1.2 `off` is a word. PyYAML makes false of it."""

    yaml_implicit_resolvers = {
        first: [rule for rule in rules if first in "tTfF" or not rule[0].endswith(":bool")]
        for first, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


def load(url, sha256):
    with urllib.request.urlopen(url, timeout=90) as answer:
        raw = answer.read()
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError(f"{url} is not the file that was reviewed")
    if url.endswith(".js"):
        return proxmox(raw.decode())
    return json.loads(raw) if url.endswith(".json") else yaml.load(raw, Yaml)


def proxmox(script):
    """The data of the API viewer as an OpenAPI file. Proxmox VE takes a form, with 1 and 0 for yes and
    no. The names of its formats are left out, because nothing says what they mean."""
    nodes, _ = json.JSONDecoder().raw_decode(script[script.index("["):])
    paths = {}
    while nodes:
        node = nodes.pop()
        nodes += node.get("children", [])
        for method, call in node.get("info", {}).items():
            parameters, fields, needed = [], {}, []
            for name, rule in ((call.get("parameters") or {}).get("properties") or {}).items():
                is_needed = not rule.pop("optional", 0)
                schema = {word: value for word, value in rule.items() if word != "format"}
                if rule["type"] == "boolean":
                    schema = {"type": "integer", "enum": [0, 1]}
                in_path = f"{{{name}}}" in node["path"]
                if in_path or method in ("GET", "DELETE"):
                    given = {"in": "path" if in_path else "query", "name": name, "schema": schema}
                    parameters.append({**given, "required": is_needed})
                else:
                    fields[name] = schema
                    needed += [name] if is_needed else []
            form = {"type": "object", "properties": fields}
            form |= {"required": needed} if needed else {"nullable": True}
            body = {"content": {"application/x-www-form-urlencoded": {"schema": form}}}
            paths.setdefault(node["path"], {})[method.lower()] = {
                "parameters": parameters, "requestBody": body if fields else {},
            }
    return {"paths": paths}


def extract(calls, sources):
    paths, schemas = {}, {}

    def facts(node, url, is_name=False):
        """The node without DROPPED, and with the parts that it refers to in their places."""
        if isinstance(node, list):
            return [facts(entry, url) for entry in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            url, place = urldefrag(urljoin(url, node["$ref"]))
            part = docs[url]
            for key in place.strip("/").split("/"):
                part = part[key.replace("~1", "/")]
            return facts({**part, **{k: v for k, v in node.items() if k != "$ref"}}, url)
        return {
            key: facts(value, url, key in ("properties", "mapping"))
            for key, value in node.items()
            if is_name or not (key in DROPPED or key.startswith("x-"))
        }

    def names(node, path="", seen=()):
        """The names of all single values in an answer. A list has `[]` behind its name."""
        variants = set(node.get("discriminator", {}).get("mapping", {}).values()) - set(seen)
        parts = node.get("allOf", []) + [facts({"$ref": ref}, main) for ref in variants]
        found = set().union(*(names(part, path, (*seen, *variants)) for part in parts))
        if "items" in node:
            found |= names(node["items"], path + "[]", seen)
        for name, child in node.get("properties", {}).items():
            found |= names(child, f"{path}.{name}".lstrip("."), seen)
        return {n for n in found if not any(o.startswith((n + ".", n + "[")) for o in found)} or {path}

    for prefix, files in sources.items():
        docs = {url: load(url, sha256) for url, sha256 in files.items()}
        main = next(iter(docs))
        for name in calls:
            method, path = name.split(" ")
            item = docs[main]["paths"].get(path.removeprefix(prefix), {})
            if method.lower() not in item:
                continue
            call = facts(item[method.lower()], main)
            entry = {"header": {}, "path": {}, "query": {}, "required": []}
            for given in facts(item.get("parameters", []), main) + call.get("parameters", []):
                place, rule, is_required = given["in"], given["schema"], given.get("required")
                # A header that can be left out is no rule. And an id in the path comes from the caller
                # or from an answer, so the tests can use readable ones.
                if not (place == "header" and not is_required or place == "path" and rule.get("format") == "uuid"):
                    entry[place][given["name"]] = rule
                if place == "query" and is_required:
                    entry["required"] = sorted([*entry["required"], given["name"]])
            content = call.get("requestBody", {}).get("content", {})
            for kind in ("application/x-www-form-urlencoded", "application/json"):
                if kind in content:
                    entry["body"], entry["form"] = content[kind]["schema"], not kind.endswith("json")
            answer = call.get("responses", {}).get("200", {}).get("content", {}).get("application/json")
            if method == "GET" and answer:
                entry["answer"] = sorted(names(answer["schema"]))
            paths[name] = {key: value for key, value in entry.items() if value}
        # The variants of a schema stand behind the calls, under their names.
        todo = re.findall(r'"(#/.+?)"', json.dumps(paths))
        while todo:
            ref = todo.pop()
            if ref not in schemas:
                schemas[ref] = facts({"$ref": ref}, main)
                todo += re.findall(r'"(#/.+?)"', json.dumps(schemas[ref]))
    missing = [name for name in calls if name not in paths]
    if missing:
        raise ValueError("not published: " + ", ".join(missing))
    # One line per call and per variant, so that a new version gives a readable diff.
    lines = [f"  {json.dumps(k)}: {json.dumps(v, sort_keys=True)}" for k, v in sorted(paths.items())]
    more = [f"  {json.dumps(k)}: {json.dumps(v, sort_keys=True)}" for k, v in sorted(schemas.items())]
    more = ',\n "schemas": {\n' + ",\n".join(more) + "\n }" if more else ""
    return '{\n "paths": {\n' + ",\n".join(lines) + "\n }" + more + "\n}\n"


def main():
    asked = [word for word in sys.argv[1:] if word != "--check"]
    problems = [f"no extract is called {word}" for word in asked if word not in " ".join(SOURCES)]
    for name in [name for name in SOURCES if not asked or any(word in name for word in asked)]:
        stored = CRATES / f"{name}.json"
        old = stored.read_text(encoding="utf-8")
        try:
            new = extract(json.loads(old)["paths"], SOURCES[name])
        except Exception as error:  # a file that has changed or cannot be reached does not stop the others
            problems.append(f"{name} was not checked: {error!r}")
            continue
        if "--check" not in sys.argv:
            stored.write_text(new, encoding="utf-8")
        elif new != old:
            problems.append(f"{name} is not what this script makes of the published file")
    if problems:
        sys.exit("\n".join(problems))


if __name__ == "__main__":
    main()
