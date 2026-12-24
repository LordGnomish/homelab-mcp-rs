#!/usr/bin/env python3
"""Makes the extracts that the tests check requests against.

Ubiquiti publishes one OpenAPI file per version and grants no licence to publish it again. So this
repository keeps only what a client has to know: paths, field names, types and limits. Descriptions
and examples are left out.

  extract.py           write the extracts
  extract.py --check   exit 1 if a stored extract no longer matches the published file
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

# version: SHA-256 of https://developer.ui.com/network/v<version>/openapi.json
PUBLISHED = {
    "10.2.105": "ab692ddf7b0e3a1fc7b3a2155c68c607d73189f862ef64a35e9433899433ae29",
    "11.1.65": "3fd67953a10915da26e6d6b9f2ce82a719fe6a00cff95e9d121478b378054b84",
}
METHODS = ("get", "post", "put", "patch", "delete")
TEXT = ("description", "example")


def facts(node, names=False):
    """The node without its texts. Inside `properties` every key is the name of a field."""
    if isinstance(node, dict):
        return {k: facts(v, k == "properties") for k, v in node.items() if names or k not in TEXT}
    return [facts(v) for v in node] if isinstance(node, list) else node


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
    ref = node.get("$ref", "").rsplit("/", 1)[-1]
    if ref and ref in seen:
        return set()  # a variant refers back to its base
    parts = [schemas[ref]] if ref else node.get("allOf", [])
    parts = parts + [{"$ref": variant} for variant in node.get("discriminator", {}).get("mapping", {}).values()]
    names = set().union(*(answer_fields(schemas, part, path, (*seen, ref)) for part in parts))
    if "items" in node:
        names |= answer_fields(schemas, node["items"], path + "[]", seen)
    for name, child in node.get("properties", {}).items():
        names |= answer_fields(schemas, child, f"{path}.{name}".lstrip("."), seen)
    return {n for n in names if not any(o.startswith((n + ".", n + "[")) for o in names)} or {path}


def extract(version, published):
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
    # One line per path and per schema, so that a new version gives a readable diff.
    parts = [f'"version": {json.dumps(version)}']
    for title, group in (("paths", paths), ("schemas", schemas)):
        lines = [f"  {json.dumps(k)}: {json.dumps(v, sort_keys=True)}" for k, v in sorted(group.items())]
        parts.append(f'"{title}": {{\n' + ",\n".join(lines) + "\n }")
    return "{\n " + ",\n ".join(parts) + "\n}\n"


def main():
    stale = []
    for version, sha256 in PUBLISHED.items():
        url = f"https://developer.ui.com/network/v{version}/openapi.json"
        with urllib.request.urlopen(url, timeout=60) as answer:
            raw = answer.read()
        if hashlib.sha256(raw).hexdigest() != sha256:
            sys.exit(f"{url} is not the file that was reviewed")
        text = extract(version, json.loads(raw))
        stored = (
            Path(__file__).resolve().parents[1]
            / "crates"
            / "unifi-mcp"
            / "openapi"
            / f"network-{version}.json"
        )
        if "--check" not in sys.argv:
            stored.write_text(text, encoding="utf-8")
        elif not stored.exists() or stored.read_text(encoding="utf-8") != text:
            stale.append(stored.name)
    if stale:
        sys.exit("run extract.py again: " + ", ".join(stale))


if __name__ == "__main__":
    main()
