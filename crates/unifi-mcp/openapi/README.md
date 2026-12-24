# Published format of the UniFi Network Integration API

`network-<version>.json` holds what a client has to know: paths, field names, types and limits, and for each answer the names of its fields. `scripts/extract.py` makes these files from the OpenAPI files that Ubiquiti publishes at `https://developer.ui.com/network/v<version>/openapi.json`, and checks their SHA-256.

Ubiquiti's files come without a licence, so they are not stored here, and neither are their texts. This project is not affiliated with Ubiquiti.

The tests check every request to the fake gateway against these files (`mcp-core` test helpers), and that the read tools show every field that an answer can have. For a new version add it to `UNIFI` in `scripts/extract.py` and run the script.
