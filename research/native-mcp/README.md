# Native MCP research: parallel policy and transport slices

The Blood example uses the official v0.0.23 MCP SDK (https://github.com/anomalyco/blood/blob/v0.0.23/pkg/mcp/README.md), no private upstream, no network capability in the application, and one synthetic tool. Its stdio fixture is not a production server or auth boundary. Rattle policy source is independent, native proof pending. Do not connect real WhatsApp/HA/other accounts or implement custom TLS/crypto; the upstream Blood security policy explicitly states pre-alpha and unaudited cryptography/TLS. SDK dependency lock produced by hosted isolated CI must be reviewed before a reproducibility claim. No modifications to existing Rust services or deployments.

## Synthetic messaging metadata policy

Both languages use the same test vectors in `fixtures/metadata-v1.json` plus
all 64 combinations of six evidence flags. Numeric tokens represent abstract
identifiers, not actual messaging identifiers. The expected namespace,
account, conversation, participant and event identity must be independently
bound. Only an inbound, read-only metadata request with fresh authenticated
binding, exact participant membership and no prior observation is admitted.
No decoder for real protocol identifiers, message bodies, sends, retries,
search, pairing or connection to a real account is included. This is not a
durable replay or authentication mechanism.

The Rattle fixture can be tested using the official research compiler in an
isolated environment, with the compiler source checkout placed beside the
root repository directory: from `research/native-mcp/rattle`, run
`bazel test //:policy_test`. No public self-hosted CI or production execution.

## Cursor proposal

`fixtures/cursor-v1.json` contains 38 synthetic cursor vectors, including
full uint64 boundaries. The sequence is a trusted ingestion sequence, not a
provider event order. An independently verified exact prior ledger and scope
are required. Replayed sequences need an exact committed event identifier;
future gaps and uncertain evidence are held. Status1 is eligible without
advancement, status2 is an exact duplicate without advancement, status3 is
an externally confirmed exact commit observation. No transaction, persistence,
provider messages or account operations are implemented. An actual consumer
must authenticate both the ledger and commit receipt and persist atomically.
