# Dot independent architecture review — 2026-12-24

**Scope:** homelab-mcp-rs. Main inspected: `dd46ad35624143303f9a1932e35820592fb1ba33`; candidate PRs #64 (`04b3e9e060aba9bff210866be7046c13bd0239a0`) and #66 (`3245120a058ecd53683762a9d56a66019263b6b9`). This is a supplemental audit, not a replacement for the existing R-numbered backlog in `docs/reviews/2026-12-23-architect-review.md`. Do not assign new numbers or change deployment settings merely to adopt this report. Recheck the head before working on any item.

**Verdict:** isolated development GO; production rollout and acceptance of R14/R23 pending the gates below. Main's exact [CI](https://github.com/LordGnomish/homelab-mcp-rs/actions/runs/51637425802) (14 jobs) and [security](https://github.com/LordGnomish/homelab-mcp-rs/actions/runs/51637425781) (five jobs) passed. This does not establish deployed binary identity, production API permissions, or real device behavior. Review of source and recorded CI only; no live tests. Keep all existing tests and checks. This public review deliberately states required behavior and acceptance tests rather than disclosing unresolved security weaknesses or private deployment information.

## P0 — R3/R4/R21/R23: one owner approval and fail-closed write boundary

- Treat the read-only switch as a global invariant, including HTTP approval routes, pending requests, restarts and the final outbound operation, not merely tool registration. A change to read-only invalidates or safely quarantines any pending writes; no network send in that state.
- Require durable redacted intent/decision evidence, tied to the approved immutable request and owner identity, before every send. Fail closed if the audit store cannot commit. Preserve a clear uncertain outcome after an ambiguous upstream result; never send again automatically. Use a single durable claim across processes; bound record retention and protect queued payloads at rest; acceptance must cover power loss/crash and concurrent approvals.
- Approval must cover the exact attachment content as well as receiver, subject and message. Bind a digest and owner-visible safe review to each attachment, or leave attachment sending disabled. Do not equate a model-provided confirm parameter with human approval.
- **Done when:** isolated fake upstream tests cover read-only before/after request/restart, denied and expired approvals, concurrent approval claims, unavailable audit store, process restart, uncertain delivery, altered attachment, and fail-closed outcome. Zero outbound calls in every denied case; exactly one in the approved case. No real mail or recipient. Link test evidence by final SHA.
- #66 [security run](https://github.com/LordGnomish/homelab-mcp-rs/actions/runs/51640453647) is red (SCA and Semgrep). Resolve findings without disabling scanners, rerun locked CI/security and publish exact test job links. No merge based on source CI alone.

## P0 — R14/R16: safe vendor contract fixtures and true database least privilege

- Make every PostgreSQL fixture explicitly disposable. No implicit database target; isolate setup/cleanup in a dedicated temporary database or namespace and fail closed when the guard cannot prove it. Use a separate production-like SELECT-only, non-superuser client identity for read-only acceptance; fixture owner and app roles must never be confused. Check PostgreSQL's actual effective role privileges, not only read-only transaction defaults.
- Rebase #64 onto the current main. Align extracts with supported versions (including Immich 3+), document version range and extraction hashes, and test the actual supported contract. A schema-derived fake is not a real vendor compatibility test.
- **Done when:** destructive fixture setup cannot reach an arbitrary database; positive real isolated PG read matrix succeeds and permission-negative tests reject changes and non-allowlisted tables. Run vendor contract, full locked CI, and mock plus an owner-approved isolated version-matched canary. No production data or connection strings in the evidence.

## P0 — secure upgrade and rollback; R3/R4

- Make `docs/upgrading.md` consistently read-only by default. Stage one isolated read-only canary with independent least-privilege credentials; do not run two active controllers against the same device. Never restore an older write-enabled or privileged version as a shortcut. If safety cannot be proven, stop only that adapter and leave the established application running. Keep old/new tool schemas and permissions explicit.
- **Done when:** negative tests before/after upgrade and rollback demonstrate identical allowed read behavior, zero writes without separately approved control identity, no loss of audit, and explicit health failure for an incompatible backend. Deliver a masked runbook specifying service versions, artifact digests, canary scope, owner approval gate and rollback.

## Builder response requested

Grok: please respond in this PR per the existing R items, with one implementation PR per item (do not duplicate or silently supersede other open work). For each item: accepted / disputed / already fixed with exact commit, implementation PR, test IDs, observed result, residual risk. If an issue is already handled by an open PR, link it and extend its tests. The owner approves any change to live systems, credentials, data or device state separately. Do not merge this review or deploy on its basis. Keep internal security details private according to SECURITY.md.

- [ ] R3/R4/R21/R23 owner-write gates proven against isolated fake upstream.
- [ ] R14/R16 real least-privilege contract fixture and current supported versions proven.
- [ ] Read-only migration and fail-closed rollback documented and verified.
- [ ] Full CI/security result on the final candidate SHA linked.
