# Research: release admission (not an installer)

The adjacent Rust module models a fail-closed **policy decision**, not a
trusted verifier or release authorization system. Its synthetic evidence is
deliberately supplied by the test caller. It must not be wired to a live
deployment until the independent verifier, target-bound authorization, and
durable transaction/replay boundary are implemented and tested.

## Provenance boundary

The manual CI capture retains an archive, SBOM, and eight-field receipt. A
hash in the receipt alone cannot establish artifact origin. An independent
consumer must know the expected repository, protected source commit/ref,
reviewed signer workflow digest, invocation, service and target. The trusted
build should create the receipt from the scanned image in the **same vetted
build execution**, then attest the final receipt bytes (which bind the
archive and SBOM hashes). Attesting arbitrary downloaded files in a later
workflow does not by itself establish the first build's provenance.

GitHub's [artifact attestation documentation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
and [CLI manual](https://cli.github.com/manual/gh_attestation_verify) document
build provenance and the verifier's repository, signer workflow/digest,
source digest/ref, and hosted-runner restrictions. For a future approved
public-repository proof, the verifier has this shape (all variables set from
independently trusted policy, never from the receipt):

```sh
gh attestation verify receipt.json --repo "$EXPECTED_REPO" \
  --signer-workflow "$EXPECTED_SIGNER_WORKFLOW" \
  --signer-digest "$EXPECTED_SIGNER_DIGEST" \
  --source-digest "$EXPECTED_SOURCE_COMMIT" \
  --source-ref "$EXPECTED_SOURCE_REF" --deny-self-hosted-runners --format json
```

This command is a proposed verification step, not an observed successful
attestation. The returned signed identity is not proof of arbitrary
predicate values. Check the exact invocation against authoritative run/job
metadata and independently recompute both file digests; reject duplicate
JSON keys, extra/missing fields, substituted files, paths escaping the
artifact directory, and any ambiguous or stale result. No signing action or
permission change is included here. Private build provenance needs its own
trusted signing approach if GitHub's plan does not support private artifacts.

## Policy and evidence

The model checks all eight receipt fields, trusted expected identity,
evidence identity, replay state, 6 source integrity facts and 7 deployment
facts. Private runner verification refers to the separate admission/consumer
execution; the public artifact producer must remain GitHub-hosted. A future
consumer must also bind authorization and backup/rollback evidence to a
specific target and transaction generation, use a durable atomic intent
record and handle ambiguous crash outcomes without repeating apply.

Run the standalone synthetic tests:

```sh
rustc --edition 2021 --test -D warnings research/release-admission/admission.rs -o /tmp/release-admission-test
/tmp/release-admission-test
```

Independent isolated research execution: 33/33 named tests passed; the
exhaustive test evaluates all 8192 combinations of the 13 evidence flags.
This proves the modeled Boolean policy, not cryptographic attestations,
artifact capture, durable ledger, actual safe rollback, or production
readiness. No registry push, deployment, or live service changes.

### Execution fencing is a separate acceptance gate

A healthy observation of the old or candidate release is not sufficient
while a prior apply may still execute. Require independent, authenticated,
target- and generation-bound proof that the old executor lease can never
mutate again and no mutation is in flight. Inspect health strictly after
that fence. Acknowledgment, timeout, process exit, or a temporarily healthy
old release cannot substitute for fencing. A rollback is a new generation
and needs its own fence and independent health observation. The synthetic
policy models this evidence; the target-side lease/fencing implementation,
durable persistence, and power-loss tests are not included.

### Append-only journal storage experiment

`journal.py` is a standalone Linux storage experiment. It verifies an
owner-only directory and regular record/lock files, uses a nonblocking
exclusive lock, writes a canonical bounded JSON record, fsyncs the file,
links the final name without replacement, removes the temporary name, and
fsyncs the directory. All records must form an exact chain and match the
independently supplied expected head; missing, stale, corrupt, unexpected,
or ambiguous state is a HOLD, not a reason to retry a real mutation.

The record is an opaque state digest, not a persisted complete policy
snapshot. A trusted snapshot store, external anchor update/reconciliation
protocol, authorization, target-side fencing and policy integration are
still required. The process-death tests use fresh temporary directories
on hosted CI; they cannot establish power-loss durability on a real
filesystem or storage controller. This module has no deployment or
rollback executor, no real targets, and never repairs a journal.

### Independent monotonic storage anchor

`anchor.rs` models a reservation before local append, exact independently
authenticated observation of the reserved sequence/head/state/event, durable
file and directory evidence and no extra entries. The old anchor must
still match exactly before advancing. Interruption holds the reservation;
recovery needs a separate exact owner authorization and newer independent
evidence. The model never adopts an arbitrary locally verified newer head,
never erases intent, never repeats a mutation, and never authorizes target
actions. An intent record must be anchored before target mutation; the
target execution fence and health remain separate state machines.
The real independent durable CAS service, authenticated snapshot store,
authorization and recovery integration are not implemented here.
