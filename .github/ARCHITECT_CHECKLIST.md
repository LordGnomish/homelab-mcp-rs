# Review checklist

A pull request is approved only if every point that applies is met.

1. **It does what was asked.** The upstream gets exactly what the caller asked for. If it cannot, the call fails. A test looks at the real request: path, query and body.
2. **"Ok" is true.** After a write the result is read back or taken from the upstream answer. An error inside an HTTP 200 answer is an error.
3. **Unknown input is refused.** No unknown fields, no silent defaults for something that changes a device.
4. **Read-only is the default.** New write tools are hidden and blocked in read-only mode.
5. **Guards fail closed.** Missing data in a safety check means no. Taking a guard off is guarded as strictly as the action behind it. Indirect ways count too.
6. **The label is honest.** `destructive_hint` is true if the change can lose data, cut access or take a protection away.
7. **The audit log is complete.** One line before the call and one after it. It says what changed, from what to what, and holds no secret.
8. **No secrets in answers.** Read tools return a fixed list of fields.
9. **Limits exist.** Time, size of the answer, number of results. Whatever was cut off is reported.
10. **The tests can fail.** Each new test fails when the change is taken out. The fake upstream checks what it gets. Its answers have the form of the real ones, taken from a real answer or from the source code of the upstream. A comment says which of the two it is, with the version and the date.
11. **The documents match.** Tool counts, settings and defaults in the README are correct. What an existing installation notices stands in `docs/upgrading.md`.
12. **Nothing goes out without the owner.** No tool sends a mail, a message, an invitation or a share notice to a person on its own. It prepares. The owner sends it, or approves that one message in the queue (R23). A field that the model fills in is not an approval.
13. **Nothing stands twice.** A helper, a fake or a list of fields that is there already is used, not written again, in tests too. If it does not fit, it is changed so that it fits both.
