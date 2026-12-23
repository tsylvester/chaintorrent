# Pinning tests

Part of [Tests](../tests.md).

A pinning test holds what [adopted code](../../structure/workplan-structure/adopted.md) does now, so that a change beside it cannot alter it unseen. It says the behavior is there, not that it is right.

- **Where and how.** It lives with the adopted package's own tests, in their framework, layout, and style. The builder, mock, and contract-header rules of node folders do not apply to it.
- **What is pinned.** Each observation the adopted change names as kept, and each other result a caller, a user, or stored data could notice from the code the change edits. An existing test that already asserts one pins it, and no second test is written.
- **Its header.** Its leading comment holds `Pins:` with the observation identifiers from the [as-built record](../../planning/planning-documents/as-built.md). It never carries `Covers:`, because it proves no requirement.
- **Written first.** It is written before the change and passes on the unchanged code. A pin that fails there has found that the record is wrong: the run halts and reports it.
- **It is shown to fail.** It passes as soon as it is written, so no missing code proves it can fail. In its worktree, the run breaks the pinned behavior in the code, sees the pin fail for that reason, and restores the code exactly. The report names each break and the failure it gave.
- **What cannot be pinned** — a result that needs a live service, real time, or a person to see it — is reported before the change is made. The run halts unless the released change already accepts it.
- **The changed behavior** gets a test of its own, carrying `Covers:` with the change's requirement identifier. It is written before the edit and fails on the unchanged code by its assertion. A pin of behavior the change alters is replaced by it, and the report names that pin.
