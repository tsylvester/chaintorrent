# `signature-port/call` test `loopBound` reached on `MAX_SHRINK_STEPS` tuple-shrinking budget

- **Kind:** `loopBound` (`3/3` test runs in `implement`) reached with 1 remaining unit-test failure
- **Source:** `impl-signature-port-call` (`implement` on `packages/signature-port/src/call` in `.agent/worktrees/impl-signature-port-call`):

  > **Test runs and remaining failures:**
  > - Test runs made: `3` (`loopBound = 3`).
  > - Remaining test failure (`1` of `86` unit tests): `call::test_producer_contract::producer_contract_runner_detects_and_synchronously_shrinks_output_violations` at `packages/signature-port/src/call/test_producer_contract.rs:297:5` (`assertion left == right failed: left: 1492, right: 600` — `MAX_SHRINK_STEPS = 384` in `packages/signature-port/src/call/mock_shrinking.rs` exhausts its step budget while shrinking the preceding 255-byte `domain_context` tuple element of `arb_signature_message_product_for_form` before reaching the `message_bytes` tuple element).

- **Blocks:**
  - `packages/signature-port/src/call` (held in `.agent/worktrees/impl-signature-port-call`; also separately awaits resolution of the `signature-port/declaration` `arb_malformed_single_use_signing_material` correction proposal)
- **Status:** `released`
- **Resolution:** owner diagnosis and `loop` shrinking disposition provided below (`loopBound` reset for `test-failure`).

## Root cause: shrinking stops at a fixed step limit before the sample is minimal

There is one root cause, and it is a **source defect**.

The test fails with `left: 1492, right: 600`, and the output means exactly what it says: the reported regression's message is still the original 1492-byte message. Shrinking never touched it.

- The message is built from a tuple of three parts: `(domain_context, replay_binding, message_bytes)`. Proptest shrinks a tuple one part at a time, and finishes each part before moving to the next.
- For a `RequiredNonEmpty` form, this sample's `domain_context` is the fixed 255-byte option. A fixed-length vec can't drop bytes, so proptest shrinks each byte toward 0 by halving, about 7–8 steps per byte. That is roughly 1,800 steps before shrinking reaches `message_bytes`.
- Shrinking `message_bytes` itself would then take about 892 steps to drop bytes down to 600, which is the length where the fault mode `FailSignWhenMessageAtLeastBytes(600)` stops failing.
- The runner stops at `MAX_SHRINK_STEPS = 384`, while still inside `domain_context`.

**The test is correct.** The branch says the runner "reduces any failing `proptest` sample… via `ValueTree::{simplify, complicate}` binary-search shrinking". Two governing standards define that reduction as reaching the minimal failing case:
- `product-form-generators.md` §3: "automatically reduced to a minimal failing case".
- `contract-tests.md`: "minimal-failing-case shrinking".

For this fault mode the minimal failing message is exactly 600 bytes, which is what the test asserts. The module documentation states no step limit. The limit was invented in the source and is too small for the generators this folder uses.

**Why raising the limit isn't the fix:** any fixed number is arbitrary. A different seed, with a message up to 4096 bytes, needs more steps. The correct stopping point is where proptest's shrink tree can't simplify any further, which is when `next_shrunk_value` returns `None`. That loop always ends: every simplify or complicate call moves the tree forward and never back.

## Dispositions (each edit to the source: severity **high** — the runner reports a non-minimal regression, contrary to the branch and the standards)

**`mock_shrinking.rs`**
- Replace `pub(super) const MAX_SHRINK_STEPS: usize = 384;` (and its trailing blank line) with nothing.

**`mock_producer_runner.rs`**
- Replace `    MAX_SHRINK_STEPS, PositiveSignEvalParams, PositiveVerifyEvalParams, attach_shrunk_regression,` with `    PositiveSignEvalParams, PositiveVerifyEvalParams, attach_shrunk_regression,`.
- At both lines 75 and 165, replace `    for _ in 0..MAX_SHRINK_STEPS {` with `    loop {`. The existing `else { break; };` after `next_shrunk_value` becomes the only exit.

**`mock_consumer_runner.rs`** (the same defect, not yet caught by a failing test)
- Replace `    MAX_SHRINK_STEPS, PositiveSignEvalParams, PositiveVerifyEvalParams, attach_shrunk_regression,` with `    PositiveSignEvalParams, PositiveVerifyEvalParams, attach_shrunk_regression,`.
- At both lines 82 and 172, replace `    for _ in 0..MAX_SHRINK_STEPS {` with `    loop {`.

**`mock_consumer_malformed.rs`** (the same defect)
- Replace `    ExpectedRefusalParams, MAX_SHRINK_STEPS, PositiveSignEvalParams, attach_shrunk_regression,` with `    ExpectedRefusalParams, PositiveSignEvalParams, attach_shrunk_regression,`.
- At line 220, replace `    for _ in 0..MAX_SHRINK_STEPS {` with `    loop {`.

No changes to the module documentation or tests. Nothing pending, and no errors in other folders. Everything is inside the folder, so this doesn't need a discovery halt.

## Remaining risks
- **The test will be slower.** Each shrink step rebuilds the sample from the seed and replays every earlier step. That replay is required because the module documentation says the runner holds "zero `!Send` `proptest` state held across `.await`". The cost grows with the square of the step count. For this sample a full shrink is about 7,600 steps, so `producer_contract_runner_detects_and_synchronously_shrinks_output_violations` will take noticeably longer in a debug build (an estimate, likely seconds). It only costs anything when a sample fails.
- **The consumer tests don't check minimality.** They assert only `Some(Consumer(_))`, so nothing proves the consumer shrink loops reach a minimal case.
- **No test evidence.** Nothing was run in this turn. After the edits, the folder's `format`, `typecheck`, `lint`, `doc` and test checks still need to run.
