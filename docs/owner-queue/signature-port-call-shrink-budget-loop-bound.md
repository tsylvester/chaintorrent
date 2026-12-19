# `signature-port/call` test `loopBound` reached on `MAX_SHRINK_STEPS` tuple-shrinking budget

- **Kind:** `loopBound` (`3/3` test runs in `implement`) reached with 1 remaining unit-test failure
- **Source:** `impl-signature-port-call` (`implement` on `packages/signature-port/src/call` in `.agent/worktrees/impl-signature-port-call`):

  > **Test runs and remaining failures:**
  > - Test runs made: `3` (`loopBound = 3`).
  > - Remaining test failure (`1` of `86` unit tests): `call::test_producer_contract::producer_contract_runner_detects_and_synchronously_shrinks_output_violations` at `packages/signature-port/src/call/test_producer_contract.rs:297:5` (`assertion left == right failed: left: 1492, right: 600` — `MAX_SHRINK_STEPS = 384` in `packages/signature-port/src/call/mock_shrinking.rs` exhausts its step budget while shrinking the preceding 255-byte `domain_context` tuple element of `arb_signature_message_product_for_form` before reaching the `message_bytes` tuple element).

- **Blocks:**
  - `packages/signature-port/src/call` (held in `.agent/worktrees/impl-signature-port-call`; also separately awaits resolution of the `signature-port/declaration` `arb_malformed_single_use_signing_material` correction proposal)
- **Status:** `open`
- **Resolution:** awaiting owner review / release to reset `loopBound` for a `test-failure` pass increasing `MAX_SHRINK_STEPS` (or shrinking across tuple elements) in `packages/signature-port/src/call/mock_shrinking.rs`.
