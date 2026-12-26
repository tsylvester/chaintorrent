# `ClaimVerifierPortSubstitute::invoke` executes eagerly before future is polled

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `b95bb550-a53b-483a-8d9c-f82cb53b62d2`)
- **Source:** Split from `docs/owner-queue/claim-verifier-port-recovery-and-substitute-defects.md` (Discovery 2; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`); `validate-discovery` verdict `27e8f11a` (`defective`); restated by `correction` `c18e0456-e5de-49a1-92a3-b993c7049de0`.
- **Grounding:** `docs/agents/standards/families/bounded-calls.md` (Cancel safety), `docs/agents/standards/families/concurrent-calls.md` (no lock guard across `.await`), `packages/claim-verifier-port/src/port/mod.rs:46`, and `packages/claim-verifier-port/src/port_substitute/mod.rs:230`.
- **Proposed update (`packages/claim-verifier-port/src/port_substitute`, built; no coupled set; no planning/research/manifest/lib.rs edits):**
  - `mod.rs`: version `PC-06` → `PC-06@v2` and `X33` → `X33@v2`; add `BRANCH-INVOKE-DROP-BEFORE-POLL-CANCEL-SAFE` (defer `execute_invoke_sync(self, params, payload)` inside `Box::pin(async move { ... })`, zero lock acquisition or mutation before first poll); update surface bullet (`mod.rs:45`) and inaccurate Rationale (`mod.rs:230`).
  - `substitute_invoke.rs`: move `execute_invoke_sync(self, params, payload)` inside `Box::pin(async move { execute_invoke_sync(self, params, payload) })`.
  - Tests: `test_substitute_invoke.rs` (and `test_substitute_request.rs` / `test_substitute_verify.rs` as applicable) covering `BRANCH-INVOKE-DROP-BEFORE-POLL-CANCEL-SAFE`, `PC-06@v2`, `X33@v2`.
- **Blocks:** `packages/claim-verifier-port/src/port_substitute`.
- **Resolution:** (pending `validate-discovery` re-review)
