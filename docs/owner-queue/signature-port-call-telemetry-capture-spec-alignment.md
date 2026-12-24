# Align `signature-port/call` Module Documentation with `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/signature-port/src/call`
- **Held paths:** `packages/signature-port/src/call`
- **Raised from:** `packages/signature-port/src/call` (`telemetry-capture` cross-reference and executable-specification audit per `docs/agents/standards/structure/workplan-structure/edges.md` and `docs/agents/standards/testing/tests/telemetry-capture.md`)

## Discovery Finding (Verified on Disk)

- **Already compliant on disk:** `packages/signature-port/Cargo.toml` line 28 already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` strictly in `[dev-dependencies]`, zero local `tracing::Subscriber` implementations exist anywhere in `packages/signature-port`, and all 4 telemetry tests in `test_call_dispatch.rs` and `test_call_execution.rs` already use `telemetry_capture::capture::arm` directly.
- **Residual module-documentation defects in `packages/signature-port/src/call/mod.rs`:**
  1. Line 1 mentions `` `telemetry_capture::capture` `` only in plain backticks rather than a rustdoc-checked `[`telemetry_capture::capture`]` module-path cross-reference gated under `#![cfg_attr(test, ...)]` (`docs/agents/standards/structure/workplan-structure/edges.md`).
  2. Lines 7-8 and the 5 `Branches (call_signature)` entries do not specify the `#[cfg(test)]` `telemetry_capture::capture::arm` verification contract (`docs/agents/standards/testing/tests/telemetry-capture.md`).

## Planning-Document, Research-Area, and Manifest Edits Required

- **`docs/planning`, `docs/research`, `packages/signature-port/Cargo.toml`, and `packages/signature-port/src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folder `packages/signature-port/src/call`

Apply to `packages/signature-port/src/call/mod.rs`:

1. **Test-only rustdoc cross-reference (`#![cfg_attr(test, ...)]`):** Remove the plain-backtick parenthetical `(with unit-test telemetry capture over \`telemetry_capture::capture\` in \`[dev-dependencies]\`)` on line 1, and immediately after the opening `//!` summary block (before `//! Requirements:`), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Direct instrumentation test-capture specification:** Append to the `tracing` instrumentation paragraph (lines 7-8) that `#[cfg(test)]` unit tests capture and assert all required `"signature_call"` spans and structured `tracing::info!` / `tracing::warn!` outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with caller target filter `targets: vec!["signature_port::call".to_owned()]` and a bounded `max_records` limit, disarming via `CaptureGuard::finish` before any subsequent `arm` on the same thread, asserting directly on `CapturedTelemetry` (`spans` and `events`), and holding zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture-harness wrapper, and zero retries, warm-up calls, yields, sleeps, or locks (`CR-03@v3`).
3. **Versioned `Requirements:` tags:** Bump `CR-03@v2` -> `CR-03@v3` (and inline `CR-03@v2` references in `mod.rs`). Do not add `RO-04`, `RO-05`, or `XA-07`.
4. **Versioned branch contract tags (`@v2`):** Bump the 5 `Branches (call_signature)` tags to `@v2` and note `#[cfg(test)]` verification via `telemetry_capture::capture::arm` in each `Outcome:`:
   - `BRANCH-CALL-UNSELECTED-IDENTIFIER` -> `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`
   - `BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED` -> `BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED@v2`
   - `BRANCH-CALL-SIGN-SUCCESS` -> `BRANCH-CALL-SIGN-SUCCESS@v2`
   - `BRANCH-CALL-VERIFY-SUCCESS` -> `BRANCH-CALL-VERIFY-SUCCESS@v2`
   - `BRANCH-CALL-MEMBER-ERROR-SURFACED` -> `BRANCH-CALL-MEMBER-ERROR-SURFACED@v2`
   Keep all other 12 non-`call_signature` branch tags unchanged.
5. **Follow-on obligations for `revise`:** Update `Covers:` headers inside `packages/signature-port/src/call/` (`interface.rs`, `test.rs`, `test_call_dispatch.rs`, `test_call_execution.rs`, `test_contract_diagnostics.rs`, `test_producer_contract.rs`, `test_consumer_contract.rs`) to match `CR-03@v3` and the 5 `BRANCH-CALL-*@v2` tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/signature-port/src/call`.
- **Unaffected sibling folders & downstream consumers:** All sibling folders and downstream consumers have zero type, signature, or runtime changes.
- **Coupled revision set:** None (add no `Coupled:` line).
