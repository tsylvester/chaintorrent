# Migrate `filesystem-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/filesystem-port/src/call`, `packages/filesystem-port/src/reconcile`, `packages/filesystem-port/src/port_substitute`
- **Held paths:** `packages/filesystem-port/src/call`, `packages/filesystem-port/src/reconcile`, `packages/filesystem-port/src/port_substitute`
- **Raised from:** `packages/filesystem-port/src/call` (scheduled `telemetry-capture` migration on built Ring 2a ports per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/process-and-custody-ports.md`)

## Discovery Finding (Verified on Disk)

- **Manifest & planning docs already compliant:** `packages/filesystem-port/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` strictly under `[dev-dependencies]`, and `docs/planning/dependency-map/process-and-custody-ports.md` already lists `telemetry-capture` (`dev-dependencies` / `test-support`) on `filesystem-port/call`, `filesystem-port/reconcile`, and `filesystem-port/port_substitute`. Sibling folders `declaration`, `error`, `port`, and `acceptance` contain zero `tracing` instrumentation or telemetry capture.
- **Defects verified across the three telemetry-capturing folders of `packages/filesystem-port`:**
  1. **`packages/filesystem-port/src/call`:** `test_telemetry.rs` already uses `telemetry_capture::capture::arm` directly, so `call` needs only the `#![cfg_attr(test, ...)]` rustdoc cross-reference to `[`telemetry_capture::capture`]` in `packages/filesystem-port/src/call/mod.rs` (zero `@vN` tag bump or `revise` needed on `call`).
  2. **`packages/filesystem-port/src/reconcile`:** `test_harness.rs` defines local `IdleSubscriber` and `ThreadCaptureSubscriber` (`impl Subscriber`), calls `tracing::dispatcher::set_global_default` and `tracing::dispatcher::with_default` + `tracing::callsite::rebuild_interest_cache()`, and wraps capture in a local `capture_telemetry` harness used by 6 unit tests across `test_pre_reclamation.rs`, `test_store_resume.rs`, `test_post_reclamation.rs`, and `test_resume_and_no_effect.rs`. `reconcile/mod.rs` omits the `#![cfg_attr(test, ...)]` cross-reference and the `telemetry_capture::capture::arm` verification contract.
  3. **`packages/filesystem-port/src/port_substitute`:** `test_harness.rs` defines local `IdleSubscriber` and `ThreadCaptureSubscriber` (`impl Subscriber`), calls `tracing::dispatcher::set_global_default` and `tracing::dispatcher::with_default`, and wraps capture in a local `capture_telemetry` harness used by 2 unit tests (`test_invoke_outer_states.rs` and `test_invoke_intake_and_reads.rs`). `port_substitute/mod.rs` omits the `#![cfg_attr(test, ...)]` cross-reference and the `telemetry_capture::capture::arm` verification contract.
  - Because `call`, `reconcile`, and `port_substitute` share the single `filesystem-port` unit-test binary, revising `reconcile` alone would panic in `telemetry_capture::capture::arm` whenever `port_substitute/test_harness.rs:163` installs `IdleSubscriber` via `set_global_default` first (and vice versa). Therefore `packages/filesystem-port/src/reconcile` and `packages/filesystem-port/src/port_substitute` must be revised and committed together as a coupled revision set (`Coupled:` lines).

## Planning-Document, Research-Area, and Manifest Edits Required

- **`docs/planning`, `docs/research`, `packages/filesystem-port/Cargo.toml`, and `packages/filesystem-port/src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders

### 1. `packages/filesystem-port/src/call/mod.rs` (cross-reference only)
Insert immediately after line 1:
```rust
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references the shared workspace telemetry capture in [`telemetry_capture::capture`]."
)]
```
Keep all `Requirements:` and branch tags unchanged, and add no `Coupled:` line (`call` requires no `revise`).

### 2. `packages/filesystem-port/src/reconcile/mod.rs`
1. Insert immediately after the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` attribute:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references the shared workspace telemetry capture in [`telemetry_capture::capture`]."
   )]
   ```
2. Under `reconcile_filesystem_stage` instrumentation bullets, specify that `#[cfg(test)]` unit tests capture and verify spans, outcome events, and setting-named events exclusively via `telemetry_capture::capture::arm` (targeting `"filesystem_port::reconcile"` with bounded `max_records` and zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, or local capture wrapper harness).
3. Version `Requirements:` tag `XA-03` -> `XA-03@v2`.
4. Insert immediately after the `Requirements:` list (`//! - `XA-03@v2``) the coupled-revision-set line using backticks (NOT a bracketed rustdoc intra-doc link `[`crate::port_substitute`]`):
   ```rust
   //!
   //! Coupled: `crate::port_substitute`
   ```
   Using a plain inline-code module path avoids an unresolved non-test rustdoc intra-doc link under `cargo doc --no-deps --document-private-items` (since `packages/filesystem-port/src/lib.rs:18-19` gates `pub mod port_substitute;` behind `#[cfg(any(test, feature = "test-support"))]`) and prevents `Coupled:` from being misread as a cyclic dependency cross-reference from `reconcile` to `port_substitute`.
5. Version the 6 telemetry-captured branch tags to `@v2`:
   - `BRANCH-RECONCILE-UNSELECTED-FILESYSTEM-MEMBER` -> `BRANCH-RECONCILE-UNSELECTED-FILESYSTEM-MEMBER@v2`
   - `BRANCH-RECONCILE-PRIMARY-ACCEPTANCE-OR-RECEIPT-REFUSAL` -> `BRANCH-RECONCILE-PRIMARY-ACCEPTANCE-OR-RECEIPT-REFUSAL@v2`
   - `BRANCH-RECONCILE-STORE-ALREADY-SETTLED-OR-PIN-MISMATCH` -> `BRANCH-RECONCILE-STORE-ALREADY-SETTLED-OR-PIN-MISMATCH@v2`
   - `BRANCH-RECONCILE-TARGET-PROBE-ERROR-OR-CONFLICT` -> `BRANCH-RECONCILE-TARGET-PROBE-ERROR-OR-CONFLICT@v2`
   - `BRANCH-RECONCILE-RESUME-PORT-CONVERGED-AND-SETTLED` -> `BRANCH-RECONCILE-RESUME-PORT-CONVERGED-AND-SETTLED@v2`
   - `BRANCH-RECONCILE-PORT-FAILURE-RETAINED-OR-ESCALATED` -> `BRANCH-RECONCILE-PORT-FAILURE-RETAINED-OR-ESCALATED@v2`
6. Follow-on `revise` obligations on `reconcile` (revised together with `port_substitute` as one coupled revision set):
   - Remove local subscriber/capture infrastructure (`CapturedSpan`, `CapturedTelemetry`, `FieldMapVisitor`, `IdleSubscriber`, `ThreadCaptureSubscriber`, `GLOBAL_ANCHOR`, `capture_telemetry`) from `reconcile/test_harness.rs`.
   - Migrate the **6 telemetry-capturing unit tests** directly onto `telemetry_capture::capture::arm` (`test_pre_reclamation.rs:45`, `test_pre_reclamation.rs:252`, `test_store_resume.rs:199`, `test_post_reclamation.rs:72`, `test_resume_and_no_effect.rs:60`, `test_resume_and_no_effect.rs:471`) and update their `Covers:` headers to `XA-03@v2` and their `@v2` branch tags.
   - Update out-of-date `Covers:` tags on all **5 executable documentation examples (doctests)**: `dispatch.rs:325` (`XA-03@v2`, `BRANCH-RECONCILE-UNSELECTED-FILESYSTEM-MEMBER@v2`), `interface.rs:70`, `interface.rs:189`, `interface_identifiers.rs:32`, and `interface_identifiers.rs:108`.
   - Update out-of-date `Covers: XA-03` -> `XA-03@v2` tags on all **12 non-telemetry unit tests** across 7 test files (`test.rs:208, 369`, `test_error_classification.rs:55, 367`, `test_projections_and_errors.rs:60, 157, 273`, `test_pre_reclamation.rs:125, 459`, `test_store_resume.rs:43`, `test_post_reclamation.rs:247`, `test_resume_and_no_effect.rs:256`).
   - Remove the `Coupled:` line from `reconcile/mod.rs` once the coupled set is revised so the coupled revision commit lands without it.

### 3. `packages/filesystem-port/src/port_substitute/mod.rs`
1. Insert immediately after line 1:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references the shared workspace telemetry capture in [`telemetry_capture::capture`]."
   )]
   ```
2. Extend the `tracing` instrumentation bullet under `FilesystemPortSubstitute` to specify that `#[cfg(test)]` unit tests capture and verify all spans, outcome events, and setting-named events exclusively via `telemetry_capture::capture::arm` (targeting `"filesystem_port::port_substitute"` with bounded `max_records` and zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, or local capture wrapper harness).
3. Version `Requirements:` tags `SI-05` -> `SI-05@v2` and `PR-04` -> `PR-04@v2`.
4. Insert immediately after the `Requirements:` list (`//! - `PR-04@v2``) the coupled-revision-set line:
   ```rust
   //!
   //! Coupled: `crate::reconcile`
   ```
5. Version the 6 telemetry-captured branch tags to `@v2`:
   - `BRANCH-INVOKE-OUTER-PRE-EFFECT-IO-UNAVAILABLE` -> `BRANCH-INVOKE-OUTER-PRE-EFFECT-IO-UNAVAILABLE@v2`
   - `BRANCH-INVOKE-OUTER-PRE-EFFECT-PRINCIPAL-DENIED` -> `BRANCH-INVOKE-OUTER-PRE-EFFECT-PRINCIPAL-DENIED@v2`
   - `BRANCH-INVOKE-OUTER-DEADLINE-ELAPSED-BEFORE-EFFECT` -> `BRANCH-INVOKE-OUTER-DEADLINE-ELAPSED-BEFORE-EFFECT@v2`
   - `BRANCH-INVOKE-EXECUTION-CONTEXT-OR-ACCEPTANCE-REFUSAL` -> `BRANCH-INVOKE-EXECUTION-CONTEXT-OR-ACCEPTANCE-REFUSAL@v2`
   - `BRANCH-INVOKE-RECEIPT-DECODE-BOUND-OR-CROSS-SLOT-REFUSAL` -> `BRANCH-INVOKE-RECEIPT-DECODE-BOUND-OR-CROSS-SLOT-REFUSAL@v2`
   - `BRANCH-INVOKE-ANOMALY-OR-ANCESTOR-KIND-REFUSAL` -> `BRANCH-INVOKE-ANOMALY-OR-ANCESTOR-KIND-REFUSAL@v2`
6. Follow-on `revise` obligations on `port_substitute` (revised together with `reconcile` as one coupled revision set):
   - Remove local subscriber/capture infrastructure (`CapturedSpan`, `CapturedTelemetry`, `FieldMapVisitor`, `IdleSubscriber`, `ThreadCaptureSubscriber`, `GLOBAL_TRACING_INIT`, `capture_telemetry`) from `port_substitute/test_harness.rs`.
   - Migrate the **2 telemetry-capturing unit tests** (`test_invoke_outer_states.rs:46` and `test_invoke_intake_and_reads.rs:51`) directly onto `telemetry_capture::capture::arm` and update their `Covers:` headers to `SI-05@v2`, `PR-04@v2`, and their `@v2` branch tags.
   - Update out-of-date `Covers:` tags on all **4 executable documentation examples (doctests)**: `contract_runner.rs:31`, `interface_substitute.rs:132`, and `interface_identifiers_and_errors.rs:38, 91`.
   - Update out-of-date `Covers:` tags (`SI-05@v2`, `PR-04@v2`) on all **15 non-telemetry unit tests** across 9 test files (`test.rs:117, 225, 423`, `test_builders_and_mock.rs:73`, `test_fixture_controller.rs:52`, `test_invoke_dir_and_read.rs:48`, `test_invoke_crash_and_resume.rs:44`, `test_invoke_writes_and_lifecycle.rs:52`, `test_invoke_provisional_and_post_commit.rs:47`, `test_port_contract.rs:191, 265, 493`, `test_setup_control_and_fixture.rs:54, 197, 384`).
   - Remove the `Coupled:` line from `port_substitute/mod.rs` once the coupled set is revised so the coupled revision commit lands without it.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/filesystem-port/src/call` (module-doc cross-reference only; no `revise`), `packages/filesystem-port/src/reconcile` (built; coupled `revise`), `packages/filesystem-port/src/port_substitute` (built; coupled `revise`).
- **Unaffected sibling and downstream folders (built vs. plan-only state verified on disk):**
  - **Built (unaffected — zero public or `test-support` type, signature, or runtime changes):** `packages/filesystem-port/src/{declaration,error,port,acceptance}`, `packages/adapter-filesystem-os/src/adapter` (and its built sibling folders `declaration`, `error`, `settings`), and `packages/adapter-idempotency-store-redb/src/adapter` (and its built sibling folders `declaration`, `error`, `settings`).
  - **Plan-only (unaffected — `mod.rs` only):** `packages/plan-orchestrator/src/{saga_runner,completer}` (as well as `declaration_graph` and `fold`; built `plan-orchestrator/src/{error,plan_intake}` are likewise unaffected).
- **Coupled revision set:** **Yes — `{packages/filesystem-port/src/reconcile, packages/filesystem-port/src/port_substitute}`** (`//! Coupled: `crate::port_substitute`` in `reconcile/mod.rs` and `//! Coupled: `crate::reconcile`` in `port_substitute/mod.rs`).
