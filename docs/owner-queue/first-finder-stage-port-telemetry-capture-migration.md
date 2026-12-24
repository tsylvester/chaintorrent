# Migrate `first-finder-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/first-finder-stage-port/src/call`, `packages/first-finder-stage-port/src/reconcile`
- **Held paths:** `packages/first-finder-stage-port/src/call`, `packages/first-finder-stage-port/src/reconcile`
- **Raised from:** `packages/first-finder-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `first-finder-stage-port/call` and `first-finder-stage-port/reconcile`. All 6 folders of `packages/first-finder-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/first-finder-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/first-finder-stage-port`:**
  1. `packages/first-finder-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/first-finder-stage-port/src/call` (built):** `src/call/dispatch.rs` emits `"first_finder_stage_call"` spans and `"first_finder_stage_call_completed"` / `"first_finder_stage_call_failed"` outcome events across all 4 `call_first_finder_stage` branches with **zero** `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/first-finder-stage-port/src/reconcile` (built):** `src/reconcile/test.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default` / `with_default`, wraps capture in `run_with_tracing_capture` (`test_reconcile_prechecks_and_scan.rs`, `test_reconcile_scan.rs`, `test_stateful_substitute_and_tracing.rs`), and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/first-finder-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/first-finder-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by the coupled `revise` run once `{call, reconcile}` are revised together).
   - Under `call_first_finder_stage`, specify `#[cfg(test)]` verification of `"first_finder_stage_call"` spans and `"first_finder_stage_call_completed"` / `"first_finder_stage_call_failed"` events exclusively via `telemetry_capture::capture::arm` (target `"first_finder_stage_port::call"`, bounded `max_records`).
   - Version `Requirements:` tags `FF-01@v2`..`FF-09@v2` and `CR-05@v2`.
   - Version all 4 `call_first_finder_stage` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER-WITHOUT-SINGLE-USE@v2`, `BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVER-SINGLE-USE@v2`, `BRANCH-CALL-DISPATCH-FRESH-OR-RESUME-SUCCESS@v2`, `BRANCH-CALL-DISPATCH-ERROR-PROPAGATION@v2`.

2. **`packages/first-finder-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call` `` (removed by the coupled `revise` run once `{call, reconcile}` are revised together).
   - Under `reconcile_first_finder_stage`, specify `#[cfg(test)]` verification of `"first_finder_stage_reconcile"` spans, setting-named events (`"timing_policy.lease_duration_millis"`, `"reconcile.max_records_per_pass"`), and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` (target `"first_finder_stage_port::reconcile"`, bounded `max_records`, zero local subscriber or harness).
   - Version `XA-03` -> `XA-03@v2`.
   - Version all **16** `reconcile_first_finder_stage` branches (`packages/first-finder-stage-port/src/reconcile/mod.rs:181-245`; every branch executes inside `"first_finder_stage_reconcile"` and emits the `INFO`/`WARN` outcome event, plus setting-named `"timing_policy.lease_duration_millis"` / `"reconcile.max_records_per_pass"` events where applicable) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-STAGE-MEMBER@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-TARGET-KEY-SCOPE-DISALLOWED@v2`, `BRANCH-RECONCILE-SCAN-STORE-FAILURE@v2`, `BRANCH-RECONCILE-SCAN-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-SCAN-EMPTY-BATCH@v2`, `BRANCH-RECONCILE-SCAN-SKIP-SCOPE-MISMATCH@v2`, `BRANCH-RECONCILE-SCAN-UNEXPECTED-SAGA-KEY@v2`, `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-OUTPUTS@v2`, `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE@v2`, `BRANCH-RECONCILE-RESUME-SKIP-LIVE-LEASE-OR-ABSENT@v2`, `BRANCH-RECONCILE-RESUME-STORE-UNRESOLVABLE@v2`, `BRANCH-RECONCILE-STAGE-CONCURRENT-LIVE-LEASE-OR-REPLAYED-FAILURE@v2`, `BRANCH-RECONCILE-STAGE-PORT-UNRESOLVABLE@v2`, `BRANCH-RECONCILE-STAGE-OUTPUT-CONFORMANCE-VIOLATION@v2`, `BRANCH-RECONCILE-STAGE-COMPLETED-OR-CHECKPOINTED@v2`.

3. **Follow-on `revise` obligations (unconditional coupled revision of `{call, reconcile}` together):**
   - `packages/first-finder-stage-port/src/call` and `packages/first-finder-stage-port/src/reconcile` unconditionally revise together as a single coupled revision set so `reconcile/test.rs`'s `set_global_default(IdleInterestSubscriber)`, `RecordingSubscriber`, `with_default`, and `run_with_tracing_capture` are deleted atomically in the exact same `revise` unit that arms `telemetry_capture::capture::arm` in both `call` and `reconcile` inside the shared `first-finder-stage-port` unit-test binary, and the mutual ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines are removed from `call/mod.rs` and `reconcile/mod.rs` on coupled `revise` before committing.
   - In `call`: update `Covers:` tags to `FF-01@v2`..`FF-09@v2`, `CR-05@v2`, and all 4 `call_first_finder_stage` `@v2` branches, asserting `"first_finder_stage_call"` spans and `"first_finder_stage_call_completed"` / `"first_finder_stage_call_failed"` events exclusively via `telemetry_capture::capture::arm`.
   - In `reconcile`: delete `IdleInterestSubscriber`, `RecordingSubscriber`, `set_global_default` / `with_default`, and `run_with_tracing_capture`, update `Covers:` tags to `XA-03@v2` and all 16 `reconcile_first_finder_stage` `@v2` branches, and assert `"first_finder_stage_reconcile"` spans, setting-named `"timing_policy.lease_duration_millis"` / `"reconcile.max_records_per_pass"` events where applicable, and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/first-finder-stage-port/src/call`, `packages/first-finder-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `first_finder_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{saga_runner,completer}`.
- **Unaffected sibling folders:** `packages/first-finder-stage-port/src/{declaration,error,port,acceptance}`.
- **Coupled revision set:** **Yes** — `packages/first-finder-stage-port/src/call` and `packages/first-finder-stage-port/src/reconcile` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together so `reconcile`'s `set_global_default(IdleInterestSubscriber)` is removed atomically when `call` and `reconcile` arm `telemetry_capture::capture::arm` in the shared test binary.
